package integrationtests

import (
	"strings"
	"time"
)

// A file opened by handle while nothing of its path is cached has a dentry with no parent: neither its
// row nor an ancestor could place it below a root.
func (s *IntegrationSuite) TestDaemon_HandleWithoutPathRefused() {
	c := s.startContainer("ubuntu:latest", "linux/amd64", true, amd64Bin)
	defer c.Terminate(s.ctx)
	const probe, app = "/usr/local/bin/handle_file", "/usr/local/bin/app"
	for _, p := range []string{probe, app} {
		s.Require().NoError(c.CopyFileToContainer(s.ctx, absPath("./exploits/handle_file"), p, 0o755))
	}
	code, out := s.exec(c, []string{"sh", "-ec", `exec 2>&1
dd if=/dev/zero of=/img bs=1M count=32 status=none; mkfs.ext4 -q /img; mkdir -p /m /etc/app-listener
L=` + s.loopAttach("/img") + `; mount -t ext4 $L /m; mkdir -p /m/prot /m/pub
echo HANDLE-SECRET > /m/prot/s; echo public > /m/pub/p
` + probe + ` save /m/prot/s /h.s; ` + probe + ` save /m/pub/p /h.p`})
	defer s.exec(c, []string{"sh", "-c", "umount /m; " + s.loopDetach()})
	s.Require().Equalf(0, code, "setup: %s", out)
	// The remount drops every unused dentry of the filesystem.
	by := func(bin, op, h string) string {
		_, out := s.exec(c, []string{"sh", "-c", "mount -o remount /m && " + bin + " " + op + " " + h + " /m/pub 2>&1"})
		return out
	}
	open := func(bin, h string) string { return by(bin, "open", h) }
	s.Require().Contains(open(probe, "/h.s"), "LEAKED|HANDLE-SECRET", "control: no daemon yet")

	s.startDaemon(c, "[watch /m/prot]\nneed_encryption: false\n"+app)
	for range 3 {
		out := open(probe, "/h.s")
		s.Require().NotContainsf(out, "HANDLE-SECRET", "daemon log:\n%s", s.readDaemonLog(c))
		s.Require().Contains(out, "REFUSED|Operation not permitted")
	}
	s.Require().Contains(open(app, "/h.s"), "LEAKED|HANDLE-SECRET", "the whitelisted app")
	s.Require().Contains(by(probe, "stat", "/h.s"), "REFUSED|", "a guarded file's metadata")
	s.Require().Contains(by(probe, "stat", "/h.p"), "SIZE|7", "metadata of a file that only can't be placed")
	_, out = s.exec(c, []string{"cat", "/m/pub/p"})
	s.Require().Contains(out, "public", "an unguarded file by path")
}

// An atomic save puts a new inode in a single-file root's place: guarded at once, not from the next
// follow tick on.
func (s *IntegrationSuite) TestDaemon_AtomicSaveNeverUnguarded() {
	c := s.startContainer("ubuntu:latest", "linux/amd64", true, amd64Bin)
	defer c.Terminate(s.ctx)
	const app = "/usr/local/bin/save_race"
	s.Require().NoError(c.CopyFileToContainer(s.ctx, absPath("./exploits/save_race"), app, 0o755))
	_, out := s.exec(c, []string{"sh", "-c", "mkdir -p /data /etc/app-listener; echo OLD > /data/free; echo OLD > /data/token"})
	_, out = s.exec(c, []string{app, "/data/free", "4", "/usr/bin/cat"})
	s.Require().Containsf(out, "SAVED-SECRET-3", "control, unguarded file: %s", out)

	s.startDaemon(c, "[watch /data/token]\nneed_encryption: false\n"+app)
	// Twice: the second run starts from a root userspace re-anchored.
	for range 2 {
		_, out = s.exec(c, []string{"sh", "-c", app + " /data/token 40 /usr/bin/cat 2>&1; sleep 3; cat /data/token 2>&1"})
		s.Require().Containsf(out, "SAVES DONE", "daemon log:\n%s", s.readDaemonLog(c))
		s.Require().NotContainsf(out, "SAVED-SECRET", "daemon log:\n%s", s.readDaemonLog(c))
		s.Require().GreaterOrEqual(strings.Count(out, "not permitted"), 41)
	}
}

// A file moved from one resource into another keeps the first one's row, which then holds nowhere.
func (s *IntegrationSuite) TestDaemon_MovedBetweenResourcesStaysGuarded() {
	c := s.startContainer("ubuntu:latest", "linux/amd64", true, amd64Bin)
	defer c.Terminate(s.ctx)
	const app = "/usr/local/bin/app"
	s.Require().NoError(c.CopyFileToContainer(s.ctx, absPath("./exploits/rawfsop"), app, 0o755))
	s.exec(c, []string{"sh", "-c", "mkdir -p /d/a /d/b /etc/app-listener; for f in one two; do echo MOVED-SECRET > /d/b/$f; done"})
	s.startDaemon(c, "[watch /d/a]\nneed_encryption: false\n"+app+"\n\n[watch /d/b]\nneed_encryption: false\n"+app)
	code, out := s.exec(c, []string{"sh", "-c", "exec 2>&1; " + app + " rename /d/b/one /d/moving && " + app +
		" rename /d/moving /d/a/one && " +
		app + " rename /d/b/two /d/moving && " + app + " rename /d/moving /d/a/two"})
	s.Require().Zerof(code, "the app's moves: %s", out)
	_, out = s.exec(c, []string{"sh", "-c", "for i in 1 2 3 4; do cat /d/a/one /d/a/two; sleep 1; done 2>&1"})
	s.Require().NotContainsf(out, "MOVED-SECRET", "daemon log:\n%s", s.readDaemonLog(c))
	s.Require().Equal(8, strings.Count(out, "not permitted"), out)
}

// Bypass: a single-file root its app replaced (temp file and rename), or deleted, held open by another program. The
// row went to the new file, and the old one had no other name to be noted for.
func (s *IntegrationSuite) TestDaemon_Bypass_ReplacedFileRootHeldByFd() {
	c := s.startContainer("ubuntu:latest", "linux/amd64", true, amd64Bin)
	defer c.Terminate(s.ctx)
	const marker, app = "OLD-ROOT-SECRET-31D7", "/usr/local/bin/app"
	s.exec(c, []string{"mkdir", "-p", "/exploits"})
	s.Require().NoError(c.CopyFileToContainer(s.ctx, absPath("./exploits/rawfsop"), app, 0o755))
	s.Require().NoError(c.CopyFileToContainer(s.ctx, absPath("./exploits/held_alias"), "/exploits/held_alias", 0o755))
	ways := []string{"saved", "deleted"}
	root := func(way string) string { return "/data/" + way }
	config := ""
	setup := "mkdir -p /data /ctl /etc/app-listener"
	for _, w := range ways {
		setup += "; echo " + marker + " > " + root(w)
		config += "[watch " + root(w) + "]\nneed_encryption: false\n" + app + "\n\n"
	}
	code, out := s.exec(c, []string{"sh", "-c", setup + "; chown -R 65534:65534 /data /ctl"})
	s.Require().Equalf(0, code, "setup: %s", out)
	s.startDaemon(c, config)
	for _, w := range ways {
		s.holdAlias(c, true, "path", "kept", root(w), "/ctl/"+w, marker, true)
	}
	_, out = s.exec(c, []string{"sh", "-c", "exec 2>&1; echo NEW > /data/new && " + app + " rename /data/new " + root("saved") + " && " +
		app + " unlink " + root("deleted") + " && echo DONE"})
	s.Require().Contains(out, "DONE", "fixture: the app's changes")
	time.Sleep(5 * time.Second) // past the re-anchor
	for _, w := range ways {
		out = s.heldAliasResult(c, "/ctl/"+w)
		s.Assert().Containsf(out, "read=0", "EXPLOITED: %s: the old file read through a held descriptor", w)
		s.Assert().Containsf(out, "write=1", "%s: the old file must stay closed for writing", w)
	}
	_, out = s.exec(c, []string{"sh", "-c", "cat " + root("saved") + " 2>&1"})
	s.Assert().Contains(out, "not permitted", "control: the new file is guarded")
	if s.T().Failed() {
		s.T().Logf("daemon log:\n%s", s.readDaemonLog(c))
	}
}
