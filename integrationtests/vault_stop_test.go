package integrationtests

import (
	"strings"

	"github.com/testcontainers/testcontainers-go"
)

// vaultStopFixture is four vaults of nobody's: single, and the single file file, are their own sections, below
// directories nobody may rename; group and deep are sections of one path in them, the rest unguarded.
type vaultStopFixture struct {
	c                         testcontainers.Container
	home, drop                string
	single, group, deep, file string
	conf, started, marker     string
	singleNew, fileNew        string
}

func (s *IntegrationSuite) newVaultStopFixture() (f vaultStopFixture, cleanup func()) {
	const mnt = "/mnt/fscrypt-dir"
	c := s.startContainer("ubuntu:latest", "linux/amd64", true, amd64Bin)
	s.copyFscryptHarness(c)
	s.setupFscryptDirFilesystem(c, mnt) // skips the test if unsupported here
	home := mnt + "/home"
	f = vaultStopFixture{c: c, home: home, drop: mnt + "/drop", single: home + "/.config/app", group: home + "/.codex",
		deep: home + "/.gemini", file: home + "/.local/token", fileNew: home + "/.local.real/token", marker: "VAULT-STOP-SECRET-3E19", singleNew: home + "/.config.real/app"}
	for _, v := range []string{f.single, f.group, f.deep} {
		s.fillVault(c, v, f.drop, f.marker)
	}
	s.exec(c, []string{"sh", "-c", "mkdir -p " + home + "/.local && echo " + f.marker + " > " + f.file})
	code, out := s.exec(c, []string{"env", "APPLISTENER_HARNESS_PATH=" + f.file, "/fscrypt.harness", "-test.run", "TestFscryptHarness/TestMigrate"})
	s.Require().Equalf(0, code, "fixture: sealing the file vault: %s", out)
	s.exec(c, []string{"chown", "-R", "65534:65534", home + "/.local"})
	s.exec(c, []string{"chown", "65534:65534", home, home + "/.config"})
	for _, v := range []string{f.single, f.file} {
		f.conf += "[watch " + v + "]\nneed_encryption: true\n/usr/bin/grep\n\n"
		f.started += "[watch " + v + "]\n"
	}
	for i, v := range []string{f.group, f.deep} {
		f.conf += "[watch " + v + "]\nneed_encryption: true\nwatch: " + v + "/keys\n/usr/bin/grep\n\n"
		f.started += []string{"", "\n"}[i] + "[watch " + v + "/keys]"
	}
	return f, func() {
		s.exec(c, []string{"sh", "-c", "umount " + mnt + " 2>/dev/null; " + s.loopDetach() + "; true"})
		c.Terminate(s.ctx)
	}
}

func (s *IntegrationSuite) startVaultStop(f vaultStopFixture) {
	s.exec(f.c, []string{"sh", "-c", "rm -f /run/app-listener-daemon.pid; cat > /etc/app-listener/daemon.conf <<'EOF'\n" + f.conf + "\nEOF"})
	s.launchDaemon(f.c)
	s.awaitDaemonUp(f.c, f.started)
}

func (s *IntegrationSuite) nobody(c testcontainers.Container, script string) string {
	_, out := s.exec(c, []string{"sh", "-c", nobodyRun + "sh -c " + shQuote(script) + " 2>&1"})
	return out
}

// swapVaults has the owner put empty directories where the vaults were. Neither rename touches a guarded name.
func (s *IntegrationSuite) swapVaults(f vaultStopFixture) (moved []string) {
	out := s.nobody(f.c, "cd "+f.home+" && mv .config .config.real && mkdir -p "+f.single+" && mv .codex .codex.real && mkdir .codex && "+
		"mv .local .local.real && mkdir .local && echo mine > .local/token && echo SWAPPED")
	s.Require().Contains(out, "SWAPPED", "fixture: the owner may rename what no section names")
	moved = []string{f.singleNew, f.group + ".real"}
	for _, v := range moved {
		s.Require().NotContainsf(s.nobody(f.c, "cat "+v+"/keys/stays"), f.marker, "control: %s stays guarded under its new name", v)
	}
	s.Require().NotContains(s.nobody(f.c, "cat "+f.fileNew), f.marker, "control: the file stays guarded under its new name")
	return moved
}

// moveBack undoes swapVaults.
func (s *IntegrationSuite) moveBack(f vaultStopFixture) {
	out := s.nobody(f.c, "cd "+f.home+" && mv .config .c1 && mv .config.real .config && rmdir .codex && mv .codex.real .codex && "+
		"mv .local .l1 && mv .local.real .local && echo BACK")
	s.Require().Contains(out, "BACK")
}

func (s *IntegrationSuite) requireVaultsLocked(f vaultStopFixture, when string, vaults ...string) {
	for _, v := range vaults {
		// A killed daemon's guards refuse root the files, not the vault's own directory: names tell there.
		_, out := s.exec(f.c, []string{"sh", "-c", "grep -rasl " + f.marker + " " + v + "; ls " + v})
		s.Assert().NotRegexpf(`(?m)stays|^keys$`, out, "EXPLOITED: %s is unlocked %s", v, when)
		s.Assert().NotEmptyf(strings.TrimSpace(out), "fixture: %s is gone", v)
	}
	if s.T().Failed() {
		s.T().Logf("daemon log:\n%s", s.readDaemonLog(f.c))
	}
}

// requireRestarts starts the daemon again on the vaults and stops it.
func (s *IntegrationSuite) requireRestarts(f vaultStopFixture) {
	s.startVaultStop(f)
	for _, file := range []string{f.single + "/keys/stays", f.group + "/keys/stays", f.file} {
		_, out := s.exec(f.c, []string{"/usr/bin/grep", f.marker, file})
		s.Assert().Containsf(out, f.marker, "%s must be unlocked for its program after the restart", file)
		s.Assert().NotContainsf(s.nobody(f.c, "cat "+file), f.marker, "%s must be guarded after the restart", file)
	}
	s.sigDaemon(f.c, "TERM")
	s.awaitDaemonDead(f.c, daemonShutdownTimeout)
}

// Bypass: a stop locked each vault by its path. With another directory there it found nothing encrypted, took that
// for done and dropped the guards: the real vault, under another name, stayed unlocked.
func (s *IntegrationSuite) TestDaemon_Bypass_VaultMovedBeforeStop() {
	f, cleanup := s.newVaultStopFixture()
	defer cleanup()
	s.startVaultStop(f)
	moved := s.swapVaults(f)
	s.sigDaemon(f.c, "TERM")
	s.Require().Truef(s.awaitDaemonDead(f.c, daemonShutdownTimeout), "the stop must end: %s", s.readDaemonLog(f.c))
	s.requireVaultsLocked(f, "after the stop", moved...)
	s.requireVaultsLocked(f, "after the stop", f.deep)
	s.Assert().NotContains(s.nobody(f.c, "cat "+f.fileNew), f.marker, "EXPLOITED: the file vault is not sealed after the stop")
	s.Assert().Equal("mine", strings.TrimSpace(s.nobody(f.c, "cat "+f.home+"/.local/token")), "the file put in its place is not ours to seal")
	s.moveBack(f)
	s.requireRestarts(f)
}

// The same with the daemon killed: `daemon lockdown`, the unit's ExecStopPost, has the paths only.
func (s *IntegrationSuite) TestDaemon_Bypass_VaultMovedBeforeLockdown() {
	f, cleanup := s.newVaultStopFixture()
	defer cleanup()
	s.startVaultStop(f)
	moved := s.swapVaults(f)
	s.sigDaemon(f.c, "KILL")
	s.Require().True(s.awaitDaemonDead(f.c, daemonShutdownTimeout), "the daemon did not die")
	_, out := s.exec(f.c, []string{"sh", "-c", "/app-listener daemon lockdown 2>&1"})
	s.requireVaultsLocked(f, "after the lockdown: "+out, moved...)
	s.requireVaultsLocked(f, "after the lockdown", f.deep)
	_, head := s.exec(f.c, []string{"sh", "-c", "head -c4 " + f.fileNew + " 2>&1"})
	s.Assert().NotContains(head, "VAUL", "the file vault is not sealed after the lockdown: %s", out)
	s.moveBack(f)
	s.requireRestarts(f)
}

// Bypass: the owner keeps a stop from listing the vault's files with directories nested past PATH_MAX, in the part no
// section guards. The stop went on without the list, and the next start knew of no missing file.
func (s *IntegrationSuite) TestDaemon_Bypass_VaultListKeptFromStop() {
	f, cleanup := s.newVaultStopFixture()
	defer cleanup()
	s.startVaultStop(f)
	out := s.nobody(f.c, "cd "+f.deep+` && perl -e 'for(1..40){mkdir "a"x200 or die "mkdir $!"; chdir "a"x200 or die $!} print "NESTED"'`)
	s.Require().Contains(out, "NESTED", "fixture")
	s.sigDaemon(f.c, "TERM")
	s.Require().True(s.awaitDaemonDead(f.c, daemonShutdownTimeout), "the daemon did not stop")

	s.nobody(f.c, "find "+f.deep+" -mindepth 1 -depth -type d -empty -delete") // or a claim of the vault fails on them
	s.takeOut(f.c, f.deep, f.drop, f.marker, "linked")
	s.startVaultStop(f)
	s.Assert().NotContains(s.nobody(f.c, "cat "+f.deep+"/keys/stays"), f.marker, "control: guarded again")
	_, out = s.exec(f.c, []string{"/usr/bin/grep", f.marker, f.deep + "/keys/stays"})
	s.Assert().Contains(out, f.marker, "control: the vault is unlocked")
	s.Assert().NotContains(s.nobody(f.c, "cat "+f.drop+"/linked"), f.marker,
		"EXPLOITED: a file taken out of the locked vault reads plaintext")
	if s.T().Failed() {
		s.T().Logf("daemon log:\n%s", s.readDaemonLog(f.c))
	}
	s.sigDaemon(f.c, "TERM")
	s.awaitDaemonDead(f.c, daemonShutdownTimeout)
}

// A stop that can't save the lists leaves its guards on the locked vaults, so nothing is taken out of them. The next
// start, of an updated binary those guards don't know, takes over from them.
func (s *IntegrationSuite) TestDaemon_StopWithoutListsKeepsTheGuards() {
	f, cleanup := s.newVaultStopFixture()
	defer cleanup()
	s.startVaultStop(f)
	// Room for sealing the small file vault, none for the ledger.
	code, out := s.exec(f.c, []string{"sh", "-c", "prlimit --fsize=4096 --pid $(cat /run/app-listener-daemon.pid) 2>&1"})
	s.Require().Equalf(0, code, "fixture: no more writes for the daemon: %s", out)
	s.sigDaemon(f.c, "TERM")
	s.Require().True(s.awaitDaemonDead(f.c, daemonShutdownTimeout), "the stop must end")
	s.requireVaultsLocked(f, "after the stop", f.single, f.group, f.deep)

	for _, v := range []string{f.single, f.deep} {
		out = s.nobody(f.c, "for l in $(find "+v+" -type f -links 1 2>/dev/null); do ln $l "+f.drop+"/out-$$ && echo LINKED; done; "+
			"mv "+v+"/* "+f.drop+" && echo MOVED")
		s.Assert().NotRegexpf("LINKED|MOVED", out, "%s: the guards must outlive the stop", v)
	}

	s.exec(f.c, []string{"sh", "-c", "cp -p /app-listener /app-listener.new && mv /app-listener.new /app-listener"})
	s.requireRestarts(f)
}

// The start of a copy beside a running daemon admits that copy to nothing: its owner could overwrite it.
func (s *IntegrationSuite) TestDaemon_CopyStartedBesideTheDaemonGainsNothing() {
	c := s.startContainer("ubuntu:latest", "linux/amd64", true, amd64Bin)
	defer c.Terminate(s.ctx)
	const marker = "BESIDE-THE-DAEMON-71C0"
	s.exec(c, []string{"sh", "-c", "mkdir -p /etc/app-listener /r && echo " + marker + " > /r/secret && cp /app-listener /copy"})
	s.startDaemon(c, "[watch /r]\nneed_encryption: false\n/usr/bin/grep")
	_, out := s.exec(c, []string{"sh", "-c", "timeout 60 /copy daemon 2>&1"})
	s.Require().Contains(out, "not admitted under the guards of the last run", "fixture: the copy must have got that far")
	_, out = s.exec(c, []string{"sh", "-c", "cat /usr/bin/perl > /copy && /copy -pe1 /r/secret 2>&1"})
	s.Assert().Contains(out, "Operation not permitted", "EXPLOITED: the copy got a row: %s", out)
	_, out = s.exec(c, []string{"/usr/bin/grep", marker, "/r/secret"})
	s.Assert().Contains(out, marker, "control: the daemon still works")
	s.sigDaemon(c, "TERM")
	s.awaitDaemonDead(c, daemonShutdownTimeout)
}
