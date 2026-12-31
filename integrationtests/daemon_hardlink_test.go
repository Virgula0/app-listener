package integrationtests

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/testcontainers/testcontainers-go"
)

// TestDaemon_Bypass_HardlinkOutOfLockedVault: while the daemon is stopped no guard is attached, and
// fscrypt checks only an encrypted link DESTINATION, so the vault owner's processes can link a
// locked vault file to a name outside the tree. The guard confines a hit to names under the watch
// root, so once the next start provisions the key that outside name read the plaintext. The daemon
// must refuse to unlock a vault holding a file with a link outside it, and unlock again once the
// outside name is gone.
func (s *IntegrationSuite) TestDaemon_Bypass_HardlinkOutOfLockedVault() {
	c := s.startContainer("ubuntu:latest", "linux/amd64", true, amd64Bin)
	defer c.Terminate(s.ctx)
	s.copyFscryptHarness(c)

	const marker = "HARDLINK-OUT-OF-VAULT-SECRET-5D2E"
	const mnt = "/mnt/fscrypt-dir"
	s.setupFscryptDirFilesystem(c, mnt) // skips the test if unsupported here
	defer s.exec(c, []string{"sh", "-c", "umount " + mnt + " 2>/dev/null; " + s.loopDetach() + "; true"})

	vault := mnt + "/vault"
	drop := mnt + "/drop"
	stolen := drop + "/stolen"
	s.exec(c, []string{"sh", "-c", fmt.Sprintf(
		"mkdir -p %s %s /etc/app-listener && chmod 1777 %s && printf '%s' > %s/secret.txt && "+
			"chmod 755 %s && chmod 600 %s/secret.txt && "+
			"head -c 32 /dev/zero > /etc/app-listener/fscrypt.key && chmod 600 /etc/app-listener/fscrypt.key",
		vault, drop, drop, marker, vault, vault, vault)})
	s.harnessMigrate(c, vault)
	s.Require().True(s.harnessIsEncrypted(c, vault), "setup: the vault must be encrypted")
	// The vault owner (here nobody) is the attacker: protected_hardlinks lets an owner link its file.
	s.exec(c, []string{"sh", "-c", "chown 65534:65534 " + vault + "/*"})

	config := fmt.Sprintf("[watch %s]\nneed_encryption: true\n/usr/bin/grep", vault)
	s.startDaemon(c, config)
	_, out := s.exec(c, []string{"grep", "-c", marker, vault + "/secret.txt"})
	s.Require().Contains(out, "1", "baseline: the whitelisted reader sees the unlocked secret")
	s.sigDaemon(c, "TERM")
	s.Require().True(s.awaitDaemonDead(c, daemonShutdownTimeout), "daemon did not exit after SIGTERM")
	s.Require().True(s.harnessIsEncrypted(c, vault), "a graceful stop must re-lock the vault")

	// Attack, daemon stopped: link the locked file (its no-key name) out of the vault.
	code, out := s.exec(c, []string{"sh", "-c", nobodyRun + "sh -c 'ln \"$(ls -d " + vault + "/* | head -n1)\" " +
		stolen + "' && stat -c 'links=%h' " + stolen})
	s.Require().Equalf(0, code, "fixture: linking out of a locked vault must work with no guard attached: %s", out)
	s.Require().Contains(out, "links=2")

	s.launchDaemon(c)
	up := s.awaitDaemonUpOrDead(c, vault)
	_, out = s.exec(c, []string{"sh", "-c", nobodyRun + "cat " + stolen + " 2>&1"})
	s.T().Logf("daemon up=%v; outside-name read: %s", up, out)
	s.Require().NotContainsf(out, marker,
		"the outside hard link read the vault's plaintext after the daemon unlocked it; daemon log:\n%s",
		s.readDaemonLog(c))
	s.Require().False(up, "the daemon must refuse to unlock a vault with an outside hard link")
	s.Require().Contains(s.readDaemonLog(c), "hard link outside", "the refusal must say why")
	s.Require().True(s.harnessIsEncrypted(c, vault), "the refused vault stays locked")

	// Removing the outside name lets the next start unlock.
	s.exec(c, []string{"rm", "-f", stolen})
	s.launchDaemon(c)
	s.awaitDaemonUp(c, config)
	_, out = s.exec(c, []string{"grep", "-c", marker, vault + "/secret.txt"})
	s.Require().Contains(out, "1", "once the outside link is gone the vault unlocks")
	s.sigDaemon(c, "TERM")
	s.Require().True(s.awaitDaemonDead(c, daemonShutdownTimeout), "daemon did not exit after SIGTERM")
}

// TestDaemon_Bypass_HeldHardlinkOutOfLockedVault: HardlinkOutOfLockedVault with the outside name opened, then
// removed before the next start: the audit of the link counts has nothing to find. The descriptor must not read
// the plaintext at any moment, from the unlock on: it tries every millisecond.
func (s *IntegrationSuite) TestDaemon_Bypass_HeldHardlinkOutOfLockedVault() {
	c := s.startContainer("ubuntu:latest", "linux/amd64", true, amd64Bin)
	defer c.Terminate(s.ctx)
	s.copyFscryptHarness(c)

	const marker = "HELD-HARDLINK-VAULT-SECRET-91C7"
	const mnt = "/mnt/fscrypt-dir"
	s.setupFscryptDirFilesystem(c, mnt) // skips the test if unsupported here
	defer s.exec(c, []string{"sh", "-c", "umount " + mnt + " 2>/dev/null; " + s.loopDetach() + "; true"})

	// single: the section is the vault. group: watch: paths in it, unlocked under an ephemeral guard first.
	const vaults, drop = mnt + "/vaults", mnt + "/drop"
	s.exec(c, []string{"sh", "-c", "mkdir -p /exploits /etc/app-listener " + drop + " && chmod 1777 " + drop +
		" && head -c 32 /dev/zero > /etc/app-listener/fscrypt.key && chmod 600 /etc/app-listener/fscrypt.key" +
		" && for v in single group; do mkdir -p " + vaults + "/$v/keys && echo " + marker + " > " + vaults + "/$v/keys/id; done"})
	s.Require().NoError(c.CopyFileToContainer(s.ctx, absPath("./exploits/held_alias"), "/exploits/held_alias", 0o755))
	for _, v := range []string{"single", "group"} {
		s.harnessMigrate(c, vaults+"/"+v)
		s.Require().True(s.harnessIsEncrypted(c, vaults+"/"+v), "setup: the vault must be encrypted")
		s.exec(c, []string{"chown", "-R", "65534:65534", vaults + "/" + v})
	}
	config := "[watch " + vaults + "/single]\nneed_encryption: true\n/usr/bin/grep\n\n" +
		"[watch " + vaults + "/group]\nneed_encryption: true\nwatch: " + vaults + "/group/keys\n/usr/bin/grep"
	started := "[watch " + vaults + "/single]\n[watch " + vaults + "/group/keys]"
	s.exec(c, []string{"sh", "-c", "cat > /etc/app-listener/daemon.conf <<'EOF'\n" + config + "\nEOF"})

	// Attack, daemon stopped: the vaults' owner links each locked file out, opens that name and removes it.
	for _, v := range []string{"single", "group"} {
		code, out := s.exec(c, []string{"sh", "-c", nobodyRun + "sh -c 'ln \"$(find " + vaults + "/" + v + " -type f)\" " + drop + "/" + v + "'"})
		s.Require().Equalf(0, code, "fixture: linking out of a locked vault must work with no guard attached: %s", out)
		s.holdAlias(c, true, "path", "unlink", drop+"/"+v, drop+"/ctl-"+v, marker, false)
	}

	s.launchDaemon(c)
	s.awaitDaemonUp(c, started)
	for v, path := range map[string]string{"single": "/single/keys/id", "group": "/group/keys/id"} {
		code, out := s.exec(c, []string{"grep", "-c", marker, vaults + path})
		s.Require().Equalf(0, code, "control: the whitelisted reader sees the unlocked secret: %s", out)
		got := s.heldAliasResult(c, drop+"/ctl-"+v)
		s.Assert().Containsf(got, "read=0 last=1 ", "%s: the held descriptor read the vault's plaintext (1 = EPERM); daemon log:\n%s",
			v, s.readDaemonLog(c))
	}
	s.sigDaemon(c, "TERM")
	s.Require().True(s.awaitDaemonDead(c, daemonShutdownTimeout), "daemon did not exit after SIGTERM")
}

// takenWays are the ways to take a file out of a locked vault. No name can be read there: a file is told from the
// others by its size.
var takenWays = []struct {
	name string
	size int
}{{"linked", 101}, {"alias", 102}, {"inside", 103}}

// takeOut has the vault's owner take ways' files out of the locked vault: linked keeps an outside name alone,
// alias only a descriptor on one, inside only a descriptor on the vault's own name.
func (s *IntegrationSuite) takeOut(c testcontainers.Container, vault, drop, marker string, ways ...string) {
	for _, w := range takenWays {
		if !slices.Contains(ways, w.name) {
			continue
		}
		_, in := s.exec(c, []string{"find", vault, "-type", "f", "-size", fmt.Sprintf("%dc", w.size)})
		in = strings.TrimSpace(in)
		s.Require().NotEmptyf(in, "fixture: no %s file in the locked vault", w.name)
		s.Require().NotContains(in, "\n")
		out := drop + "/" + w.name
		if w.name == "inside" {
			s.holdAlias(c, true, "path", "unlink", in, drop+"/ctl-"+w.name, marker, false)
			continue
		}
		code, got := s.exec(c, []string{"sh", "-c", nobodyRun + "ln '" + in + "' " + out + " && " + nobodyRun + "unlink '" + in + "'"})
		s.Require().Equalf(0, code, "fixture: a locked file's owner can link and unlink it with no guard attached: %s", got)
		if w.name == "alias" {
			s.holdAlias(c, true, "path", "unlink", out, drop+"/ctl-"+w.name, marker, false)
		}
	}
}

// fillVault makes vault with takenWays' secrets and one file that stays, encrypted and nobody's.
func (s *IntegrationSuite) fillVault(c testcontainers.Container, vault, drop, marker string) {
	cmd := "mkdir -p /exploits /etc/app-listener " + drop + " " + vault + "/keys && chmod 1777 " + drop +
		" && head -c 32 /dev/zero > /etc/app-listener/fscrypt.key && chmod 600 /etc/app-listener/fscrypt.key" +
		" && echo " + marker + " > " + vault + "/keys/stays && echo mine > " + vault + "/keys/moved"
	for _, w := range takenWays {
		cmd += fmt.Sprintf(" && printf '%%-%ds\\n' %s > %s/keys/%s", w.size-1, marker, vault, w.name)
	}
	code, out := s.exec(c, []string{"sh", "-c", cmd})
	s.Require().Equalf(0, code, "fixture: %s", out)
	s.Require().NoError(c.CopyFileToContainer(s.ctx, absPath("./exploits/held_alias"), "/exploits/held_alias", 0o755))
	s.harnessMigrate(c, vault)
	s.Require().True(s.harnessIsEncrypted(c, vault), "setup: the vault must be encrypted")
	s.exec(c, []string{"chown", "-R", "65534:65534", vault})
}

// requireTakenDenied: no program reads what takeOut took, and the vault works.
func (s *IntegrationSuite) requireTakenDenied(c testcontainers.Container, vault, drop, marker, when string, held bool) {
	code, out := s.exec(c, []string{"grep", "-c", marker, vault + "/keys/stays"})
	s.Require().Equalf(0, code, "%s: control: the whitelisted reader sees the unlocked vault: %s", when, out)
	_, out = s.exec(c, []string{"sh", "-c", nobodyRun + "cat " + drop + "/linked 2>&1"})
	s.Assert().NotContainsf(out, marker, "%s: %s: the outside name read the vault's plaintext", when, vault)
	s.Assert().Containsf(out, "Operation not permitted", "%s: %s: refused by the guard, not by a missing key", when, vault)
	if !held {
		return
	}
	for _, w := range []string{"alias", "inside"} {
		s.Assert().Containsf(s.heldAliasResult(c, drop+"/ctl-"+w), "read=0 last=1 ",
			"%s: %s: the descriptor on the %s name read the vault's plaintext (1 = EPERM)", when, vault, w)
	}
}

// TestDaemon_Bypass_FileTakenOutOfLockedVault: with the daemon stopped, the owner of a locked vault links a file
// out and removes the name inside, which fscrypt allows with no key. Neither the link counts nor a walk of the
// vault tells of the file any more: the next start must know that the vault held it, a failed start in between
// and later restarts included.
func (s *IntegrationSuite) TestDaemon_Bypass_FileTakenOutOfLockedVault() {
	c := s.startContainer("ubuntu:latest", "linux/amd64", true, amd64Bin)
	defer c.Terminate(s.ctx)
	s.copyFscryptHarness(c)
	const marker, mnt = "TAKEN-OUT-OF-VAULT-SECRET-3E19", "/mnt/fscrypt-dir"
	s.setupFscryptDirFilesystem(c, mnt) // skips the test if unsupported here
	defer s.exec(c, []string{"sh", "-c", "umount " + mnt + " 2>/dev/null; " + s.loopDetach() + "; true"})

	// single: the section is the vault. group: watch: paths in it, unlocked under an ephemeral guard first.
	vaults := []string{"single", "group"}
	vault := func(v string) string { return mnt + "/vaults/" + v }
	drop := func(v string) string { return mnt + "/drop-" + v }
	for _, v := range vaults {
		s.fillVault(c, vault(v), drop(v), marker)
	}
	config := "[watch " + vault("single") + "]\nneed_encryption: true\n/usr/bin/grep\n/usr/bin/mv\n\n" +
		"[watch " + vault("group") + "]\nneed_encryption: true\nwatch: " + vault("group") + "/keys\n/usr/bin/grep\n/usr/bin/mv\n"
	started := "[watch " + vault("single") + "]\n[watch " + vault("group") + "/keys]"
	write := func(conf string) {
		s.exec(c, []string{"sh", "-c", "cat > /etc/app-listener/daemon.conf <<'EOF'\n" + conf + "\nEOF"})
	}
	stop := func() {
		s.sigDaemon(c, "TERM")
		s.Require().True(s.awaitDaemonDead(c, daemonShutdownTimeout), "daemon did not exit after SIGTERM")
	}
	write(config)
	s.launchDaemon(c)
	s.awaitDaemonUp(c, started)
	for _, v := range vaults { // the app gives this one away: it must stay readable
		code, out := s.exec(c, []string{"mv", vault(v) + "/keys/moved", drop(v) + "/moved"})
		s.Require().Equalf(0, code, "fixture: the whitelist moves a file out: %s", out)
	}
	stop()

	for _, v := range vaults {
		s.takeOut(c, vault(v), drop(v), marker, "linked")
	}

	// A start that fails has unlocked and locked the vaults: it must not take what it finds for all there was.
	const plain = mnt + "/plain" // where the stop can tell that there is nothing to lock
	s.exec(c, []string{"mkdir", "-p", plain})
	write(config + "\n[watch " + plain + "]\nneed_encryption: true\n/usr/bin/grep")
	s.launchDaemon(c)
	s.Require().Eventually(func() bool { return strings.Contains(s.readDaemonLog(c), plain+" is NOT encrypted") },
		daemonShutdownTimeout, 250*time.Millisecond, "fixture: the start with a bad section must fail")
	s.Require().Truef(s.awaitDaemonDead(c, daemonShutdownTimeout), "fixture: the failed start must exit: %s", s.readDaemonLog(c))

	for _, v := range vaults { // after it: a held descriptor keeps a stop waiting
		s.takeOut(c, vault(v), drop(v), marker, "alias", "inside")
	}

	write(config)
	for i, when := range []string{"the next start", "the one after"} {
		s.launchDaemon(c)
		s.awaitDaemonUp(c, started)
		for _, v := range vaults {
			s.requireTakenDenied(c, vault(v), drop(v), marker, when, i == 0)
			code, out := s.exec(c, []string{"sh", "-c", nobodyRun + "cat " + drop(v) + "/moved"})
			s.Assert().Equalf(0, code, "%s: control: a file the app moved out of the vault is not guarded: %s", when, out)
		}
		if s.T().Failed() {
			s.T().Logf("daemon log:\n%s", s.readDaemonLog(c))
		}
		stop()
	}
}

// TestDaemon_Bypass_FileTakenOutAfterCrash: a killed daemon wrote down nothing. Its pinned guards hold until the next
// start replaces them: the file is taken out between the two.
func (s *IntegrationSuite) TestDaemon_Bypass_FileTakenOutAfterCrash() {
	const gate = "/tmp/start-gate"
	c := s.startContainer("ubuntu:latest", "linux/amd64", true, amd64Bin, func(req *testcontainers.ContainerRequest) {
		req.Env["APPLISTENER_TEST_START_GATE"] = gate
	})
	defer c.Terminate(s.ctx)
	s.copyFscryptHarness(c)
	const marker, mnt = "TAKEN-AFTER-CRASH-SECRET-8A44", "/mnt/fscrypt-dir"
	s.setupFscryptDirFilesystem(c, mnt) // skips the test if unsupported here
	defer s.exec(c, []string{"sh", "-c", "umount " + mnt + " 2>/dev/null; " + s.loopDetach() + "; true"})
	// A killed daemon leaves its vaults unlocked: group's watch: path resolves before the start locks them again.
	vaults := []string{"single", "group"}
	vault := func(v string) string { return mnt + "/vaults/" + v }
	drop := func(v string) string { return mnt + "/drop-" + v }
	for _, v := range vaults {
		s.fillVault(c, vault(v), drop(v), marker)
	}
	started := "[watch " + vault("single") + "]\n[watch " + vault("group") + "/keys]"

	s.exec(c, []string{"touch", gate})
	s.exec(c, []string{"sh", "-c", "cat > /etc/app-listener/daemon.conf <<'EOF'\n[watch " + vault("single") +
		"]\nneed_encryption: true\n/usr/bin/grep\n\n[watch " + vault("group") + "]\nneed_encryption: true\nwatch: " + vault("group") +
		"/keys\n/usr/bin/grep\nEOF"})
	s.launchDaemon(c)
	s.awaitDaemonUp(c, started)
	s.sigDaemon(c, "KILL")
	s.Require().True(s.awaitDaemonDead(c, daemonShutdownTimeout), "daemon did not die")
	for _, v := range vaults {
		code, out := s.exec(c, []string{"sh", "-c", nobodyRun + "ln " + vault(v) + "/keys/linked " + drop(v) + "/early 2>&1"})
		s.Require().NotEqualf(0, code, "fixture: the killed daemon's pinned guards hold: %s", out)
	}

	s.exec(c, []string{"rm", "-f", "/run/app-listener-daemon.pid"}) // awaitDaemonUp's marker
	s.launchDaemon(c)
	s.Require().True(s.awaitLog(c, "start paused", daemonShutdownTimeout), "the start must pause at its gate: %s", s.readDaemonLog(c))
	for _, v := range vaults {
		s.takeOut(c, vault(v), drop(v), marker, "linked", "alias", "inside")
	}
	s.exec(c, []string{"touch", gate})
	s.awaitDaemonUp(c, started)
	for _, v := range vaults {
		s.requireTakenDenied(c, vault(v), drop(v), marker, "after a crash", true)
	}
	s.sigDaemon(c, "TERM")
	s.Require().True(s.awaitDaemonDead(c, daemonShutdownTimeout), "daemon did not exit after SIGTERM")
}

// TestDaemon_Bypass_HardlinkBeforeSectionAdded: a file of a tree no section covers yet is linked
// elsewhere, then a reload adds the section. No unlock audits an unencrypted (or already unlocked)
// tree: the guards must hold the outside name, over the next reload too.
func (s *IntegrationSuite) TestDaemon_Bypass_HardlinkBeforeSectionAdded() {
	c := s.startContainer("ubuntu:latest", "linux/amd64", true, amd64Bin)
	defer c.Terminate(s.ctx)
	s.exec(c, []string{"sh", "-c", "mkdir -p /r1 /r2 /drop /etc/app-listener && echo old > /r2/token && ln /r2/token /drop/alias && " +
		"echo old > /r2/saved && ln /r2/saved /drop/left"})

	const cfg = "/tmp/links.conf" // outside /etc/app-listener, which the daemon guards
	write := func(sections ...string) {
		conf := ""
		for _, p := range sections {
			conf += "[watch " + p + "]\nneed_encryption: false\n/usr/bin/bash\n/usr/bin/mv\n\n"
		}
		code, out := s.exec(c, []string{"sh", "-c", "cat > " + cfg + " <<'EOF'\n" + conf + "EOF"})
		s.Require().Equalf(0, code, "writing the config: %s", out)
	}
	write("/r1")
	code, out := s.exec(c, []string{"sh", "-c", "nohup /app-listener daemon --config " + cfg + " --headless > /tmp/daemon.log 2>&1 &"})
	s.Require().Equalf(0, code, "starting the daemon: %s", out)
	s.awaitDaemonUp(c, "[watch /r1]")
	defer s.sigDaemon(c, "TERM")
	write("/r1", "/r2")

	for i, reload := range []string{"the one adding the section", "the next"} {
		s.reloadAndAwait(c)
		s.Require().Contains(s.readDaemonLog(c), "guard started — guarding: /r2")
		marker := fmt.Sprintf("LINKED-BEFORE-SECTION-%d", i)
		code, out := s.exec(c, []string{"bash", "-c", "echo " + marker + " > /r2/token"})
		s.Require().Equalf(0, code, "after %s: the whitelisted bash writes the file: %s", reload, out)
		_, out = s.exec(c, []string{"sh", "-c", "cat /drop/alias 2>&1"})
		s.Require().NotContainsf(out, marker, "after %s: the outside name read the guarded file", reload)
		s.exec(c, []string{"sh", "-c", "echo TAMPERED > /drop/alias"})
		_, out = s.exec(c, []string{"bash", "-c", "read -r l < /r2/token; echo $l"})
		s.Require().Containsf(out, marker, "after %s: the outside name wrote the guarded file", reload)

		if i == 0 { // the app replaces a file: only the outside name holds what was in it
			code, out = s.exec(c, []string{"bash", "-c", "echo LEFT-BEHIND > /r2/saved && echo new > /r2/tmp && mv -f /r2/tmp /r2/saved"})
			s.Require().Equalf(0, code, "the whitelist replaces the file: %s", out)
		}
		_, out = s.exec(c, []string{"sh", "-c", "cat /drop/left 2>&1"})
		s.Require().NotContainsf(out, "LEFT-BEHIND", "after %s: the outside name read a file the tree no longer holds", reload)
	}
}

// TestDaemon_Bypass_HardlinkLeftBehindOverRestart: a file's outside name, all that is left once the app
// replaced the file, stays guarded by the next daemon, after a clean stop and after a SIGKILL. On ext4: the
// inode's generation tells the file from a later one with its number.
func (s *IntegrationSuite) TestDaemon_Bypass_HardlinkLeftBehindOverRestart() {
	c := s.startContainer("ubuntu:latest", "linux/amd64", true, amd64Bin)
	defer c.Terminate(s.ctx)
	const mnt = "/mnt/fscrypt-dir"
	s.setupFscryptDirFilesystem(c, mnt) // skips the test if unsupported here
	defer s.exec(c, []string{"sh", "-c", "umount " + mnt + " 2>/dev/null; " + s.loopDetach() + "; true"})
	const tree, drop = mnt + "/tree", mnt + "/drop"
	s.exec(c, []string{"sh", "-c", "mkdir -p /etc/app-listener " + tree + " " + drop + " && cd " + tree +
		" && for f in term kill; do echo old > $f; ln $f " + drop + "/$f; done"})

	config := "[watch " + tree + "]\nneed_encryption: false\n/usr/bin/bash\n/usr/bin/mv"
	s.startDaemon(c, config)
	const secret = "LEFT-BEHIND-OVER-RESTART"
	replace := func(f string) {
		code, out := s.exec(c, []string{"bash", "-c", "cd " + tree + " && echo " + secret + " > " + f + " && echo new > tmp && mv -f tmp " + f})
		s.Require().Equalf(0, code, "the whitelist replaces %s: %s", f, out)
	}
	requireRefused := func(f, when string) {
		code, out := s.exec(c, []string{"cat", drop + "/" + f})
		s.Require().NotContainsf(out, secret, "%s: the outside name of %s read what the guarded file held", when, f)
		s.Require().NotEqual(0, code)
	}

	replace("term")
	requireRefused("term", "same daemon")
	s.sigDaemon(c, "TERM")
	s.Require().True(s.awaitDaemonDead(c, daemonShutdownTimeout), "daemon did not exit after SIGTERM")
	_, out := s.exec(c, []string{"cat", drop + "/term"})
	s.Require().Contains(out, secret, "fixture: with no guard the outside name reads the old content")
	s.launchDaemon(c)
	s.awaitDaemonUp(c, config)
	requireRefused("term", "after a clean stop")

	replace("kill")
	time.Sleep(7 * time.Second) // leftSaveEvery
	s.sigDaemon(c, "KILL")
	s.Require().True(s.awaitDaemonDead(c, daemonShutdownTimeout), "daemon did not die")
	s.exec(c, []string{"rm", "-f", "/run/app-listener-daemon.pid"}) // awaitDaemonUp's marker
	s.launchDaemon(c)
	s.awaitDaemonUp(c, config)
	requireRefused("kill", "after a SIGKILL")
	requireRefused("term", "two restarts later")

	// Both files go while no daemon runs; a new one gets a saved number.
	s.sigDaemon(c, "TERM")
	s.Require().True(s.awaitDaemonDead(c, daemonShutdownTimeout), "daemon did not exit after SIGTERM")
	code, out := s.exec(c, []string{"bash", "-c", "cd " + drop + " && old=$(stat -c %i term kill) && unlink term && unlink kill && sync && " +
		"for i in $(seq 200); do echo mine > new$i; n=$(stat -c %i new$i); for o in $old; do [ $n = $o ] && mv new$i reused && exit 0; done; done; exit 1"})
	s.Require().Equalf(0, code, "fixture: no new file got a saved inode number: %s", out)
	s.launchDaemon(c)
	s.awaitDaemonUp(c, config)
	code, out = s.exec(c, []string{"cat", drop + "/reused"})
	s.Require().Equalf(0, code, "a new file with the number of one left behind is not guarded: %s", out)
	s.sigDaemon(c, "TERM")
	s.Require().True(s.awaitDaemonDead(c, daemonShutdownTimeout), "daemon did not exit after SIGTERM")
}

// awaitDaemonUpOrDead waits for the daemon either to start guarding resource (true) or to exit
// (false). Not any "guard started": the self-protection guards log theirs before a vault unlocks.
func (s *IntegrationSuite) awaitDaemonUpOrDead(c testcontainers.Container, resource string) bool {
	deadline := time.Now().Add(daemonShutdownTimeout)
	for time.Now().Before(deadline) {
		if strings.Contains(s.readDaemonLog(c), "guard started — guarding: "+resource) {
			return true
		}
		if code, _ := s.exec(c, []string{"sh", "-c", noLiveAppListenerProcs}); code == 0 {
			return false
		}
		time.Sleep(250 * time.Millisecond)
	}
	s.Require().Failf("daemon neither started nor exited", "log:\n%s", s.readDaemonLog(c))
	return false
}

// TestUninstall_DecryptImmutableAgentDir: uninstall's permanent decryption of a vault whose agent
// dir is immutable (root's unlink fails with EPERM) and holds a live socket must end with every file
// in plaintext at the vault path and nothing left behind; never with both copies gone.
func (s *IntegrationSuite) TestUninstall_DecryptImmutableAgentDir() {
	c := s.startContainer("ubuntu:latest", "linux/amd64", true, amd64Bin)
	defer c.Terminate(s.ctx)
	s.copyFscryptHarness(c)

	const marker = "DECRYPT-KEEPS-KEY-7A41"
	const mnt = "/mnt/fscrypt-dir"
	s.setupFscryptDirFilesystem(c, mnt) // skips the test if unsupported here
	defer s.exec(c, []string{"sh", "-c", "chattr -R -i -a " + mnt + " 2>/dev/null; umount " + mnt +
		" 2>/dev/null; " + s.loopDetach() + "; true"})

	vault := mnt + "/.ssh"
	s.exec(c, []string{"sh", "-c", fmt.Sprintf(
		"mkdir -p %s /etc/app-listener && printf '%s' > %s/id_test && printf 'Host *' > %s/config && "+
			"chmod 700 %s && head -c 32 /dev/zero > /etc/app-listener/fscrypt.key && "+
			"chmod 600 /etc/app-listener/fscrypt.key",
		vault, marker, vault, vault, vault)})
	s.harnessMigrate(c, vault)
	s.Require().True(s.harnessIsEncrypted(c, vault), "setup: the vault must be encrypted")

	out := s.harnessRun(c, "TestDecryptWithImmutableAgentDir", vault)
	s.Require().NotContains(out, "could not be fully deleted", "the flags must not block the cleanup")

	s.Require().False(s.harnessIsEncrypted(c, vault), "the vault must be decrypted")
	_, got := s.exec(c, []string{"cat", vault + "/id_test", vault + "/config", vault + "/agent/agent.log"})
	s.Require().Containsf(got, marker, "the key file must survive the decryption in plaintext")
	s.Require().Contains(got, "Host *")
	for _, leftover := range []string{".app_listener.decrypt", ".app_listener.ciphertext"} {
		code, _ := s.exec(c, []string{"test", "-e", vault + leftover})
		s.Require().NotEqualf(0, code, "%s must not be left behind", vault+leftover)
	}
}
