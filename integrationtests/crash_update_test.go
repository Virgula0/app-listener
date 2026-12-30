package integrationtests

import (
	"strings"

	"github.com/moby/moby/api/types/container"
	"github.com/testcontainers/testcontainers-go"
)

// withInit gives the container an init that reaps, as a host has: sleep as pid 1 keeps a killed daemon as a zombie,
// which for the kernel still exists.
func withInit(req *testcontainers.ContainerRequest) {
	base := req.HostConfigModifier
	req.HostConfigModifier = func(hc *container.HostConfig) {
		if base != nil {
			base(hc)
		}
		init := true
		hc.Init = &init
	}
}

// fileVaultFixture seals /home/v/app/token, nobody's, and keeps nobody's copy of the ciphertext in /drop.
func (s *IntegrationSuite) fileVaultFixture(c testcontainers.Container, marker string) (file string) {
	const home = "/home/v"
	file = home + "/app/token"
	s.copyFscryptHarness(c)
	code, out := s.exec(c, []string{"sh", "-c", "mkdir -p /etc/app-listener /drop " + home + "/app && chmod 1777 /drop && " +
		"head -c 32 /dev/zero > /etc/app-listener/fscrypt.key && chmod 600 /etc/app-listener/fscrypt.key && echo " + marker + " > " + file})
	s.Require().Equalf(0, code, "fixture: %s", out)
	s.harnessMigrate(c, file)
	s.exec(c, []string{"chown", "-R", "65534:65534", home})
	out = s.nobody(c, "cp "+file+" /drop/copy && head -c4 /drop/copy")
	s.Require().Equal("ALFV", strings.TrimSpace(out), "fixture: the sealed file's owner can copy it")
	return file
}

// watchFor has nobody read file in a loop, through one descriptor, for a content that is there only for a moment.
// seen stops it and tells whether marker was.
func (s *IntegrationSuite) watchFor(c testcontainers.Container, file, marker string) (seen func() bool) {
	const reader = `open(F, "<", $ARGV[0]) or die "$!"; $| = 1; print "READING\n"; ` +
		`for (;;) { sysseek(F, 0, 0); sysread(F, $b, 4096); if ($b =~ /$ARGV[1]/) { print "LEAKED\n"; exit } }`
	s.exec(c, []string{"sh", "-c", nobodyRun + "timeout 120 perl -e '" + reader + "' " + file + " " + marker + " > /tmp/reader.log 2>&1 &"})
	log, ok := s.awaitOut(c, "cat /tmp/reader.log", "READING", daemonShutdownTimeout)
	s.Require().Truef(ok, "fixture: %s", log)
	return func() bool {
		s.exec(c, []string{"pkill", "perl"})
		_, log := s.exec(c, []string{"cat", "/tmp/reader.log"})
		return strings.Contains(log, "LEAKED")
	}
}

// A killed daemon's guards seal the ledger to every binary but its own: the one an update puts in its place takes
// over, wherever the lockdown and a reload before the crash left the pins.
func (s *IntegrationSuite) TestDaemon_StartsAfterCrashAndUpdate() {
	c := s.startContainer("ubuntu:latest", "linux/amd64", true, amd64Bin, withInit)
	defer c.Terminate(s.ctx)
	const marker, cfg = "CRASH-UPDATE-SECRET-4D07", "/tmp/daemon.conf" // outside /etc/app-listener, which the daemon guards
	file := s.fileVaultFixture(c, marker)
	s.exec(c, []string{"sh", "-c", "mkdir -p /r /added && echo " + marker + " | tee /r/secret > /added/secret"})
	conf := "[watch " + file + "]\nneed_encryption: true\n/usr/bin/grep\n\n[watch /r]\nneed_encryption: false\n/usr/bin/grep\n"
	write := func(conf string) { s.exec(c, []string{"sh", "-c", "cat > " + cfg + " <<'EOF'\n" + conf + "EOF"}) }
	// Not launchDaemon: its `trust add` needs the ledger a killed daemon's guards seal.
	start := func() {
		s.exec(c, []string{"sh", "-c", "rm -f /run/app-listener-daemon.pid; nohup /app-listener daemon --config " + cfg + " --headless > /tmp/daemon.log 2>&1 &"})
		s.awaitDaemonUp(c, conf)
	}
	lockdown := func() string {
		_, out := s.exec(c, []string{"sh", "-c", "/app-listener daemon --lockdown --config " + cfg + " 2>&1"})
		return out
	}

	for _, round := range []struct{ name, added, lockdown string }{
		{name: "the old binary locked down", lockdown: "old"},
		{name: "the new binary locks down, after a reload", added: "\n[watch /added]\nneed_encryption: false\n/usr/bin/grep\n", lockdown: "new"},
		{name: "no lockdown"},
	} {
		write(conf)
		start()
		if round.added != "" {
			write(conf + round.added)
			s.exec(c, []string{"sh", "-c", "kill -HUP $(cat /run/app-listener-daemon.pid)"})
			s.Require().Truef(s.awaitLog(c, "configuration reloaded from", daemonShutdownTimeout), "%s: %s", round.name, s.readDaemonLog(c))
		}
		s.sigDaemon(c, "KILL")
		s.Require().True(s.awaitDaemonDead(c, daemonShutdownTimeout), "the daemon did not die")
		if round.lockdown == "old" {
			lockdown()
		}
		s.exec(c, []string{"sh", "-c", "cp -p /app-listener /app-listener.new && mv /app-listener.new /app-listener"})
		_, out := s.exec(c, []string{"sh", "-c", "cat /etc/app-listener/binaries.db /r/secret 2>&1"})
		s.Require().Equalf(2, strings.Count(out, "Operation not permitted"), "%s: control: the killed daemon's guards hold: %s", round.name, out)
		if round.lockdown == "new" {
			out = lockdown()
			_, sealed := s.exec(c, []string{"/usr/bin/grep", "-c", "ALFV", file})
			s.Assert().Equalf("1", strings.TrimSpace(sealed), "%s: the updated binary must seal the file vault: %s", round.name, out)
		}

		start()
		for _, f := range []string{file, "/r/secret"} {
			_, out = s.exec(c, []string{"/usr/bin/grep", marker, f})
			s.Assert().Containsf(out, marker, "%s: %s must be readable by its program", round.name, f)
			_, out = s.exec(c, []string{"sh", "-c", "cat " + f + " 2>&1"})
			s.Assert().NotContainsf(out, marker, "%s: %s must be guarded", round.name, f)
		}
		_, out = s.exec(c, []string{"sh", "-c", "cat /etc/app-listener/binaries.db /etc/app-listener/fscrypt.key 2>&1"})
		s.Assert().Equalf(2, strings.Count(out, "Operation not permitted"), "%s: the daemon's own files must be sealed again", round.name)
		s.sigDaemon(c, "TERM")
		s.Require().True(s.awaitDaemonDead(c, daemonShutdownTimeout), "the daemon did not stop")
	}
}

// Bypass: the guard is on the file found at its attach, the unlock went by path. Whoever owns the directory above puts
// a copy of the sealed file there in between, and has it decrypted with no guard on it, until the start notices and stops.
func (s *IntegrationSuite) TestDaemon_Bypass_FileVaultSwappedBeforeUnlock() {
	const gate, marker = "/tmp/unlock-gate", "SWAPPED-FILE-VAULT-SECRET-93BE"
	c := s.startContainer("ubuntu:latest", "linux/amd64", true, amd64Bin, withInit, func(req *testcontainers.ContainerRequest) {
		req.Env["APPLISTENER_TEST_UNLOCK_GATE"] = gate
	})
	defer c.Terminate(s.ctx)
	file := s.fileVaultFixture(c, marker)
	conf := "[watch " + file + "]\nneed_encryption: true\n/usr/bin/grep\n"
	s.exec(c, []string{"sh", "-c", "cat > /etc/app-listener/daemon.conf <<'EOF'\n" + conf + "EOF"})
	s.launchDaemon(c)
	s.Require().True(s.awaitLog(c, "unlock paused", daemonShutdownTimeout), "the start must pause at its gate: %s", s.readDaemonLog(c))
	out := s.nobody(c, "cd /home/v && mv app app.real && mkdir app && cp /drop/copy app/token && echo SWAPPED")
	s.Require().Contains(out, "SWAPPED", "fixture: no section names the directory")
	seen := s.watchFor(c, file, marker)
	s.exec(c, []string{"touch", gate})

	s.Assert().True(s.awaitDaemonDead(c, daemonShutdownTimeout), "the start must be refused")
	s.Assert().Contains(s.readDaemonLog(c), "is not what its guard was attached to")
	s.Assert().False(seen(), "EXPLOITED: the copy was decrypted with no guard on it")
	s.Assert().NotContains(s.nobody(c, "cat /home/v/app.real/token"), marker, "the vault itself stays sealed")
	if s.T().Failed() {
		s.T().FailNow()
	}

	s.nobody(c, "cd /home/v && mv app app.copy && mv app.real app")
	s.exec(c, []string{"touch", gate})
	s.launchDaemon(c)
	s.awaitDaemonUp(c, conf)
	_, out = s.exec(c, []string{"/usr/bin/grep", marker, file})
	s.Assert().Contains(out, marker, "control: it unlocks once the vault is back")
	s.Assert().NotContains(s.nobody(c, "cat "+file), marker, "control: guarded")
	s.sigDaemon(c, "TERM")
	s.Require().True(s.awaitDaemonDead(c, daemonShutdownTimeout), "the daemon did not stop")
}

// Bypass: a lock first put back what the recovery sidecar holds. A copy of the sealed file planted as the sidecar was
// decrypted into the file by the unit's `daemon lockdown`, which runs with no guard on.
func (s *IntegrationSuite) TestDaemon_Bypass_FileVaultCopyAsSidecar() {
	c := s.startContainer("ubuntu:latest", "linux/amd64", true, amd64Bin, withInit)
	defer c.Terminate(s.ctx)
	const marker = "PLANTED-SIDECAR-SECRET-5F20"
	file := s.fileVaultFixture(c, marker)
	s.exec(c, []string{"sh", "-c", "cat > /etc/app-listener/daemon.conf <<'EOF'\n[watch " + file + "]\nneed_encryption: true\n/usr/bin/grep\nEOF"})
	seen := s.watchFor(c, file, marker)
	for range 5 {
		s.nobody(c, "cp /drop/copy "+file+".app_listener.recover")
		_, out := s.runLockdown(c)
		s.Require().Contains(out, "1 encryption root(s) locked", "fixture: the lockdown must reach the vault")
	}
	s.Assert().False(seen(), "EXPLOITED: the lockdown decrypted the planted copy")
	s.Assert().Equal("ALFV", strings.TrimSpace(s.nobody(c, "head -c4 "+file)), "the vault must end sealed")
}
