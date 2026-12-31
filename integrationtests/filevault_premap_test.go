package integrationtests

import "strings"

// Bypass: a file vault is unsealed in place, so whoever mapped the sealed file while no daemon ran saw the plaintext
// appear in the mapping: a page fault runs no LSM hook. Its owner must not be able to keep the daemon down that way.
func (s *IntegrationSuite) TestDaemon_Bypass_FileVaultMappedBeforeUnlock() {
	const marker = "PREMAPPED-FILE-VAULT-SECRET-7C31"
	c := s.startContainer("ubuntu:latest", "linux/amd64", true, amd64Bin, withInit)
	defer c.Terminate(s.ctx)
	s.copyFscryptHarness(c)
	s.Require().NoError(c.CopyFileToContainer(s.ctx, absPath("./exploits/premap"), "/premap", 0o755))
	s.setupFscryptDirFilesystem(c, "/home")
	const ext4, overlay = "/home/v/token", "/srv/v/token"
	files := []string{ext4, overlay}
	code, out := s.exec(c, []string{"sh", "-c", "mkdir -p /etc/app-listener /home/v /srv/v && head -c 32 /dev/zero > /etc/app-listener/fscrypt.key && " +
		"chmod 600 /etc/app-listener/fscrypt.key"})
	s.Require().Equalf(0, code, "fixture: %s", out)
	for _, f := range files {
		s.exec(c, []string{"sh", "-c", "echo " + marker + " > " + f})
		s.harnessMigrate(c, f)
	}
	s.exec(c, []string{"sh", "-c", "chown -R 65534:65534 /home/v /srv/v && chmod 640 " + strings.Join(files, " ")})
	stat := func() string {
		_, out := s.exec(c, append([]string{"stat", "-c", "%n %i %u:%g %a"}, files...))
		return out
	}

	section := func(f string) string { return "[watch " + f + "]\nneed_encryption: true\n/usr/bin/grep\n\n" }
	conf := section(ext4) + section(overlay)
	s.exec(c, []string{"sh", "-c", "cat > /etc/app-listener/daemon.conf <<'EOF'\n" + conf + "EOF"})

	for i, f := range files {
		log := "/tmp/premap" + string(rune('0'+i))
		s.exec(c, []string{"sh", "-c", nobodyRun + "/premap " + f + " " + marker + " > " + log + " 2>&1 &"})
		out, ok := s.awaitOut(c, "cat "+log, "MAPPED", daemonShutdownTimeout)
		s.Require().Truef(ok, "fixture: %s must be mapped while no daemon runs: %s", f, out)
	}
	s.launchDaemon(c)
	s.awaitDaemonUp(c, conf)
	check := func(f string) {
		_, out := s.exec(c, []string{"/usr/bin/grep", marker, f})
		s.Assert().Containsf(out, marker, "control: %s must be unlocked for its program", f)
		s.Assert().NotContainsf(s.nobody(c, "cat "+f), marker, "control: %s must be guarded", f)
	}
	check(ext4)
	check(overlay)
	_, out = s.exec(c, []string{"sh", "-c", "sleep 1; cat /tmp/premap0 /tmp/premap1"})
	s.Assert().NotContains(out, "LEAKED", "EXPLOITED: the plaintext showed up in a mapping older than the guard")

	s.sigDaemon(c, "TERM")
	s.Require().True(s.awaitDaemonDead(c, daemonShutdownTimeout), "the daemon did not stop")
	s.exec(c, []string{"pkill", "premap"})
	for _, f := range files {
		s.Assert().Equalf("ALFV", strings.TrimSpace(s.nobody(c, "head -c4 "+f)), "%s must end sealed, and its owner's", f)
	}
	before := stat()
	s.Assert().Equalf(2, strings.Count(before, " 65534:65534 640"), "owner and mode must be kept: %s", before)
	_, out = s.exec(c, []string{"sh", "-c", "ls -A /home/v /srv/v"})
	s.Assert().NotContains(out, ".new", "nothing may be left beside the vault")

	// Nothing has it open: unsealed in place, on its own inode.
	s.launchDaemon(c)
	s.awaitDaemonUp(c, conf)
	check(ext4)
	s.sigDaemon(c, "TERM")
	s.Require().True(s.awaitDaemonDead(c, daemonShutdownTimeout), "the daemon did not stop")
	s.Assert().Equal(strings.Split(before, "\n")[0], strings.Split(stat(), "\n")[0], "an unmapped file keeps its inode")
}

// The same for a section a reload adds, whose guard is attached beside the running ones.
func (s *IntegrationSuite) TestDaemon_Bypass_FileVaultMappedBeforeReload() {
	const marker, cfg = "PREMAPPED-RELOAD-SECRET-A2E8", "/tmp/daemon.conf" // outside /etc/app-listener, which the daemon guards
	c := s.startContainer("ubuntu:latest", "linux/amd64", true, amd64Bin, withInit)
	defer c.Terminate(s.ctx)
	file := s.fileVaultFixture(c, marker)
	s.Require().NoError(c.CopyFileToContainer(s.ctx, absPath("./exploits/premap"), "/premap", 0o755))
	conf := "[watch /r]\nneed_encryption: false\n/usr/bin/grep\n"
	s.exec(c, []string{"sh", "-c", "mkdir /r && cat > " + cfg + " <<'EOF'\n" + conf + "EOF\n" +
		"/app-listener trust add --yes --no-reload /usr/bin/grep; nohup /app-listener daemon --config " + cfg + " --headless > /tmp/daemon.log 2>&1 &"})
	s.awaitDaemonUp(c, conf)
	s.exec(c, []string{"sh", "-c", nobodyRun + "/premap " + file + " " + marker + " > /tmp/premap.log 2>&1 &"})
	out, ok := s.awaitOut(c, "cat /tmp/premap.log", "MAPPED", daemonShutdownTimeout)
	s.Require().Truef(ok, "fixture: %s", out)

	s.exec(c, []string{"sh", "-c", "printf '\\n[watch " + file + "]\\nneed_encryption: true\\n/usr/bin/grep\\n' >> " + cfg +
		" && kill -HUP $(cat /run/app-listener-daemon.pid)"})
	s.Require().Truef(s.awaitLog(c, "configuration reloaded from", daemonShutdownTimeout), "the reload: %s", s.readDaemonLog(c))
	_, out = s.exec(c, []string{"/usr/bin/grep", marker, file})
	s.Assert().Contains(out, marker, "control: unlocked for its program")
	s.Assert().NotContains(s.nobody(c, "cat "+file), marker, "control: guarded")
	_, out = s.exec(c, []string{"sh", "-c", "sleep 1; cat /tmp/premap.log"})
	s.Assert().NotContains(out, "LEAKED", "EXPLOITED: the plaintext showed up in a mapping older than the guard")
	s.sigDaemon(c, "TERM")
	s.Require().True(s.awaitDaemonDead(c, daemonShutdownTimeout), "the daemon did not stop")
	s.Assert().Equal("ALFV", strings.TrimSpace(s.nobody(c, "head -c4 "+file)), "it must end sealed, and its owner's")
}
