package integrationtests

import (
	"strings"
	"time"

	"github.com/testcontainers/testcontainers-go"
)

// Forensics collection fixtures: grep is whitelisted on /protected, sed is not (see forwardSetup).
const (
	forensicsConf    = "[watch /protected]\nneed_encryption: false\n" + fwdListed
	forensicsDir     = "/var/lib/app-listener/forensics"
	forensicsDB      = forensicsDir + "/forensics.db"
	forensicsExploit = "/exploits/forensics_db_read"
)

// startForensicsDaemon starts a daemon guarding /protected that begins collecting dataset "it" at
// startup (APPLISTENER_TEST_FORENSICS_START, -tags ci), with env prepended to the command.
func (s *IntegrationSuite) startForensicsDaemon(env string) testcontainers.Container {
	c := s.startContainer("ubuntu:latest", "linux/amd64", true, amd64Bin)
	s.requireDistinctExes(c, fwdListed, fwdUnlisted)
	s.Require().NoError(c.CopyFileToContainer(s.ctx, absPath("./exploits/forensics_db_read"), forensicsExploit, 0o755))
	s.exec(c, []string{"sh", "-c",
		"mkdir -p /protected /etc/app-listener && echo SECRET > /protected/secret && chmod 644 /protected/secret && " +
			"head -c 32 /dev/urandom > /etc/app-listener/fscrypt.key && chmod 600 /etc/app-listener/fscrypt.key && " +
			"cat > /etc/app-listener/daemon.conf <<'EOF'\n" + forensicsConf + "\nEOF"})
	s.confirmConfigBinaries(c)
	s.launchForensicsDaemon(c, env)
	return c
}

// launchForensicsDaemon starts the daemon on the written config with env and waits for its
// dataset to collect.
func (s *IntegrationSuite) launchForensicsDaemon(c testcontainers.Container, env string) {
	code, out := s.exec(c, []string{"sh", "-c", env + " APPLISTENER_TEST_FORENSICS_START=it nohup /app-listener daemon " +
		"--config /etc/app-listener/daemon.conf --headless > /tmp/daemon.log 2>&1 &"})
	s.Require().Equalf(0, code, "starting daemon: %s", out)
	s.awaitDaemonUp(c, forensicsConf)
	s.Require().Truef(s.awaitLog(c, "test: forensics dataset", 30*time.Second),
		"the dataset never started collecting, log:\n%s", s.readDaemonLog(c))
}

// stopForensicsDaemon stops the daemon and returns the line its collector logged on sealing.
func (s *IntegrationSuite) stopForensicsDaemon(c testcontainers.Container) string {
	s.exec(c, []string{"sh", "-c", "pkill -TERM -f 'app-listener daemon' || true"})
	s.Require().Truef(s.awaitLog(c, "shutdown complete", daemonShutdownTimeout),
		"daemon did not stop, log:\n%s", s.readDaemonLog(c))
	for line := range strings.SplitSeq(s.readDaemonLog(c), "\n") {
		if strings.Contains(line, "forensics: sealed segment") {
			return line
		}
	}
	s.Require().Failf("no sealed segment", "log:\n%s", s.readDaemonLog(c))
	return ""
}

// forensics.db is created only under the daemon's self guard: a root process that is not the
// app-listener binary can't stat, read or create anything there while the daemon runs; the
// exploit reads the same file once the daemon is down (it works, the file is real).
func (s *IntegrationSuite) TestSelfGuard_ForensicsDBDenied() {
	c := s.startForensicsDaemon("")
	defer c.Terminate(s.ctx)
	s.Require().Truef(s.awaitLog(c, "self-protection: guarding "+forensicsDir, 10*time.Second),
		"the forensics directory was never self-guarded, log:\n%s", s.readDaemonLog(c))

	code, out := s.exec(c, []string{"sh", "-c", forensicsExploit + " " + forensicsDB + " " + forensicsDB + "-journal 2>&1"})
	s.Require().Equalf(2, code, "a foreign root process must be refused forensics.db: %s", out)
	s.Require().NotContainsf(out, "READ:", "forensics.db content leaked: %s", out)
	code, out = s.exec(c, []string{"sh", "-c", "cat " + forensicsDB + " 2>&1"})
	s.Require().NotEqualf(0, code, "cat forensics.db: %s", out)
	s.Require().Containsf(out, "Operation not permitted", "cat forensics.db: %s", out)
	code, out = s.exec(c, []string{"sh", "-c", "touch " + forensicsDir + "/planted 2>&1"})
	s.Require().NotEqualf(0, code, "a file was planted in the forensics dir: %s", out)

	// Collection works beside the guard: a whitelisted read and a denial are recorded.
	s.requireRead(c, listedRead, true, "grep is whitelisted")
	s.requireRead(c, unlistedRead, false, "sed is not")
	time.Sleep(2 * time.Second)
	sealed := s.stopForensicsDaemon(c)
	s.Require().NotContainsf(sealed, "(0 rows", "nothing was collected: %s", sealed)
	s.Require().Containsf(sealed, "degraded: none", "the real probes should attach here: %s\n%s", sealed,
		s.readDaemonLog(c))

	code, out = s.exec(c, []string{"sh", "-c", forensicsExploit + " " + forensicsDB + " 2>&1"})
	s.Require().Equalf(0, code, "with the daemon down the exploit must read the file: %s", out)
	s.Require().Containsf(out, "READ:"+forensicsDB+":16:53514c69746520666f726d6174203300", "not an sqlite database: %s", out)
}

// A probe that won't attach degrades the segment (recorded and logged); the guard keeps
// enforcing and collecting its own events. Once the monitor, once the network monitor (named from
// the monitor's lineage: a container's pids aren't in the daemon's /proc).
func (s *IntegrationSuite) TestCollector_ProbeAttachFailKeepsGuard() {
	c := s.startForensicsDaemon("APPLISTENER_TEST_FORENSICS_FAIL=monitor")
	defer c.Terminate(s.ctx)
	s.Require().Truef(s.awaitLog(c, "forensics: monitor probes unavailable", 10*time.Second),
		"the monitor failure was not reported, log:\n%s", s.readDaemonLog(c))
	s.requireRead(c, unlistedRead, false, "sed while the monitor is down")
	s.requireRead(c, listedRead, true, "grep while the monitor is down")
	s.Require().Truef(s.awaitLog(c, "DAEMON DENIED  op=OPEN  comm=sed", 10*time.Second),
		"the guard stopped reporting denials:\n%s", s.readDaemonLog(c))
	sealed := s.stopForensicsDaemon(c)
	s.Require().Containsf(sealed, "degraded: monitor)", "segment not marked degraded: %s", sealed)
	s.Require().NotContainsf(sealed, "(0 rows", "the guard tap's events were not collected: %s", sealed)

	s.exec(c, []string{"sh", "-c", "rm -f /run/app-listener-daemon.pid; : > /tmp/daemon.log"})
	s.launchForensicsDaemon(c, "APPLISTENER_TEST_FORENSICS_FAIL=network")
	s.requireRead(c, unlistedRead, false, "sed while the network monitor is down")
	s.requireRead(c, listedRead, true, "grep while the network monitor is down")
	s.Require().Truef(s.awaitLog(c, "forensics: network probes unavailable", 10*time.Second),
		"grep touched /protected but no network probe attach was tried, log:\n%s", s.readDaemonLog(c))
	sealed = s.stopForensicsDaemon(c)
	s.Require().Containsf(sealed, "degraded: network)", "segment not marked degraded: %s", sealed)
}
