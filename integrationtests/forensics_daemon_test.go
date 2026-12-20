package integrationtests

import (
	"fmt"
	"regexp"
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
	forensicsEvasion = "/exploits/forensics_evasion"
)

// startForensicsDaemon starts a daemon guarding /protected that begins collecting dataset "it" at
// startup (APPLISTENER_TEST_FORENSICS_START, -tags ci), with env prepended to the command.
func (s *IntegrationSuite) startForensicsDaemon(env string) testcontainers.Container {
	c := s.startContainer("ubuntu:latest", "linux/amd64", true, amd64Bin)
	s.requireDistinctExes(c, fwdListed, fwdUnlisted)
	s.Require().NoError(c.CopyFileToContainer(s.ctx, absPath("./exploits/forensics_db_read"), forensicsExploit, 0o755))
	// The network probes' syscall tracepoints need tracefs, absent in a container by default.
	s.exec(c, []string{"sh", "-c", "mkdir -p /sys/kernel/tracing && mount -t tracefs tracefs /sys/kernel/tracing 2>/dev/null; true"})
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
	// The log line precedes the exit; until then its self guard still refuses forensics.db.
	code, out := s.exec(c, []string{"sh", "-c", "for i in $(seq 100); do pgrep -f '[a]pp-listener daemon' >/dev/null || " +
		"exit 0; sleep 0.1; done; exit 1"})
	s.Require().Equalf(0, code, "daemon still running 10s after shutdown complete: %s", out)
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
// enforcing and collecting its own events. Once the monitor, once the network monitor.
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
		"the network probe attach failure was not reported, log:\n%s", s.readDaemonLog(c))
	sealed = s.stopForensicsDaemon(c)
	s.Require().Containsf(sealed, "degraded: network)", "segment not marked degraded: %s", sealed)
}

var exeKeyLine = regexp.MustCompile(`(?m)^(MEMFD|SELFDEL):\d+:(\d+):(\d+)$`)

// exeKey parses forensics_evasion's "<MODE>:<pid>:<dev>:<ino>" line for mode. The pid is the
// container's, not the one the kernel records: queries key on the exe.
func (s *IntegrationSuite) exeKey(out, mode string) (dev, ino string) {
	for _, m := range exeKeyLine.FindAllStringSubmatch(out, -1) {
		if m[1] == mode {
			return m[2], m[3]
		}
	}
	s.Require().Failf("no exe key", "%s line missing: %s", mode, out)
	return "", ""
}

// forensicsCount runs a count query on the sealed forensics.db (the daemon is down: no self guard).
func (s *IntegrationSuite) forensicsCount(c testcontainers.Container, query string) string {
	code, out := s.exec(c, []string{"sh", "-c", "sqlite3 -readonly " + forensicsDB + " \"" + query + "\" 2>&1"})
	s.Require().Equalf(0, code, "query %s: %s", query, out)
	return strings.TrimSpace(out)
}

// forensicsRows lists the records of exe dev:ino, for a failure message.
func (s *IntegrationSuite) forensicsRows(c testcontainers.Container, dev, ino string) string {
	return s.forensicsCount(c, "select kind||' '||op||' '||path||' res='||resource||' file='||file_dev||':'||file_ino||"+
		"' ep='||endpoint||' hook='||hook from record_text where exe_dev="+dev+" and exe_ino="+ino)
}

// Collection attributes by the kernel's exe key, never a path. A memfd exe (no path names it) that
// touched /protected has its connect recorded; an exe unlinking itself outside every resource
// leaves a DELETE whose file key is its exe key (exe-self-delete's evidence).
func (s *IntegrationSuite) TestCollector_PathlessExeAttribution() {
	c := s.startForensicsDaemon("")
	defer c.Terminate(s.ctx)
	s.Require().NoError(c.CopyFileToContainer(s.ctx, absPath("./exploits/forensics_evasion"), forensicsEvasion, 0o755))
	code, out := s.exec(c, []string{"sh", "-c", "command -v sqlite3 >/dev/null 2>&1 || (timeout 120 apt-get update -qq && " +
		"DEBIAN_FRONTEND=noninteractive timeout 300 apt-get install -y -qq --no-install-recommends sqlite3 >/dev/null)"})
	s.Require().Equalf(0, code, "installing sqlite3: %s", out)
	s.Require().Truef(s.awaitLog(c, "12/12 probes/tracepoints attached", 10*time.Second),
		"the network probes did not all attach, log:\n%s", s.readDaemonLog(c))

	code, out = s.exec(c, []string{"sh", "-c", forensicsEvasion + " memfd /protected/secret 9 2>&1"})
	s.Require().Equalf(0, code, "memfd run: %s", out)
	mDev, mIno := s.exeKey(out, "MEMFD")
	code, out = s.exec(c, []string{"sh", "-c", "cp " + forensicsEvasion + " /tmp/selfdel && /tmp/selfdel selfdel " +
		"/protected/secret 2>&1 && test ! -e /tmp/selfdel"})
	s.Require().Equalf(0, code, "selfdel run: %s", out)
	dDev, dIno := s.exeKey(out, "SELFDEL")
	time.Sleep(2 * time.Second)
	sealed := s.stopForensicsDaemon(c)
	s.Require().Containsf(sealed, "degraded: none", "every probe should attach here: %s", sealed)

	s.Require().NotEqualf("0", s.forensicsCount(c, fmt.Sprintf("select count(*) from record_text where kind=3 "+
		"and exe_dev=%s and exe_ino=%s and resource='/protected'", mDev, mIno)),
		"the memfd exe's touch of /protected was not collected: %s", s.forensicsRows(c, mDev, mIno))
	s.Require().Equalf("1", s.forensicsCount(c, fmt.Sprintf("select count(*) from record_text where kind=2 "+
		"and op='CONNECT' and exe_dev=%s and exe_ino=%s and endpoint='127.0.0.1:9'", mDev, mIno)),
		"the memfd exe's connect after its touch was not recorded: %s\n%s", s.forensicsRows(c, mDev, mIno), s.readDaemonLog(c))
	s.Require().Equalf("1", s.forensicsCount(c, fmt.Sprintf("select count(*) from record_text where kind=1 "+
		"and op='DELETE' and exe_dev=%s and exe_ino=%s and file_dev=%s and file_ino=%s "+
		"and hook='vfs_unlink'", dDev, dIno, dDev, dIno)),
		"the exe's unlink of itself carries no kernel file key: %s", s.forensicsRows(c, dDev, dIno))
}

// A whitelisted reader that copies the secret outside every resource leaves that write in the
// dataset (the staging trail) and raises staging-write; a write by a process that touched nothing
// is not collected.
func (s *IntegrationSuite) TestCollector_TaintedWriteOutsideResources() {
	c := s.startForensicsDaemon("")
	defer c.Terminate(s.ctx)
	code, out := s.exec(c, []string{"sh", "-c", "command -v sqlite3 >/dev/null 2>&1 || (timeout 120 apt-get update -qq && " +
		"DEBIAN_FRONTEND=noninteractive timeout 300 apt-get install -y -qq --no-install-recommends sqlite3 >/dev/null)"})
	s.Require().Equalf(0, code, "installing sqlite3: %s", out)
	code, out = s.exec(c, []string{"sh", "-c", fwdListed + " SECRET /protected/secret > /tmp/stage && echo other > /tmp/other"})
	s.Require().Equalf(0, code, "staging copy: %s", out)
	time.Sleep(2 * time.Second)
	sealed := s.stopForensicsDaemon(c)

	staged := s.forensicsCount(c, "select count(*) from record_text where kind=1 and op='WRITE' and "+
		"path='/tmp/stage' and comm='grep' and file_ino != 0")
	s.Require().NotEqualf("0", staged, "grep's write of the secret to /tmp/stage was not collected: %s\n%s",
		s.forensicsCount(c, "select kind||' '||op||' '||path||' '||comm from record_text where path like '/tmp/%'"), sealed)
	s.Require().Equalf("0", s.forensicsCount(c, "select count(*) from record_text where path='/tmp/other'"),
		"an untainted shell's write was collected")
	s.Require().Containsf(s.readDaemonLog(c), "detectors=staging-write", "no staging-write finding; grep's rows:\n%s",
		s.forensicsCount(c, "select id||' '||kind||' '||op||' '||path||' bytes='||bytes||' n='||count||' out='||outcome||"+
			"' hook='||hook||' file='||file_ino from record_text where comm='grep' order by id"))
}
