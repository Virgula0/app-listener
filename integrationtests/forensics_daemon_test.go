package integrationtests

import (
	"encoding/json/v2"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/testcontainers/testcontainers-go"

	"github.com/Virgula0/app-listener/cmd/functions/editprotected"
	"github.com/Virgula0/app-listener/internal/forensics"
	"github.com/Virgula0/app-listener/internal/forensics/doc"
	"github.com/Virgula0/app-listener/internal/forensics/rules"
	"github.com/Virgula0/app-listener/internal/forensics/wire"
	ebpf "github.com/Virgula0/app-listener/internal/infrastructure"
)

// Forensics collection fixtures: grep is whitelisted on /protected, sed is not (see forwardSetup).
const (
	forensicsConf    = "[watch /protected]\nneed_encryption: false\n" + fwdListed
	forensicsDir     = "/var/lib/app-listener/forensics"
	forensicsDB      = forensicsDir + "/forensics.db"
	forensicsExploit = "/exploits/forensics_db_read"
	forensicsEvasion = "/exploits/forensics_evasion"
)

// startForensicsDaemon starts a daemon guarding /protected that begins collecting a dataset at
// startup (APPLISTENER_TEST_FORENSICS_START, -tags ci), with env prepended to the command.
func (s *IntegrationSuite) startForensicsDaemon(env string) testcontainers.Container {
	c := s.forensicsContainer()
	s.launchForensicsDaemon(c, forensicsConf, env)
	return c
}

// forensicsContainer is startForensicsDaemon's container, its daemon not started yet.
func (s *IntegrationSuite) forensicsContainer() testcontainers.Container {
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
	return c
}

func (s *IntegrationSuite) installSqlite(c testcontainers.Container) {
	code, out := s.exec(c, []string{"sh", "-c", "command -v sqlite3 >/dev/null 2>&1 || (timeout 120 apt-get update -qq && " +
		"DEBIAN_FRONTEND=noninteractive timeout 300 apt-get install -y -qq --no-install-recommends sqlite3 >/dev/null)"})
	s.Require().Equalf(0, code, "installing sqlite3: %s", out)
}

// launchForensicsDaemon starts the daemon on the written config conf with env and waits for its
// dataset to collect.
func (s *IntegrationSuite) launchForensicsDaemon(c testcontainers.Container, conf, env string) {
	code, out := s.exec(c, []string{"sh", "-c", env + " APPLISTENER_TEST_FORENSICS_START=it-$(date +%s%N) nohup /app-listener daemon " +
		"--config /etc/app-listener/daemon.conf --headless > /tmp/daemon.log 2>&1 &"})
	s.Require().Equalf(0, code, "starting daemon: %s", out)
	s.awaitDaemonUp(c, conf)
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
	s.launchForensicsDaemon(c, forensicsConf, "APPLISTENER_TEST_FORENSICS_FAIL=network")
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

// A process-gate denial names the denied caller's executable. The caller here is a shell older than the
// dataset, so no lineage record names it either: with no exe in the event its network activity
// couldn't be watched, and the segment was degraded.
func (s *IntegrationSuite) TestCollector_ProcessGateDenialNamesCaller() {
	c := s.forensicsContainer()
	defer c.Terminate(s.ctx)
	s.installSqlite(c)
	s.startDriver(c)
	s.launchForensicsDaemon(c, forensicsConf, "")
	// grep holds the secret, then waits on a fifo: a tainted process for the shell to inspect.
	code, out := s.exec(c, []string{"sh", "-c", "mkfifo /tmp/hold && (exec 9<>/tmp/hold; exec " + fwdListed +
		" -h . /protected/secret /tmp/hold > /tmp/held 2>&1) & for i in $(seq 100); do p=$(pgrep -xo grep) && break; " +
		"sleep 0.1; done; sleep 0.5; echo $p > /tmp/victim; test -n \"$p\""})
	s.Require().Equalf(0, code, "no tainted process: %s", out)
	code, out = s.drive(c, "gate", "cd /proc/$(cat /tmp/victim)/cwd && return 9; true")
	s.Require().Equalf(0, code, "the tainted process was open to inspection: %s", out)
	s.Require().Containsf(out, "can't cd", "not refused by the guard: %s", out)
	time.Sleep(2 * time.Second)
	_, exe := s.exec(c, []string{"sh", "-c", "stat -Lc '%Hd %Ld %i' /proc/$(pgrep -f '^sh /tmp/driver.sh')/exe"})
	s.exec(c, []string{"pkill", "-x", "grep"})
	sealed := s.stopForensicsDaemon(c)

	var major, minor uint32
	var ino uint64
	_, err := fmt.Sscan(exe, &major, &minor, &ino)
	s.Require().NoErrorf(err, "the shell's exe: %s", exe)
	denials := "select count(*) from record_text where kind=3 and op='PTRACE' and outcome=2 and comm='sh'"
	s.Require().NotEqual("0", s.forensicsCount(c, denials), "the denial was not recorded")
	s.Require().Equalf("0", s.forensicsCount(c, fmt.Sprintf("%s and not (exe_dev=%d and exe_ino=%d)", denials,
		ebpf.KernelDev(major, minor), ino)), "the denial doesn't name the shell (%s): %s", exe, s.forensicsCount(c,
		"select op||' '||path||' exe='||exe_dev||':'||exe_ino from record_text where kind=3 and comm='sh'"))
	s.Require().Containsf(sealed, "degraded: none", "the caller's exe was not watched: %s", sealed)
}

// Collection attributes by the kernel's exe key, never a path. A memfd exe (no path names it) that
// touched /protected has its connect recorded; an exe unlinking itself outside every resource
// leaves a DELETE whose file key is its exe key (exe-self-delete's evidence).
func (s *IntegrationSuite) TestCollector_PathlessExeAttribution() {
	c := s.startForensicsDaemon("")
	defer c.Terminate(s.ctx)
	s.Require().NoError(c.CopyFileToContainer(s.ctx, absPath("./exploits/forensics_evasion"), forensicsEvasion, 0o755))
	s.installSqlite(c)
	s.Require().Truef(s.awaitLog(c, "11/11 probes/tracepoints attached", 10*time.Second),
		"the network probes did not all attach, log:\n%s", s.readDaemonLog(c))

	code, out := s.exec(c, []string{"sh", "-c", forensicsEvasion + " memfd /protected/secret 9 2>&1"})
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
	s.installSqlite(c)
	code, out := s.exec(c, []string{"sh", "-c", fwdListed + " SECRET /protected/secret > /tmp/stage && echo other > /tmp/other"})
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

// The jailed worker (internal/forensics/sandbox): what every thread holds, that each layer refuses
// on its own, that a failed step never runs the worker, and that the models fit inside.
func (s *IntegrationSuite) TestScorer_RunsUnprivileged() {
	c := s.startContainer("ubuntu:latest", "linux/amd64", true, sandboxTestAmd64Bin)
	defer c.Terminate(s.ctx)
	code, out := s.exec(c, []string{"sh", "-c",
		"APPLISTENER_SANDBOX_HARNESS=1 /app-listener -test.v -test.timeout 60s -test.run '^TestJailHarness$' 2>&1"})
	s.Require().Equalf(0, code, "sandbox harness: %s", out)
	for _, sub := range []string{"TestRunsUnprivileged", "TestLayersIndependent", "TestFailedStepNeverRuns",
		"TestModelsFitInside", "TestYieldsToTheDaemon", "TestX32CallKills", "TestRefusedOutsideNamespaces", "TestStopReportsCrash",
		"TestFetchKeepsOnlyTheNetwork"} {
		s.Require().Containsf(out, "--- PASS: TestJailHarness/"+sub, "%s did not run: %s", sub, out)
	}
}

// The daemon scores in a jailed worker under its own guards. A sample that crashes the worker is
// reported unscored and degrades scoring; the others are scored, and the guard keeps denying and
// collecting.
func (s *IntegrationSuite) TestScorer_CrashDegradesNotEnforcement() {
	c := s.startForensicsDaemon("APPLISTENER_TEST_FORENSICS_SCORER=ok")
	defer c.Terminate(s.ctx)
	s.Require().Truef(s.awaitLog(c, "test: scorer results rarity,rarity,rarity", 20*time.Second),
		"control: scoring failed, log:\n%s", s.readDaemonLog(c))
	s.Require().NotContains(s.readDaemonLog(c), "scoring degraded")
	s.stopForensicsDaemon(c)

	s.exec(c, []string{"sh", "-c", "rm -f /run/app-listener-daemon.pid; : > /tmp/daemon.log"})
	s.launchForensicsDaemon(c, forensicsConf, "APPLISTENER_TEST_FORENSICS_SCORER=crash")
	s.Require().Truef(s.awaitLog(c, "test: scorer results rarity,unscored,rarity", 20*time.Second),
		"the crash was not isolated to its sample, log:\n%s", s.readDaemonLog(c))
	s.Require().Containsf(s.readDaemonLog(c), "injected scorer crash", "log:\n%s", s.readDaemonLog(c))
	s.requireRead(c, unlistedRead, false, "sed after the scorer crashed")
	s.requireRead(c, listedRead, true, "grep after the scorer crashed")
	code, out := s.exec(c, []string{"sh", "-c", "ps -eo stat,args | grep '[a]pp-listener-worker:' | grep -v '^Z'"})
	s.Require().NotEqualf(0, code, "a worker outlived its batch: %s", out)
	time.Sleep(2 * time.Second)
	sealed := s.stopForensicsDaemon(c)
	s.Require().NotContainsf(sealed, "(0 rows", "collection stopped: %s", sealed)
}

// Stealer replay fixtures: the whitelisted copy of the exploit is the compromised tool, the
// unwhitelisted original its helper. Ports are fixed: novelty is judged per endpoint string.
const (
	replayKey     = "/root/.ssh/id_ed25519"
	replayStealer = "/tmp/stealer"
	replayHelper  = "/exploits/stealer_replay"
	replayConf    = "[watch /root/.ssh]\nneed_encryption: false\n" + replayStealer
	replayKnown   = "127.0.0.1:47001"
	replayNew     = "127.0.0.1:47002"
)

// replayClasses maps stealer_replay's bypass ops to the bypass class their denial is reported as.
// The guard can't tell process_vm_readv from ptrace: both reach only ptrace_access_check.
var replayClasses = map[string]string{
	"sendfile": rules.ClassCopy, "io_uring": rules.ClassIOUring, "process_vm_readv": rules.ClassPtrace,
	"proc_mem": rules.ClassProcessVM, "handle": rules.ClassHandle,
}

var (
	replayDataset = regexp.MustCompile(`test: forensics dataset (\S+) collecting`)
	replayOp      = regexp.MustCompile(`(?m)^(\w+)=(denied|ok|unavailable)`)
	replayRead    = regexp.MustCompile(`(?m)^READ:(\d+)$`)
)

// startReplayDaemon starts a collecting daemon (env prepended) guarding /root/.ssh (whitelist: the
// stealer copy) with an edit-protected password, so the forensics CLI can drive the dataset.
func (s *IntegrationSuite) startReplayDaemon(env string) (testcontainers.Container, string) {
	return s.startReplayDaemonOn(env, replayConf, "true")
}

// startReplayDaemonOn is startReplayDaemon with another daemon.conf, whose files setup makes.
func (s *IntegrationSuite) startReplayDaemonOn(env, conf, setup string) (testcontainers.Container, string) {
	hash, err := editprotected.Hash(forwardPassword, editprotected.OriginInstall)
	s.Require().NoError(err)
	c := s.startContainer("ubuntu:latest", "linux/amd64", true, amd64Bin)
	s.Require().NoError(c.CopyFileToContainer(s.ctx, absPath("./exploits/stealer_replay"), replayHelper, 0o755))
	s.exec(c, []string{"sh", "-c", "mkdir -p /sys/kernel/tracing && mount -t tracefs tracefs /sys/kernel/tracing 2>/dev/null; true"})
	s.installSqlite(c)
	s.exec(c, []string{"sh", "-c",
		"mount -t tmpfs -o mode=0700 tmpfs /root && " + // overlayfs has no file handles
			"cp " + replayHelper + " " + replayStealer + " && mkdir -p /root/.ssh /etc/app-listener && chmod 700 /root/.ssh && " +
			"head -c 300 /dev/urandom | base64 > " + replayKey + " && chmod 600 " + replayKey + " && " +
			"head -c 32 /dev/urandom > /etc/app-listener/fscrypt.key && chmod 600 /etc/app-listener/fscrypt.key && " +
			"printf '%s\\n' " + shQuote(hash) + " > /etc/app-listener/edit-auth.hash && chmod 600 /etc/app-listener/edit-auth.hash && " +
			"cat > /etc/app-listener/daemon.conf <<'EOF'\n" + conf + "\nEOF"})
	code, out := s.exec(c, []string{"sh", "-c", "(" + setup + ") 2>&1"})
	s.Require().Equalf(0, code, "setup: %s", out)
	s.requireDistinctExes(c, replayStealer, replayHelper)
	s.confirmConfigBinaries(c)
	s.startDriver(c)
	s.launchForensicsDaemon(c, conf, env)
	s.Require().Truef(s.awaitLog(c, "edit-protected control socket ready", 20*time.Second),
		"control socket never came up, log:\n%s", s.readDaemonLog(c))
	s.Require().Truef(s.awaitLog(c, "11/11 probes/tracepoints attached", 10*time.Second),
		"the network probes did not all attach, log:\n%s", s.readDaemonLog(c))
	m := replayDataset.FindStringSubmatch(s.readDaemonLog(c))
	s.Require().NotNilf(m, "no dataset id, log:\n%s", s.readDaemonLog(c))
	return c, m[1]
}

// forensicsCLI runs `app-listener forensics <args>` with the password from the ci-only env.
func (s *IntegrationSuite) forensicsCLI(c testcontainers.Container, args string) string {
	code, out := s.exec(c, []string{"sh", "-c", "APPLISTENER_TEST_FORENSICS_PASSWORD=" + forwardPassword +
		" /app-listener forensics " + args + " 2>/tmp/cli.err; rc=$?; cat /tmp/cli.err >&2; exit $rc"})
	s.Require().Equalf(0, code, "forensics %s: %s\ndaemon:\n%s", args, out, s.readDaemonLog(c))
	return out
}

var (
	snapshotHash = regexp.MustCompile(`\b[0-9a-f]{64}\b`)
	rareEpisode  = regexp.MustCompile(`(?m)^0\.\d{4}  \S+ \S+  (\S+)\n +(.*)$`) // id, lineage
)

// `forensics model review` and `train` through the real CLI, daemon and jail, while the dataset goes
// on collecting: the model is stored without the excluded episode, the guard denies all along, and no
// worker is left.
func (s *IntegrationSuite) TestTrain_ModelFittedInJail() {
	s.skipIfHostCollects()
	c, _ := s.startReplayDaemon("")
	defer c.Terminate(s.ctx)
	// Spread out: the newest fifth of the time calibrates, so it needs episodes too.
	code, out := s.exec(c, []string{"sh", "-c", "for i in $(seq 120); do " + replayStealer + " contact " + replayKey +
		" 47001 || exit 1; sleep 0.15; done 2>&1 | tail -5"})
	s.Require().Equalf(0, code, "baseline: %s", out)
	time.Sleep(time.Second)
	s.forensicsCLI(c, "dataset baseline stop")
	hash := snapshotHash.FindString(s.forensicsCLI(c, "dataset ls"))
	s.Require().NotEmpty(hash, "no snapshot hash in dataset ls")

	review := s.forensicsCLI(c, "model review "+hash[:12]+" --top 3")
	rare := rareEpisode.FindAllStringSubmatch(review, -1)
	s.Require().Lenf(rare, 3, "review: %s", review)
	// Which ones they are is the host's: its processes are recorded too.
	s.Require().Containsf(review, "the snapshot's other episodes", "no reasons: %s", review)

	code, out = s.exec(c, []string{"sh", "-c", "APPLISTENER_TEST_FORENSICS_PASSWORD=" + forwardPassword +
		" /app-listener forensics model train " + hash + " --name jailed --exclude " + shQuote(rare[0][1]) + " >/tmp/train 2>&1 & p=$!; " +
		"n=0; while kill -0 $p 2>/dev/null; do cat " + replayKey + " 2>/dev/null && echo LEAKED; n=$((n+1)); sleep 0.05; done; " +
		"wait $p; rc=$?; cat /tmp/train; echo reads=$n; exit $rc"})
	s.Require().Equalf(0, code, "model train: %s\ndaemon:\n%s", out, s.readDaemonLog(c))
	s.Require().NotContainsf(out, "LEAKED", "an unlisted read got through during the training: %s", out)
	s.Require().NotContainsf(out, "reads=0", "nothing was read during the training: %s", out)
	s.Require().Containsf(out, "trained model jailed", "%s", out)
	s.Require().Containsf(out, "1 excluded", "%s", out)
	s.T().Logf("%s\n%s", review, out)

	code, out = s.exec(c, []string{"sh", "-c", "ps -eo stat,args | grep '[a]pp-listener-worker:' | grep -v '^Z'"})
	s.Require().NotEqualf(0, code, "a worker outlived the training: %s", out)
	code, _ = s.exec(c, []string{"sh", "-c", "cat " + replayKey})
	s.Require().NotEqual(0, code, "an unlisted read got through after the training")
	s.Require().Contains(s.forensicsCLI(c, "dataset ls"), "collecting", "collection stopped")
	s.stopForensicsDaemon(c) // the database is self-guarded until then
	s.Require().Equalf("jailed|0", s.forensicsCount(c, "select name, loaded from models"), "only the training stores a model")
}

// A model trained and loaded through the real CLI scores live activity in the jail: a denied read no
// rule reports becomes a finding, while the guard goes on denying; the stealer's finding gets the
// model's scores. A daemon restart keeps the model loaded and scoring.
func (s *IntegrationSuite) TestDaemon_LoadedModelEmitsFinding() {
	s.skipIfHostCollects()
	c, ds := s.startReplayDaemon("")
	defer c.Terminate(s.ctx)
	code, out := s.exec(c, []string{"sh", "-c", "for i in $(seq 120); do " + replayStealer + " contact " + replayKey +
		" 47001 || exit 1; sleep 0.15; done 2>&1 | tail -5"})
	s.Require().Equalf(0, code, "baseline: %s", out)
	time.Sleep(time.Second)
	trained := s.trainAndLoad(c, "live", nil)
	s.Require().Containsf(trained, "association rules", "the program always connects after its read: %s", trained)
	s.Require().Containsf(trained, "20 excluded", "%s", trained)

	denied := func(reader string) {
		code, _ := s.exec(c, []string{"sh", "-c", reader})
		s.Require().NotEqualf(0, code, "an unlisted read got through: %s", reader)
	}
	denied("cat " + replayKey)
	code, out = s.exec(c, []string{"sh", "-c", replayStealer + " show " + replayKey + " | wc -c"})
	s.Require().Equalf(0, code, "show: %s", out)
	code, out = s.exec(c, []string{"sh", "-c", replayStealer + " steal " + replayKey + " /tmp/stage " + replayHelper +
		" 47001 47002 2>&1"})
	s.Require().Equalf(0, code, "replay: %s", out)
	time.Sleep(2 * time.Second)
	s.forensicsCLI(c, "dataset stop") // scores what is still open
	ls := s.forensicsCLI(c, "findings ls")
	s.Require().Regexpf(`(?m)medium +model +p[\d.]+ +unmarked +cat: .*attempted`, ls, "no finding of the model alone\n%s\ndaemon:\n%s",
		trained, s.readDaemonLog(c))
	s.Require().Regexpf(`(?m) rule,model +p[\d.]+ `, ls, "the stealer's finding has no scores\ndaemon:\n%s", s.readDaemonLog(c))
	s.Require().Contains(s.readDaemonLog(c), "DAEMON FINDING")
	before := strings.Count(ls, "\n")
	why := s.replayFindings(c, ds).why
	s.Require().Regexpf(`assoc: .*(?:EXEC \S*stealer|stealer \w+ /root/\.ssh).*, but no \S*stealer CONNECT 127\.0\.0\.0/24:47001: they came together in \d+ of \d+`,
		why, "the program printed the key and did not connect, and no finding says so")

	s.stopForensicsDaemon(c)
	s.Require().Equal("live|1", s.forensicsCount(c, "select name, loaded from models"))
	s.launchForensicsDaemon(c, replayConf, "") // collects a new dataset: the model scores that one too
	s.Require().Truef(s.awaitLog(c, "edit-protected control socket ready", 20*time.Second), "log:\n%s", s.readDaemonLog(c))
	s.forensicsCLI(c, "dataset baseline stop")
	s.awaitModel(c)
	denied("sh -c 'read x < " + replayKey + "'")
	time.Sleep(2 * time.Second)
	s.forensicsCLI(c, "dataset stop")
	after := s.forensicsCLI(c, "findings ls")
	s.Require().Greaterf(strings.Count(after, "\n"), before, "nothing was scored after the restart: %s\ndaemon:\n%s", after,
		s.readDaemonLog(c))
	s.T().Logf("%s\n%s", after, s.forensicsCLI(c, "model ls"))
	code, out = s.exec(c, []string{"sh", "-c", "ps -eo stat,args | grep '[a]pp-listener-worker:' | grep -v '^Z'"})
	s.Require().NotEqualf(0, code, "a worker outlived its batch: %s", out)
	s.forensicsCLI(c, "model unload live")
	s.forensicsCLI(c, "model rm live")
}

// trainAndLoad ends the collecting dataset's baseline, trains model name on it as a user is told to,
// loads it and returns what the training printed. known are the programs whose rare episodes stay in.
func (s *IntegrationSuite) trainAndLoad(c testcontainers.Container, name string, known []string) string {
	s.forensicsCLI(c, "dataset baseline stop")
	hash := snapshotHash.FindString(s.forensicsCLI(c, "dataset ls"))
	s.Require().NotEmpty(hash, "no snapshot hash in dataset ls")
	// So short a baseline calibrates on seconds: one oddity in them, like the exec of the CLI itself,
	// would put the threshold above everything. Leave out what stands out, as a user is told to.
	train := "model train " + hash + " --name " + name
	top := " --top 20"
	if len(known) > 0 {
		top = " --top 100" // everything unknown goes, however far down the known ones push it
	}
	for _, m := range rareEpisode.FindAllStringSubmatch(s.forensicsCLI(c, "model review "+hash+top), -1) {
		if slices.ContainsFunc(known, func(exe string) bool { return strings.HasSuffix(m[2], exe) }) {
			continue
		}
		train += " --exclude " + shQuote(m[1])
	}
	trained := s.forensicsCLI(c, train)
	s.Require().Contains(s.forensicsCLI(c, "model ls"), "not loaded")
	s.Require().Contains(s.forensicsCLI(c, "model load "+name), "loaded model "+name)
	s.awaitModel(c)
	return trained
}

// awaitModel waits until the loaded model has read its baseline.
func (s *IntegrationSuite) awaitModel(c testcontainers.Container) {
	var ls string
	for range 60 {
		if ls = s.forensicsCLI(c, "model ls"); strings.Contains(ls, wire.ModelIdle) || strings.Contains(ls, wire.ModelScoring) {
			return
		}
		time.Sleep(500 * time.Millisecond)
	}
	s.Require().Failf("the model never got ready", "%s\ndaemon:\n%s", ls, s.readDaemonLog(c))
}

func replayFinding(r *doc.DatasetReport, detector string) *doc.FindingSummary {
	for i := range r.Findings {
		for _, reason := range r.Findings[i].Reasons {
			if reason.Detector == detector {
				return &r.Findings[i]
			}
		}
	}
	return nil
}

func replayReason(f *doc.FindingSummary, detector string) doc.Reason {
	for _, r := range f.Reasons {
		if r.Detector == detector {
			return r
		}
	}
	return doc.Reason{}
}

// 1.17: a whitelisted tool reads the ~/.ssh key, stages and archives it and sends the archive to
// an endpoint the baseline never saw it contact, then its unwhitelisted helper tries to read the key
// around the guard. The findings cite the exact records: the read's size, the KTime interval to the
// connect, and each denied bypass attempt; the endpoint the baseline taught is not flagged.
func (s *IntegrationSuite) TestForensics_DetectsStealerReplay() {
	s.skipIfHostCollects()
	c, dataset := s.startReplayDaemon("")
	defer c.Terminate(s.ctx)

	code, out := s.exec(c, []string{"sh", "-c", replayStealer + " contact " + replayKey + " 47001 2>&1"})
	s.Require().Equalf(0, code, "baseline contact: %s", out)
	time.Sleep(2 * time.Second)
	s.forensicsCLI(c, "dataset baseline stop")

	code, out = s.exec(c, []string{"sh", "-c", replayStealer + " steal " + replayKey + " /tmp/stage " + replayHelper +
		" 47001 47002 2>&1"})
	s.Require().Equalf(0, code, "replay: %s", out)
	m := replayRead.FindStringSubmatch(out)
	s.Require().NotNilf(m, "no READ line: %s", out)
	keySize := m[1]
	var classes []string
	for _, op := range replayOp.FindAllStringSubmatch(out, -1) {
		s.Require().NotEqualf("ok", op[2], "%s read the key around the guard: %s", op[1], out)
		if c := replayClasses[op[1]]; op[2] == "denied" && !slices.Contains(classes, c) {
			classes = append(classes, c)
		}
	}
	slices.Sort(classes)
	s.Require().GreaterOrEqualf(len(classes), rules.DefaultMinBypassClasses, "too few attempts were denied: %s", out)
	time.Sleep(2 * time.Second)
	s.forensicsCLI(c, "dataset stop")
	s.Require().Containsf(s.readDaemonLog(c), "DAEMON DENIED", "no denial was logged:\n%s", s.readDaemonLog(c))

	var report doc.DatasetReport
	s.forensicsCLI(c, "report dataset "+dataset+" --format json -o /tmp/report.json")
	_, raw := s.exec(c, []string{"cat", "/tmp/report.json"})
	s.Require().NoErrorf(json.Unmarshal([]byte(raw), &report), "report dataset: %s", raw)
	s.Require().Truef(report.Integrity.Verified, "the dataset does not verify: %+v", report.Integrity)
	findings, _ := json.Marshal(report.Findings)
	// Down from here: the cited rows are read straight from forensics.db.
	s.stopForensicsDaemon(c)
	rows := s.forensicsCount(c, "select id||' '||kind||' '||op||' '||pid||' '||start_time||' w='||wall||' k='||ktime||"+
		"' '||comm||' '||path||' '||endpoint||' out='||outcome||' hook='||hook||' reason='||reason||' n='||count "+
		"from record_text where comm like 'stealer%' order by wall, id")

	s.Require().NotEqualf("0", s.forensicsCount(c, "select count(*) from record_text where op='PROC_MEM' and comm like 'stealer%'"),
		"the refused /proc/<pid>/mem open was not recorded as PROC_MEM:\n%s", rows)

	exfil := replayFinding(&report, rules.DetectorSecretThenNewEndpoint)
	s.Require().NotNilf(exfil, "no %s finding: %s\ndaemon:\n%s", rules.DetectorSecretThenNewEndpoint, findings, s.readDaemonLog(c))
	reason := replayReason(exfil, rules.DetectorSecretThenNewEndpoint)
	s.Require().Lenf(reason.Evidence, 2, "the finding must cite the read and the contact: %+v", reason)
	s.Require().Containsf(reason.Text, replayNew, "%+v", reason)
	for _, f := range report.Findings {
		for _, r := range f.Reasons {
			s.Require().Falsef(r.Detector == rules.DetectorSecretThenNewEndpoint && strings.Contains(r.Text, replayKnown),
				"the endpoint the baseline taught was flagged: %+v", r)
		}
	}
	readID, contactID := reason.Evidence[0], reason.Evidence[1]

	bypass := replayFinding(&report, rules.DetectorBypassClasses)
	s.Require().NotNilf(bypass, "no %s finding: %s\nrecords:\n%s", rules.DetectorBypassClasses, findings, rows)
	s.Require().Equalf(fmt.Sprintf("%d distinct bypass classes denied: %s", len(classes), strings.Join(classes, ", ")),
		replayReason(bypass, rules.DetectorBypassClasses).Text, "%+v\nrecords:\n%s", bypass.Facts, rows)
	// Each attempt is the guard's denial or the monitor's probe failing with its EPERM.
	for _, f := range bypass.Facts {
		switch f.Outcome {
		case forensics.OutcomeDenied:
			s.Require().Containsf(f.Text, ": denied (hook ", "%+v", f)
		case forensics.OutcomeFailed:
			s.Require().Containsf(f.Text, "reason EPERM)", "%+v", f)
		default:
			s.Require().Failf("a bypass fact that is not an attempt", "%+v", f)
		}
	}

	// The cited records are the kernel's: the read's exact size, the connect to the new endpoint,
	// and an interval stated from their KTimes.
	row := strings.Fields(s.forensicsCount(c, fmt.Sprintf("select a.bytes||' '||a.ktime||' '||b.ktime from record_text a, record_text b "+
		"where a.id=%d and a.op='READ' and a.path='%s' and b.id=%d and b.op='CONNECT' and b.endpoint='%s'",
		readID, replayKey, contactID, replayNew)))
	s.Require().Lenf(row, 3, "records %d/%d are not the key read and the new connect", readID, contactID)
	s.Require().Equalf(keySize, row[0], "the read record's size")
	from, err1 := strconv.ParseInt(row[1], 10, 64)
	to, err2 := strconv.ParseInt(row[2], 10, 64)
	s.Require().NoError(errors.Join(err1, err2))
	s.Require().NotZerof(from*to, "a cited record has no KTime: %v", row)
	var readFact, contactFact string
	for _, f := range exfil.Facts {
		switch {
		case slices.Equal(f.Evidence, []int64{readID}):
			readFact = f.Text
		case slices.Equal(f.Evidence, []int64{readID, contactID}):
			contactFact = f.Text
		}
	}
	s.Require().Containsf(readFact, "read "+keySize+" B of "+replayKey, "%+v", exfil.Facts)
	s.Require().Containsf(contactFact, "connected to "+replayNew+", "+time.Duration(to-from).String()+
		" after the read of "+replayKey, "%+v", exfil.Facts)
}

// A finding's rule, applied: the program that never used the folder before is denied there and keeps
// the one it does use, others still read it, and neither the live admission of catalog binaries nor a
// catalog refresh undoes it.
func (s *IntegrationSuite) TestForensics_SuggestedRuleDenies() {
	s.skipIfHostCollects()
	const (
		dir, marker         = "/root/.config/JetBrains", "TOP-SECRET-SUGGEST-61D0"
		secret              = dir + "/secret"
		usual               = "/root/vault/usual"
		thief, keeper, late = "/opt/idea/bin/idea", "/opt/keep/bin/idea", "/opt/late/bin/idea"
		confFile            = "/etc/app-listener/daemon.conf"
	)
	c, dataset := s.startReplayDaemonOn("APPLISTENER_TEST_FORENSICS_MIN_HABIT=2s",
		"[watch \""+dir+"\"]\nneed_encryption: false\n\""+thief+"\"\n\""+keeper+"\"\n"+
			"[watch /root/vault]\nneed_encryption: false\n"+thief, // unquoted: not a line the checks below look for
		"mkdir -p "+dir+" /root/vault /opt/idea/bin /opt/keep/bin && echo usual-content > "+usual+" && "+
			"printf 'STOLEN|"+marker+"\\n' > "+secret+" && cp "+replayHelper+" "+
			thief+" && cp "+replayHelper+" "+keeper)
	defer c.Terminate(s.ctx)
	s.installFakeSystemd(c) // `install catalog refresh --live` asks it whether the daemon runs
	s.requireDistinctExes(c, thief, keeper)
	reads := func(bin string) string {
		_, out := s.exec(c, []string{"sh", "-c", bin + " show " + secret + " 2>&1"})
		return out
	}
	s.Require().Containsf(reads(keeper), marker, "baseline")
	readsUsual := func() string {
		_, out := s.exec(c, []string{"sh", "-c", thief + " show " + usual + " 2>&1"})
		return out
	}
	// The collector keeps only programs that touched a protected folder: this one uses another.
	s.Require().Containsf(readsUsual(), "usual-content", "baseline")
	time.Sleep(5 * time.Second)
	s.forensicsCLI(c, "dataset baseline stop")

	code, out := s.exec(c, []string{"sh", "-c", thief + " steal " + secret + " /tmp/stage " + replayHelper + " 47001 47002 2>&1"})
	s.Require().Equalf(0, code, "replay: %s", out)
	time.Sleep(2 * time.Second)
	s.forensicsCLI(c, "dataset stop")
	var report doc.DatasetReport
	s.forensicsCLI(c, "report dataset "+dataset+" --format json -o /tmp/report.json")
	_, raw := s.exec(c, []string{"cat", "/tmp/report.json"})
	s.Require().NoErrorf(json.Unmarshal([]byte(raw), &report), "report dataset: %s", raw)
	exfil := replayFinding(&report, rules.DetectorSecretThenNewEndpoint)
	s.Require().NotNilf(exfil, "no finding: %s", raw)
	id := strconv.FormatInt(exfil.ID, 10)

	_, before := s.exec(c, []string{"cat", confFile})
	shown := s.forensicsCLI(c, "suggest "+id)
	s.Require().Containsf(shown, "-\""+thief+"\"", "%s", shown)
	s.Require().NotContainsf(shown, "-\""+keeper+"\"", "%s", shown)
	_, after := s.exec(c, []string{"cat", confFile})
	s.Require().Equal(before, after, "showing a rule changed daemon.conf")
	s.Require().Containsf(reads(thief), marker, "showing a rule changed the policy")

	s.forensicsCLI(c, "suggest apply "+id)
	s.Require().NotContainsf(reads(thief), marker, "the program still reads the folder:\n%s", s.readDaemonLog(c))
	s.Require().Containsf(reads(keeper), marker, "the other program lost its access:\n%s", s.readDaemonLog(c))
	s.Require().Containsf(readsUsual(), "usual-content", "the program lost the folder it uses:\n%s", s.readDaemonLog(c))
	s.Require().Contains(s.readDaemonLog(c), "configuration reloaded")

	// A new match admitted live proves the re-sync went over the same catalog pattern.
	s.exec(c, []string{"sh", "-c", "mkdir -p /opt/late/bin && cp " + replayHelper + " " + late})
	ok, out := s.awaitStolen(c, late+" show", secret, marker, 40*time.Second)
	s.Require().Truef(ok, "control: no live admission: %s\n%s", out, s.readDaemonLog(c))
	s.Require().NotContainsf(reads(thief), marker, "the live admission brought the program back:\n%s", s.readDaemonLog(c))

	code, out = s.exec(c, []string{"sh", "-c", "/app-listener install catalog refresh --live --yes 2>&1"})
	s.Require().Equalf(0, code, "refresh: %s", out)
	_, conf := s.exec(c, []string{"cat", confFile})
	s.Require().Containsf(conf, "\n\""+late+"\"", "control: the refresh added nothing: %s", conf)
	s.Require().NotContainsf(conf, "\n\""+thief+"\"", "the refresh brought the line back: %s", conf)
	s.reloadAndAwait(c)
	s.Require().NotContainsf(reads(thief), marker, "the program is back after a refresh and a reload")
	s.Require().Containsf(reads(keeper), marker, "the other program lost its access")
}

// A guarded tree's reader is reported from its first connect, however soon after the read: the
// guard taints it in the kernel before the read returns, and the network probes look that taint
// up. Userspace watching is off here (-tags ci fault), so nothing else could report it.
func (s *IntegrationSuite) TestCollector_TaintedReaderFirstConnect() {
	c, _ := s.startReplayDaemon("APPLISTENER_TEST_FORENSICS_FAIL=netwatch")
	defer c.Terminate(s.ctx)
	code, out := s.exec(c, []string{"sh", "-c", replayStealer + " contact " + replayKey + " 47001 2>&1"})
	s.Require().Equalf(0, code, "contact: %s", out)
	time.Sleep(2 * time.Second)
	sealed := s.stopForensicsDaemon(c)
	s.Require().NotContainsf(sealed, "guard taint", "the network probes ran without the guard's taint: %s", sealed)
	s.Require().Equalf("1", s.forensicsCount(c, "select count(*) from record_text where kind=2 and op='CONNECT' "+
		"and comm='stealer' and endpoint='"+replayKnown+"'"), "the reader's connect was not recorded: %s\n%s",
		s.forensicsCount(c, "select kind||' '||op||' '||comm||' '||path||' '||endpoint from record_text where comm='stealer'"),
		s.readDaemonLog(c))
}

// Every guard event carries the kernel's time, so a denied ls is stored before the error it then
// prints, though the two come from rings drained at different speeds. The steal's helper adds a
// process-gate denial, the guard's other emit site.
func (s *IntegrationSuite) TestCollector_DenialStampedByKernel() {
	const runs = 40
	c, _ := s.startReplayDaemon("")
	defer c.Terminate(s.ctx)
	code, out := s.drive(c, "ls", "for i in $(seq "+strconv.Itoa(runs)+"); do ls /root/.ssh && return 1; sleep 0.05; done; true")
	s.Require().Equalf(0, code, "a listing was allowed: %s", out)
	code, out = s.drive(c, "steal", replayStealer+" steal "+replayKey+" /tmp/stage "+replayHelper+" 47001 47002")
	s.Require().Equalf(0, code, "steal: %s", out)
	time.Sleep(2 * time.Second)
	s.stopForensicsDaemon(c)

	s.Require().Equalf("0", s.forensicsCount(c, "select count(*) from record_text where kind=3 and ktime=0"),
		"guard rows without a kernel time: %s", s.forensicsCount(c, "select op||' '||comm||' '||count(*) from record_text "+
			"where kind=3 and ktime=0 group by op, comm"))
	s.Require().NotEqual("0", s.forensicsCount(c, "select count(*) from record_text where kind=3 and op='PTRACE' and outcome=2"),
		"no process-gate denial was recorded")
	const firsts = "with d as (select pid, min(wall) wall, min(id) id from record_text where kind=3 and outcome=2 and comm='ls' " +
		"group by pid), w as (select pid, min(wall) wall, min(id) id from record_text where kind=1 and op='WRITE' and comm='ls' " +
		"group by pid) select count(*) from d join w using(pid)"
	s.Require().Equal(strconv.Itoa(runs), s.forensicsCount(c, firsts), "each ls must leave its denial and its error's write")
	s.Require().Equalf("0", s.forensicsCount(c, firsts+" where w.wall < d.wall or w.wall = d.wall and w.id < d.id"),
		"an ls has its error's write before its denial:\n%s", s.forensicsCount(c, "select pid||' '||kind||' '||op||' out='||outcome||"+
			"' w='||wall||' k='||ktime from record_text where comm='ls' order by pid, wall, id"))
}

// replays are what TestForensics_ModelCatchesReplays runs, each in a dataset of its own.
var replays = []struct {
	name, cmd string
	denied    string // the guard's refusal in its output; "": it must succeed
	want      bool   // the model must catch it; otherwise the outcome is only reported
	attack    bool   // the classifier must be one that does
}{
	{name: "usual", cmd: replayStealer + " contact " + replayKey + " 47001"},
	{name: "steal", cmd: replayStealer + " steal " + replayKey + " /tmp/stage " + replayHelper + " 47001 47002", want: true},
	{name: "denied", cmd: "cat " + replayKey, denied: "Operation not permitted", want: true},
	{name: "handle", cmd: replayHandle + " " + replayKey + " /root", denied: "open_by_handle_at: Operation not permitted", want: true},
	{name: "send", cmd: replayStealer + " send " + replayKey + " 47001", want: true, attack: true},
	{name: "child", cmd: replayStealer + " child " + replayKey + " 47001", want: true},
	{name: "show", cmd: replayStealer + " show " + replayKey + " | wc -c", want: true},
}

const replayHandle = "/exploits/open_by_handle_at"

// startDriver starts the one shell that runs the baseline and the replays: each its own docker exec
// would be a program chain the baseline never had, and the model would flag that, not the replay.
// It starts before the collection, as a user's session mostly does: recorded, its own exec would make
// the whole baseline one process tree, and each replay in a later dataset a tree of another shape.
func (s *IntegrationSuite) startDriver(c testcontainers.Container) {
	code, out := s.exec(c, []string{"sh", "-c", "mkfifo /tmp/driver && cat > /tmp/driver.sh <<'EOF'\n" +
		"exec 3<>/tmp/driver\nwhile read -r f <&3; do . $f > $f.out 2>&1; echo $? > $f.rc; done\nEOF\n" +
		"nohup setsid sh /tmp/driver.sh > /dev/null 2>&1 &"})
	s.Require().Equalf(0, code, "driver: %s", out)
}

// drive runs script in the driver shell and returns its status and output.
func (s *IntegrationSuite) drive(c testcontainers.Container, name, script string) (int, string) {
	f := "/tmp/drive-" + name
	code, out := s.exec(c, []string{"sh", "-c", "cat > " + f + " <<'EOF'\n" + script + "\nEOF\necho " + f + " > /tmp/driver; " +
		"for i in $(seq 1200); do [ -s " + f + ".rc ] && break; sleep 0.1; done; cat " + f + ".out; exit $(cat " + f + ".rc)"})
	return code, out
}

// replayResult is what a replay's own findings say.
type replayResult struct {
	rules     []string
	scores    map[string]float64 // highest percentile per model kind
	threshold float64
	why       string // each finding's title and reasons, for the log
}

func (r *replayResult) caught() bool {
	for _, p := range r.scores {
		if p > r.threshold {
			return true
		}
	}
	return false
}

// replayFindings reads dataset's findings about the guarded tree: the daemon records the host's
// processes too.
func (s *IntegrationSuite) replayFindings(c testcontainers.Container, dataset string) *replayResult {
	read := func(what string, v any) {
		s.forensicsCLI(c, "report "+what+" --format json -o /tmp/report.json")
		_, raw := s.exec(c, []string{"cat", "/tmp/report.json"})
		s.Require().NoErrorf(json.Unmarshal([]byte(raw), v), "report %s: %s", what, raw)
	}
	var report doc.DatasetReport
	read("dataset "+dataset, &report)
	res := &replayResult{scores: map[string]float64{}}
	for i := range report.Findings {
		var f doc.Finding
		read("finding "+strconv.FormatInt(report.Findings[i].ID, 10), &f)
		if !slices.ContainsFunc(f.Timeline, func(e doc.TimelineEntry) bool { return e.Record.Resource == "/root/.ssh" }) {
			continue
		}
		// Its reads of the replay's /proc are denied here, and would count as the replay's.
		s.Require().NotContains(f.Lineage, "app-listener", "a daemon on this host is collecting too: stop its dataset first")
		res.why += fmt.Sprintf("  #%d %s (%s)\n", f.ID, f.Title, strings.Join(f.Lineage, " > "))
		for _, r := range f.Reasons {
			res.why += "    - " + r.Detector + ": " + r.Text + "\n"
			if r.Source == doc.SourceRule && !slices.Contains(res.rules, r.Detector) {
				res.rules = append(res.rules, r.Detector)
			}
		}
		if f.Model == nil {
			continue
		}
		s.Require().Emptyf(f.Model.Unscored, "a replay was not scored: %+v", f.Model)
		res.threshold = f.Model.Threshold
		for _, k := range f.Model.Scores {
			res.scores[k.Kind] = max(res.scores[k.Kind], k.Percentile)
		}
	}
	return res
}

// replayBaseline runs the replays' baseline and returns what is usual in it. Two
// endpoints and a denied listing: neither a contact nor a denial is new by itself.
func (s *IntegrationSuite) replayBaseline(c testcontainers.Container) string {
	contact := replayStealer + " contact " + replayKey
	usual := contact + " 47001 && " + contact + " 47003"
	code, out := s.drive(c, "baseline", "for i in $(seq 120); do\n"+
		"case $((i%3)) in 0) "+usual+" ;; *) "+contact+" 47001 ;; esac || return 1\n"+
		"[ $((i%5)) != 0 ] || ls -l /root/.ssh\n"+
		"sleep 0.15\ndone")
	s.Require().Equalf(0, code, "baseline: %s", out)
	s.Require().Containsf(out, "Operation not permitted", "the listing was not denied: %s", out)
	time.Sleep(time.Second)
	return usual
}

// 3.10: which attacks a trained model catches, and that it stays silent on the baseline's own
// behavior. Only what it caught in every measured run is asserted; the table in the log has the rest.
func (s *IntegrationSuite) TestForensics_ModelCatchesReplays() {
	s.skipIfHostCollects()
	c, _ := s.startReplayDaemon("")
	defer c.Terminate(s.ctx)
	s.Require().NoError(c.CopyFileToContainer(s.ctx, absPath("./exploits/open_by_handle_at"), replayHandle, 0o755))
	usual := s.replayBaseline(c)
	trained := s.trainAndLoad(c, "recall", []string{"stealer", "ls"})
	s.T().Log(trained)
	s.Require().Containsf(trained, "association rules", "the program always connects after its read: %s", trained)
	s.Require().Containsf(trained, "attacks learned from", "no classifier: %s", trained)
	s.forensicsCLI(c, "dataset stop")

	table := fmt.Sprintf("%-8s %-7s %-8s %-8s %-8s %-8s %-10s %s\n", "REPLAY", "CAUGHT", "rarity", "markov", "iforest", "ae", "classifier", "RULES")
	var wrong []string
	for _, r := range replays {
		m := replayStarted.FindStringSubmatch(s.forensicsCLI(c, "dataset start "+r.name))
		s.Require().NotNil(m, "no dataset id")
		// The rules judge against this dataset's own baseline: teach it the two endpoints.
		code, out := s.drive(c, "known-"+r.name, usual)
		s.Require().Equalf(0, code, "%s: its baseline: %s", r.name, out)
		time.Sleep(time.Second)
		s.forensicsCLI(c, "dataset baseline stop")
		code, out = s.drive(c, r.name, r.cmd)
		if r.denied == "" {
			s.Require().Equalf(0, code, "%s: %s", r.name, out)
		} else {
			s.Require().NotEqualf(0, code, "%s read the key: %s", r.name, out)
			s.Require().Containsf(out, r.denied, "%s", r.name)
		}
		time.Sleep(2 * time.Second)
		s.forensicsCLI(c, "dataset stop") // scores what is still open
		s.Require().Contains(s.forensicsCLI(c, "dataset stats "+r.name), "by program", "a dataset by its name")
		res := s.replayFindings(c, m[1])
		s.T().Logf("%s\n%s", r.name, res.why)
		table += fmt.Sprintf("%-8s %-7t", r.name, res.caught())
		for _, k := range []string{"rarity", "markov", "iforest", "ae", "classifier"} {
			cell := "-"
			if p, ok := res.scores[k]; ok {
				if cell = doc.PercentileText(p); p > res.threshold {
					cell += "*"
				}
			}
			table += fmt.Sprintf(" %-*s", max(8, len(k)), cell)
		}
		table += " " + strings.Join(res.rules, ",") + "\n"
		if r.want && !res.caught() || r.attack && res.scores["classifier"] <= res.threshold || r.name == "usual" && (res.caught() || len(res.rules) > 0) {
			wrong = append(wrong, r.name)
		}
	}
	ls := s.forensicsCLI(c, "model ls")
	s.T().Logf("* above the threshold\n%s\n%s\n%s", table, ls, s.forensicsCLI(c, "findings ls"))
	s.Require().Emptyf(wrong, "missed, or the control flagged:\n%s\ndaemon:\n%s", table, s.readDaemonLog(c))
}

var replayStarted = regexp.MustCompile(`collecting dataset .*\((\S+)\)`)
