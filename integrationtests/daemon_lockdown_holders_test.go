package integrationtests

import (
	"strings"
	"time"
)

// A stop waits while an app keeps a vault's file open: the lockdown never detaches a guard over an
// unlocked tree. The wait must name who it waits for, in the log and in the root-only status file
// `install`/`catalog refresh` read: root's lsof can't see a guarded app. Once the app lets go, the
// vault locks, the daemon exits and the status file goes.
func (s *IntegrationSuite) TestDaemon_LockdownNamesWhatHoldsAVault() {
	c := s.startContainer("ubuntu:latest", "linux/amd64", true, amd64Bin)
	defer c.Terminate(s.ctx)
	s.copyFscryptHarness(c)
	const (
		mnt    = "/mnt/fscrypt-holders"
		holder = "/opt/hold/vaultholder"
		status = "/run/app-listener-daemon.lockdown"
	)
	s.setupFscryptDirFilesystem(c, mnt) // skips the test if unsupported here
	root := mnt + "/discord"
	s.Require().NoError(c.CopyFileToContainer(s.ctx, absPath("./exploits/taint_victim"), holder, 0o755),
		"copy taint_victim (run make -C integrationtests/exploits)")
	code, out := s.exec(c, []string{"sh", "-c", "mkdir -p " + root + "/Cookies /etc/app-listener && echo secret > " +
		root + "/Cookies/db && head -c 32 /dev/zero > /etc/app-listener/fscrypt.key && " +
		"chmod 600 /etc/app-listener/fscrypt.key 2>&1"})
	s.Require().Equalf(0, code, "setup: %s", out)
	s.harnessMigrate(c, root)
	s.Require().True(s.harnessIsEncrypted(c, root), "setup: the vault must be encrypted before the daemon starts")

	config := "[watch " + root + "]\nneed_encryption: true\n" + holder
	s.exec(c, []string{"sh", "-c", "cat > /etc/app-listener/daemon.conf <<'EOF'\n" + config + "\nEOF"})
	s.launchDaemon(c)
	s.awaitDaemonUp(c, "")

	s.exec(c, []string{"sh", "-c", holder + " hold " + root + "/Cookies/db >/dev/null 2>&1 & echo $! > /tmp/hpid; sleep 1"})
	_, pid := s.exec(c, []string{"cat", "/tmp/hpid"})
	pid = strings.TrimSpace(pid)
	s.sigDaemon(c, "TERM")

	want := "still unlocked: waiting for vaultholder (pid " + pid + ", " + holder + ")"
	named := false
	for deadline := time.Now().Add(20 * time.Second); time.Now().Before(deadline); time.Sleep(500 * time.Millisecond) {
		if strings.Contains(s.readDaemonLog(c), want) {
			named = true
			break
		}
	}
	s.Require().Truef(named, "the blocked lockdown must name its holder (%q):\n%s", want, s.readDaemonLog(c))
	_, st := s.exec(c, []string{"sh", "-c", "stat -c %a " + status + " && cat " + status})
	s.Require().Containsf(st, "600\n", "the status file must be root-only: %s", st)
	s.Require().Containsf(st, `"pid":`+pid, "the status file must name the holder: %s", st)
	s.Require().Containsf(st, root, "the status file must name the vault: %s", st)

	s.exec(c, []string{"sh", "-c", "kill " + pid})
	s.Require().True(s.awaitDaemonDead(c, daemonShutdownTimeout), "the daemon must finish once the holder lets go")
	s.Require().True(s.harnessIsEncrypted(c, root), "the vault must be locked")
	code, _ = s.exec(c, []string{"test", "-e", status})
	s.Require().NotEqual(0, code, "the status file must go with the lockdown")
	s.exec(c, []string{"sh", "-c", "umount " + mnt + " 2>/dev/null; losetup -D 2>/dev/null; true"})
}
