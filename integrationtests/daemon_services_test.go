package integrationtests

import (
	"strings"
	"time"

	"github.com/moby/moby/api/types/container"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"
)

const (
	nordVault   = "/var/lib/nordvpn/data"
	nordLog     = "/nord.log"
	nordMarker  = "NORD-SETTINGS-51E7"
	nordMissing = "CANNOT-READ"
	netLog      = "/net.log"
)

// startSystemdContainer runs a container whose PID 1 waits for /boot-systemd, then becomes systemd.
// Privileged, it would reach the host's hardware and sysctls: only the units a test names may run.
func (s *IntegrationSuite) startSystemdContainer() testcontainers.Container {
	req := testcontainers.ContainerRequest{
		Image:         "ubuntu:latest",
		ImagePlatform: "linux/amd64",
		Cmd: []string{"sh", "-c", "while [ ! -e /boot-systemd ]; do sleep 0.2; done; " +
			"exec /usr/lib/systemd/systemd --unit=multi-user.target"},
		Env:        map[string]string{"container": "docker"},
		WaitingFor: wait.ForLog("").WithPollInterval(100 * time.Millisecond).WithStartupTimeout(60 * time.Second),
		Files: []testcontainers.ContainerFile{
			{HostFilePath: amd64Bin, ContainerFilePath: "/usr/local/sbin/app-listener", FileMode: 0o755}},
		HostConfigModifier: func(hc *container.HostConfig) {
			hc.Privileged = true
			hc.Tmpfs = map[string]string{"/run": "exec", "/run/lock": ""}
		},
		Mounts: testcontainers.ContainerMounts{{
			Source: testcontainers.GenericBindMountSource{HostPath: "/sys/kernel/btf"}, Target: "/sys/kernel/btf"}},
	}
	s.cacheApt(&req, "ubuntu:latest", "linux/amd64")
	c, err := testcontainers.GenericContainer(s.ctx, testcontainers.GenericContainerRequest{ContainerRequest: req, Started: true})
	s.Require().NoError(err)
	code, out := s.aptInstall(c, "/usr/lib/systemd/systemd", "systemd", "e2fsprogs")
	s.Require().Equalf(0, code, "installing systemd: %s", out)
	code, out = s.exec(c, []string{"sh", "-c", "cd /usr/lib/systemd/system && " +
		"rm -f *.target.wants/* /etc/systemd/system/*.wants/* && ln -sf /dev/null /etc/systemd/system/systemd-udevd.service && " +
		"ln -sf /dev/null /etc/systemd/system/systemd-journald-audit.socket && mkdir -p /etc/systemd/system/multi-user.target.wants"})
	s.Require().Equalf(0, code, "installing systemd: %s", out)
	return c
}

// awaitOut polls cmd until its output holds want.
func (s *IntegrationSuite) awaitOut(c testcontainers.Container, cmd, want string, timeout time.Duration) (string, bool) {
	var out string
	for dl := time.Now().Add(timeout); time.Now().Before(dl); time.Sleep(300 * time.Millisecond) {
		if _, out = s.exec(c, []string{"sh", "-c", cmd + " 2>&1"}); strings.Contains(out, want) {
			return out, true
		}
	}
	return out, false
}

// NordVPN's units on a real systemd (issue #142): its daemon and boot kill switch read a vault this
// daemon unlocks, and its daemon keeps a file open there. perl stands in for the binary.
func (s *IntegrationSuite) TestDaemon_VaultServiceFollowsTheDaemon() {
	c := s.startSystemdContainer()
	defer c.Terminate(s.ctx)
	s.copyFscryptHarness(c)
	s.setupFscryptDirFilesystem(c, "/var/lib/nordvpn")
	unit := "/usr/lib/systemd/system/"
	code, out := s.exec(c, []string{"sh", "-c", `set -e
cp /usr/bin/perl /usr/sbin/nordvpnd
mkdir -p ` + nordVault + ` /etc/app-listener /etc/systemd/system/app-listener-daemon.service.d
printf '` + nordMarker + `' > ` + nordVault + `/settings.dat
head -c 32 /dev/zero > /etc/app-listener/fscrypt.key; chmod 600 /etc/app-listener/fscrypt.key
printf '[watch ` + nordVault + `]\n/usr/sbin/nordvpnd\nneed_encryption: true\n' > /etc/app-listener/daemon.conf
cat > /nord.pl <<'EOF'
$| = 1;
open(F, "<", "` + nordVault + `/settings.dat") or do { print "$ARGV[0] ` + nordMissing + ` $!\n"; exit 1 };
print "$ARGV[0] ", scalar(<F>), "\n";
sleep 600 if $ARGV[0] eq "daemon";
EOF
cat > ` + unit + `nordvpnd.service <<'EOF'
[Unit]
Wants=nordvpnd-killswitch.service
After=nordvpnd-killswitch.service
[Service]
ExecStart=/usr/sbin/nordvpnd /nord.pl daemon
StandardOutput=append:` + nordLog + `
KillMode=process
Restart=always
RestartSec=5
[Install]
WantedBy=multi-user.target
EOF
cat > ` + unit + `nordvpnd-killswitch.service <<'EOF'
[Unit]
Before=network-pre.target nordvpnd.service
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/sbin/nordvpnd /nord.pl killswitch
StandardOutput=append:` + nordLog + `
EOF
cat > ` + unit + `net.service <<'EOF'
[Unit]
Wants=network-pre.target
After=network-pre.target
[Service]
Type=oneshot
ExecStart=/bin/sh -c 'echo up >> ` + netLog + `'
[Install]
WantedBy=multi-user.target
EOF
/usr/local/sbin/app-listener daemon-unit > /etc/systemd/system/app-listener-daemon.service
printf '[Service]\nEnvironment=APPLISTENER_ASSUME_BPF_LSM=1\nStandardError=append:/daemon.log\n' > /etc/systemd/system/app-listener-daemon.service.d/test.conf
systemctl enable app-listener-daemon.service nordvpnd.service net.service 2>&1`})
	s.Require().Equalf(0, code, "setup: %s", out)
	s.harnessMigrate(c, nordVault)
	s.Require().True(s.harnessIsEncrypted(c, nordVault), "setup: the vault must be encrypted")
	_, _ = s.exec(c, []string{"touch", "/boot-systemd"})

	journal := func() string {
		_, out := s.exec(c, []string{"sh", "-c", "journalctl -o cat --no-pager 2>&1 | grep -v 'level=debug' | tail -80; systemctl list-jobs --no-pager; " +
			"systemctl status --no-pager -n 15 app-listener-daemon nordvpnd nordvpnd-killswitch net; cat " + nordLog +
			"; grep -v level=debug /daemon.log | tail -40"})
		return out
	}
	state := func(unit, want string, timeout time.Duration) {
		_, ok := s.awaitOut(c, "[ \"$(systemctl is-active "+unit+")\" = "+want+" ] && echo REACHED", "REACHED", timeout)
		s.Require().Truef(ok, "%s never became %s:\n%s", unit, want, journal())
	}
	reset := func() { s.exec(c, []string{"sh", "-c", ": > " + nordLog + "; : > " + netLog}) }
	nord := func() string { _, out := s.exec(c, []string{"cat", nordLog}); return out }

	state("app-listener-daemon", "active", 90*time.Second)
	_, ok := s.awaitOut(c, "systemctl show -p After,PartOf nordvpnd; ls /etc/systemd/system/app-listener-daemon.service.wants",
		"\nnordvpnd.service", 30*time.Second)
	s.Require().Truef(ok, "the daemon must order NordVPN's units after itself:\n%s", journal())
	// The files come before systemd's reload: a stop in between doesn't take the service down.
	_, ok = s.awaitOut(c, "systemctl show -p PartOf nordvpnd", "app-listener-daemon.service", 30*time.Second)
	s.Require().Truef(ok, "systemd never loaded the ordering:\n%s", journal())
	state("nordvpnd", "active", 30*time.Second)

	// Stopping the daemon stops the service holding the vault open, so the lockdown ends.
	code, out = s.exec(c, []string{"sh", "-c", "timeout 60 systemctl stop app-listener-daemon 2>&1"})
	s.Require().Equalf(0, code, "the stop waited for the service: %s\n%s", out, journal())
	state("nordvpnd", "inactive", time.Second)
	code, _ = s.exec(c, []string{"cat", nordVault + "/settings.dat"})
	s.Require().NotEqual(0, code, "stopped, the vault must be locked")

	// A boot: everything in one transaction. The network waits for the kill switch, that for the unlock.
	s.exec(c, []string{"sh", "-c", "systemctl stop nordvpnd-killswitch net network-pre.target multi-user.target 2>&1"})
	reset()
	s.exec(c, []string{"systemctl", "start", "--no-block", "multi-user.target"})
	state("nordvpnd", "active", 90*time.Second)
	_, ok = s.awaitOut(c, "cat "+netLog, "up", 20*time.Second)
	s.Require().Truef(ok, "the network never came up:\n%s", journal())
	got, _ := s.awaitOut(c, "cat "+nordLog, "daemon "+nordMarker, 10*time.Second)
	s.Require().Equalf("killswitch "+nordMarker+"\ndaemon "+nordMarker, got, "each must read its vault at the first try:\n%s", journal())
	code, out = s.exec(c, []string{"cat", nordVault + "/settings.dat"})
	s.Require().NotEqualf(0, code, "unlocked, the vault must be guarded: %s", out)

	// A restart (what update does) brings the service back.
	reset()
	code, out = s.exec(c, []string{"sh", "-c", "timeout 90 systemctl restart app-listener-daemon 2>&1"})
	s.Require().Equalf(0, code, "restart: %s\n%s", out, journal())
	_, ok = s.awaitOut(c, "cat "+nordLog, "daemon "+nordMarker, 20*time.Second)
	s.Require().Truef(ok, "the service must come back with the daemon: %s\n%s", nord(), journal())
	s.Require().NotContains(nord(), nordMissing)

	// Disabled, it no longer starts with the daemon.
	s.exec(c, []string{"sh", "-c", "systemctl stop app-listener-daemon && systemctl disable nordvpnd"})
	reset()
	s.exec(c, []string{"systemctl", "start", "app-listener-daemon"})
	time.Sleep(3 * time.Second)
	s.Require().Emptyf(nord(), "a disabled service was started")

	// A daemon that can't start delays the network, never blocks it.
	code, out = s.exec(c, []string{"sh", "-c", "systemctl enable nordvpnd; systemctl stop app-listener-daemon nordvpnd-killswitch net " +
		"network-pre.target multi-user.target; echo 'not a config' > /etc/app-listener/daemon.conf"})
	s.Require().Equalf(0, code, "breaking daemon.conf: %s", out)
	reset()
	s.exec(c, []string{"systemctl", "start", "--no-block", "multi-user.target"})
	_, ok = s.awaitOut(c, "cat "+netLog, "up", 60*time.Second)
	s.Require().Truef(ok, "a failed daemon blocked the network:\n%s", journal())
	_, out = s.exec(c, []string{"systemctl", "is-active", "app-listener-daemon"})
	s.Require().NotEqual("active", out, "the broken daemon must not run")
	s.Require().NotContains(nord(), nordMarker, "a failed daemon must leave the vault locked")
	s.exec(c, []string{"sh", "-c", "systemctl stop nordvpnd; umount /var/lib/nordvpn 2>/dev/null; " + s.loopDetach() + "; true"})
}
