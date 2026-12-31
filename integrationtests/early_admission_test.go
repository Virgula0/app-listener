package integrationtests

import (
	"fmt"
	"strings"
	"time"

	"github.com/moby/moby/api/types/container"
	"github.com/testcontainers/testcontainers-go"
)

// Bypass: a package upgrade's new binary is on disk before the daemon admits it. The exec that happens then is no
// whitelisted program's, so its launch was not judged: a runtime the user started to run their own code read the
// secret once its inode was admitted. In the host's pid namespace, like LateBinaryEarlierLaunch.
func (s *IntegrationSuite) TestDaemon_Bypass_UpgradedBinaryEarlierLaunch() {
	c := s.startContainer("ubuntu:latest", "linux/amd64", true, amd64Bin, func(req *testcontainers.ContainerRequest) {
		base := req.HostConfigModifier
		req.HostConfigModifier = func(hc *container.HostConfig) { base(hc); hc.PidMode = "host" }
	})
	defer c.Terminate(s.ctx)
	s.startLaunchDaemon(c)
	defer s.stopUpdateDaemon(c)
	const risky, next = "ELECTRON_RUN_AS_NODE=1 ", launchProbe + ".dpkg-new" // dpkg extracts there, then renames
	reads := func(cmd string) bool {
		_, out := s.asUser(c, cmd+" read "+launchSecret)
		return strings.Contains(out, launchMarker)
	}
	s.Require().True(reads(launchProbe), "control: whitelisted")
	s.Require().False(reads(risky+launchProbe), "control: a risky launch is refused before the upgrade")

	old := s.inodeOf(c, launchProbe)
	s.exec(c, []string{"sh", "-c", "cp " + launchProbeSrc + " " + next + " && printf x >> " + next})
	early := s.capturePID(c, risky+"nohup setpriv --reuid=1000 --regid=1000 --clear-groups "+next+" await "+launchSecret+
		" > /tmp/early 2>&1 &")
	defer s.killPIDs(c, early)
	// Root's: a service its package restarts in the same window goes on working.
	service := s.capturePID(c, "nohup "+next+" await "+launchSecret+" > /tmp/service 2>&1 &")
	defer s.killPIDs(c, service)
	time.Sleep(time.Second)
	_, out := s.exec(c, []string{"cat", "/tmp/early", "/tmp/service"})
	s.Require().NotContains(out, launchMarker, "fixture: nothing is admitted yet")

	s.exec(c, []string{"mv", "-f", next, launchProbe})
	s.Require().NotEqual(old, s.inodeOf(c, launchProbe), "fixture")
	s.Require().Eventuallyf(func() bool { return reads(launchProbe) }, 60*time.Second, 500*time.Millisecond,
		"control: the upgrade must be admitted\n%s", s.readDaemonLog(c))
	s.Assert().False(reads(risky+launchProbe), "a risky launch after the admission is refused")

	time.Sleep(3 * time.Second) // they try once a second
	_, out = s.exec(c, []string{"sh", "-c", fmt.Sprintf("cat /tmp/early; kill -0 %d && echo ALIVE", early)})
	s.Assert().NotContains(out, launchMarker, "EXPLOITED: a risky launch from before the admission read the secret")
	s.Assert().Contains(out, "ALIVE", "fixture: the earlier process must still be trying")
	_, out = s.exec(c, []string{"cat", "/tmp/service"})
	s.Assert().Contains(out, launchMarker, "control: root's process from the same window reads")
	if s.T().Failed() {
		s.T().Logf("daemon log:\n%s", s.readDaemonLog(c))
	}
}

// Bypass: a file an app's own updater made is judged at exec already, but its memory was open to any tracer until the
// file was admitted: a clean process taken over in between read the secret afterwards.
func (s *IntegrationSuite) TestDaemon_Bypass_UpdatedBinaryInjectedBeforeAdmission() {
	c := s.startContainer("ubuntu:latest", "linux/amd64", true, amd64Bin)
	defer c.Terminate(s.ctx)
	const marker = "TOP-SECRET-INJECTED-77C0"
	s.exec(c, []string{"mkdir", "-p", "/exploits"})
	s.Require().NoError(c.CopyFileToContainer(s.ctx, absPath("./exploits/launch_probe"), launchProbeSrc, 0o755))
	s.Require().NoError(c.CopyFileToContainer(s.ctx, absPath("./exploits/late_inject"), "/exploits/late_inject", 0o755))
	ways := []string{"traceme", "attach", "mem"}
	app := func(way string) string { return "/opt/uapp/" + way }
	var setup, lines strings.Builder
	for _, w := range append(ways, "clean") {
		fmt.Fprintf(&setup, " && %scp /usr/bin/perl %s", nobodyRun, app(w))
		fmt.Fprintln(&lines, app(w))
	}
	code, out := s.exec(c, []string{"sh", "-c", "mkdir -p /etc/app-listener /r /opt/uapp && printf '" + marker +
		"' > /r/secret && chown 65534:65534 /opt/uapp" + setup.String() + " && " + updateToRuntime + " && echo READY 2>&1"})
	s.Require().Truef(code == 0 && strings.Contains(out, "READY"), "setup: %s", out)
	s.startDaemon(c, "[watch /r]\nneed_encryption: false\n"+lines.String())

	for _, w := range ways {
		log := "/tmp/" + w
		s.exec(c, []string{"sh", "-c", nobodyRun + "/exploits/late_inject " + w + " " + app(w) + " /z/secret /r/secret > " + log + " 2>&1 &"})
		time.Sleep(500 * time.Millisecond)
		s.exec(c, []string{"sh", "-c", nobodyRun + app(w) + " /tmp/updrt.pl " + app(w) + " read /z/none 2>&1"})
		s.Require().Eventuallyf(func() bool {
			_, o := s.exec(c, []string{"sh", "-c", nobodyRun + app(w) + " read /r/secret 2>&1"})
			return strings.Contains(o, marker)
		}, 60*time.Second, 500*time.Millisecond, "control: %s: the update must be admitted\n%s", w, s.readDaemonLog(c))
		time.Sleep(3 * time.Second) // it tries once a second
		_, out = s.exec(c, []string{"cat", log})
		s.Assert().Containsf(out, "INJECTED", "fixture: %s came too late", w)
		s.Assert().NotContainsf(out, marker, "EXPLOITED: %s: code put in before the admission read the secret", w)
	}
	_, out = s.exec(c, []string{"sh", "-c", nobodyRun + app("clean") + " /tmp/updrt.pl " + app("clean") + " await /r/secret 2>&1"})
	s.Assert().Containsf(out, marker, "control: an untouched process from before the admission reads")
	if s.T().Failed() {
		s.T().Logf("daemon log:\n%s", s.readDaemonLog(c))
	}
}
