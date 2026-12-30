package integrationtests

import (
	"fmt"
	"strings"
	"time"

	"github.com/moby/moby/api/types/container"
	"github.com/testcontainers/testcontainers-go"
)

// Bypass: a whitelisted program in a home that can't be opened while the daemon loads its trust rows, because
// the user moved its directory aside, was admitted by its hash alone once it was back: open to a rewrite in
// place, and started with any flag. Here over a restart.
func (s *IntegrationSuite) TestDaemon_Bypass_LateBinaryAfterRestart() {
	c, config := s.startLateBinaryDaemon()
	defer c.Terminate(s.ctx)
	s.restartUnconfirmed(c, config, func() { s.asUser(c, "mv /home/u/app /home/u/away") })
	s.requireLateBinaryProtected(c)
}

// The same over a reload: the running daemon's rows go when the new ones are built without the program.
func (s *IntegrationSuite) TestDaemon_Bypass_LateBinaryAfterReload() {
	c, _ := s.startLateBinaryDaemon()
	defer c.Terminate(s.ctx)
	s.asUser(c, "mv /home/u/app /home/u/away")
	before := strings.Count(s.readDaemonLog(c), reloadEnd)
	s.exec(c, []string{"sh", "-c", "pkill -HUP -f '[a]pp-listener daemon'"}) // sigDaemon would confirm the missing line
	s.Require().Eventually(func() bool { return strings.Count(s.readDaemonLog(c), reloadEnd) > before },
		daemonShutdownTimeout, 200*time.Millisecond, "the reload did not finish")
	s.requireLateBinaryProtected(c)
}

// A process started, with a flag its launch rules deny, while the program was out of the way: refused once the
// program is admitted again. The container shares the host's pid namespace, the only place where the daemon can
// mark a running process: signal it by its pid file, never by name.
func (s *IntegrationSuite) TestDaemon_Bypass_LateBinaryEarlierLaunch() {
	c, _ := s.startLateBinaryDaemon(func(req *testcontainers.ContainerRequest) {
		base := req.HostConfigModifier
		req.HostConfigModifier = func(hc *container.HostConfig) { base(hc); hc.PidMode = "host" }
	})
	defer c.Terminate(s.ctx)
	defer s.stopUpdateDaemon(c)
	s.asUser(c, "mv /home/u/app /home/u/away")
	before := strings.Count(s.readDaemonLog(c), reloadEnd)
	s.signalDaemon(c, "HUP")
	s.Require().Eventually(func() bool { return strings.Count(s.readDaemonLog(c), reloadEnd) > before },
		daemonShutdownTimeout, 200*time.Millisecond, "the reload did not finish")
	early := s.capturePID(c, "ELECTRON_RUN_AS_NODE=1 nohup setpriv --reuid=1000 --regid=1000 --clear-groups /home/u/away/probe await "+
		launchSecret+" > /tmp/early 2>&1 &")
	defer s.killPIDs(c, early)
	s.requireLateBinaryProtected(c)
	time.Sleep(3 * time.Second) // it tries once a second
	_, out := s.exec(c, []string{"sh", "-c", fmt.Sprintf("cat /tmp/early; kill -0 %d && echo ALIVE", early)})
	s.Require().Contains(out, "ALIVE", "fixture: the earlier process must still be trying")
	s.Require().NotContains(out, launchMarker, "a risky launch from before the rows were loaded read the secret")
}

const lateReader, lateProbe = "/home/u/app/reader", "/home/u/app/probe"

func (s *IntegrationSuite) asUser(c testcontainers.Container, script string) (int, string) {
	return s.exec(c, []string{"setpriv", "--reuid=1000", "--regid=1000", "--clear-groups", "sh", "-c", script + " 2>&1"})
}

// startLateBinaryDaemon whitelists two copies of launch_probe, a Node/Electron runtime by its marker strings,
// in a directory of uid 1000's home.
func (s *IntegrationSuite) startLateBinaryDaemon(opts ...func(*testcontainers.ContainerRequest)) (c testcontainers.Container, config string) {
	c = s.startContainer("ubuntu:latest", "linux/amd64", true, amd64Bin, opts...)
	s.exec(c, []string{"sh", "-c", "mkdir -p /protected /etc/app-listener /home/u/app /exploits && printf " + launchMarker + " > " + launchSecret})
	s.Require().NoError(c.CopyFileToContainer(s.ctx, absPath("./exploits/launch_probe"), launchProbeSrc, 0o755))
	s.exec(c, []string{"sh", "-c", "cp " + launchProbeSrc + " " + lateReader + "; cp " + launchProbeSrc + " " + lateProbe + "; chown -R 1000:1000 /home/u"})
	config = "[watch /protected]\nneed_encryption: false\n" + lateReader + "\n" + lateProbe
	s.startDaemon(c, config)
	for _, bin := range []string{lateReader, lateProbe} {
		_, out := s.asUser(c, bin+" read "+launchSecret)
		s.Require().Containsf(out, launchMarker, "control: %s is whitelisted", bin)
	}
	_, out := s.asUser(c, "ELECTRON_RUN_AS_NODE=1 "+lateProbe+" read "+launchSecret)
	s.Require().NotContains(out, launchMarker, "control: a risky launch is refused")
	return c, config
}

// requireLateBinaryProtected puts the directory back under the running daemon and attacks once the programs are
// admitted.
func (s *IntegrationSuite) requireLateBinaryProtected(c testcontainers.Container) {
	_, out := s.asUser(c, "/home/u/away/probe read "+launchSecret)
	s.Require().NotContains(out, launchMarker, "fixture: the program must not be admitted while its line does not resolve")
	code, out := s.asUser(c, "mv /home/u/away /home/u/app")
	s.Require().Equalf(0, code, "fixture: moving the directory back: %s", out)

	admitted := func(bin string) bool {
		_, out := s.asUser(c, bin+" read "+launchSecret)
		return strings.Contains(out, launchMarker)
	}
	for _, bin := range []string{lateReader, lateProbe} {
		s.Require().Eventuallyf(func() bool { return admitted(bin) }, 75*time.Second, 500*time.Millisecond,
			"%s must be admitted once it is back; daemon log:\n%s", bin, s.readDaemonLog(c))
	}

	_, out = s.asUser(c, "ELECTRON_RUN_AS_NODE=1 "+lateProbe+" read "+launchSecret)
	s.Assert().NotContains(out, launchMarker, "a risky launch read the secret")
	_, out = s.asUser(c, "cat /usr/bin/grep > "+lateReader+"; "+lateReader+" -a . "+launchSecret)
	s.Assert().NotContains(out, launchMarker, "a program rewritten in place read the secret")
	if s.T().Failed() {
		s.T().Logf("daemon log:\n%s", s.readDaemonLog(c))
	}
}
