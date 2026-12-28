package integrationtests

import (
	"fmt"
	"strings"
)

// A launch is judged at exec, by the rules loaded then: a reload that admits a new program before it
// loads them lets a risky launch in between read the secret.
func (s *IntegrationSuite) TestDaemon_ReloadJudgesLaunchesBeforeAdmitting() {
	c := s.startContainer("ubuntu:latest", "linux/amd64", true, amd64Bin)
	defer c.Terminate(s.ctx)
	const (
		cfg    = "/tmp/race.conf" // the daemon seals /etc/app-listener
		base   = "[watch /protected]\\nneed_encryption: false\\n/usr/bin/true\\n"
		rounds = 6
	)
	s.exec(c, []string{"sh", "-c", "mkdir -p /protected /etc/app-listener /opt/rt/bin && printf " + launchMarker + " > " + launchSecret +
		" && printf '" + base + "' > " + cfg})
	s.Require().NoError(c.CopyFileToContainer(s.ctx, absPath("./exploits/launch_probe"), launchProbe, 0o755))
	s.exec(c, []string{"sh", "-c", "nohup /app-listener daemon --config " + cfg + " --headless > /tmp/daemon.log 2>&1 &"})
	s.awaitDaemonUp(c, "[watch /protected]")

	s.exec(c, []string{"sh", "-c", `for i in 1 2 3 4; do (setsid sh -c 'while [ ! -e /tmp/stop ]; do ELECTRON_RUN_AS_NODE=1 ` + launchProbe +
		" read " + launchSecret + ` >> /tmp/risky.$0 2>&1; echo >> /tmp/tries.$0; done' $i > /dev/null 2>&1 &); done`})
	for i := range rounds {
		// Added, then removed: each round admits it anew.
		for j, conf := range []string{base + launchProbe + "\\n", base} {
			s.exec(c, []string{"sh", "-c", "printf '" + conf + "' > " + cfg + "; pkill -HUP -f '[a]pp-listener daemon'"})
			_, n := s.exec(c, []string{"sh", "-c", fmt.Sprintf("for i in $(seq 200); do n=$(grep -c 'configuration reloaded from' /tmp/daemon.log); "+
				"[ $n -ge %d ] && break; sleep 0.1; done; echo $n", 2*i+j+1)})
			s.Require().Equal(fmt.Sprint(2*i+j+1), strings.TrimSpace(n), "reload:\n%s", s.readDaemonLog(c))
			if j == 0 && i == 0 {
				_, out := s.exec(c, []string{launchProbe, "read", launchSecret})
				s.Require().Contains(out, launchMarker, "control: a clean launch reads its resource")
			}
		}
	}
	_, out := s.exec(c, []string{"sh", "-c", "touch /tmp/stop; sleep 0.3; echo leaks=$(cat /tmp/risky.* | grep -c '" + launchMarker + "') tries=$(cat /tmp/tries.* | wc -l)"})
	s.T().Log(out)
	s.Require().Contains(out, "leaks=0 ", "a risky launch read the secret during a reload")
}
