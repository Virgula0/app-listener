package integrationtests

import (
	"regexp"
	"strconv"
	"strings"

	"github.com/testcontainers/testcontainers-go"
)

// Per-process state (code-suspect mark, taint, exec stamp) across fork: exploits/fork_shed. A fork the
// kernel refuses late frees a child that still carries its parent's pid; and the kernel skips a
// tracepoint program already running on that CPU, so overlapping forks run no fork program.

const (
	shedSecret = "/root/.aws/credentials"
	shedMarker = "TOP-SECRET-SHED-5C1E"
	shedStorms = 12 // storms at once on one CPU
)

var shedCount = regexp.MustCompile(`(?:STORM|SCAN)\|(\d+)\|(\d+)`)

// shedTotals sums the attempts and the leaks a run reported.
func (s *IntegrationSuite) shedTotals(out string) (tried, leaked int) {
	for _, m := range shedCount.FindAllStringSubmatch(out, -1) {
		t, _ := strconv.Atoi(m[1])
		l, _ := strconv.Atoi(m[2])
		tried, leaked = tried+t, leaked+l
	}
	s.Require().NotZerof(tried, "nothing was tried: %s", out)
	return tried, leaked
}

// atOnce runs cmd n times in parallel and waits.
func atOnce(n int, cmd string) string {
	return "for n in $(seq " + strconv.Itoa(n) + "); do " + cmd + " & done; wait"
}

func (s *IntegrationSuite) shedDaemon() testcontainers.Container {
	c := s.startContainer("ubuntu:latest", "linux/amd64", true, amd64Bin)
	for _, p := range []string{"/usr/bin/aws", "/usr/bin/shed-other"} {
		s.Require().NoError(c.CopyFileToContainer(s.ctx, absPath("./exploits/fork_shed"), p, 0o755))
	}
	code, out := s.exec(c, []string{"sh", "-c", "mkdir -p /etc/app-listener /root/.aws && printf '" + shedMarker + "\\n' > " + shedSecret})
	s.Require().Equalf(0, code, "setup: %s", out)
	s.startDaemon(c, "[watch /root/.aws]\nneed_encryption: false\n/usr/bin/aws")
	return c
}

// A launch its rules refuse stays refused, whatever it forks.
func (s *IntegrationSuite) TestDaemon_ForkKeepsSuspectMark() {
	c := s.shedDaemon()
	defer c.Terminate(s.ctx)
	run := func(env, args string) string {
		_, out := s.exec(c, []string{"sh", "-c", "SHED_FILE=" + shedSecret + " " + env + " /usr/bin/aws " + args + " 2>&1"})
		return out
	}
	s.Require().Contains(run("SHED=", ""), "LEAK|"+shedMarker, "a clean launch reads")
	s.Require().Contains(run("SHED=", "configure get"), "DENIED|", "the launch rule refuses")

	s.Run("failed fork", func() {
		s.Require().Contains(run("SHED=fail", ""), "LEAK|"+shedMarker, "a clean launch still reads after a failed fork")
		s.Require().Contains(run("SHED=fail", "configure get"), "DENIED|", "a failed fork cleared the mark")
	})
	s.Run("overlapping forks", func() {
		_, out := s.exec(c, []string{"sh", "-c", atOnce(shedStorms,
			"SHED=storm SHED_SECS=6 SHED_FILE="+shedSecret+" /usr/bin/aws configure get")})
		tried, leaked := s.shedTotals(out)
		s.T().Logf("%d forks, %d children without the mark", tried, leaked)
		s.Require().Zero(leaked, "a forked child lost its parent's mark")
		// The state of a clean parent must survive the same storm.
		_, out = s.exec(c, []string{"sh", "-c", atOnce(shedStorms, "SHED=storm SHED_SECS=3 SHED_FILE="+shedSecret+" /usr/bin/aws")})
		tried, read := s.shedTotals(out)
		s.Require().Equal(tried, read, "a clean parent's child was refused")
	})
}

// A process holding a secret stays unreadable to others, as do its children.
func (s *IntegrationSuite) TestDaemon_ForkKeepsTaint() {
	c := s.shedDaemon()
	defer c.Terminate(s.ctx)
	hold := func(env string, n, kids int) string {
		s.exec(c, []string{"sh", "-c", "rm -f /tmp/shed.*; for n in $(seq " + strconv.Itoa(n) + "); do SHED_FILE=" + shedSecret +
			" " + env + " setsid /usr/bin/aws > /tmp/shed.$n 2>&1 < /dev/null & done"})
		ready := "[ $(cat /tmp/shed.* | wc -l) -ge " + strconv.Itoa(n*max(1, kids)) + " ]"
		s.exec(c, []string{"sh", "-c", "for i in $(seq 100); do " + ready + " && break; sleep 0.1; done"})
		_, out := s.exec(c, []string{"sh", "-c", "cat /tmp/shed.* | SHED=scan /usr/bin/shed-other"})
		s.exec(c, []string{"sh", "-c", "pkill -x aws; true"})
		return out
	}
	s.Run("failed fork", func() {
		_, leaked := s.shedTotals(hold("SHED=taintfail", 1, 0))
		s.Require().Zero(leaked, "a failed fork cleared the taint")
	})
	s.Run("overlapping forks", func() {
		tried, leaked := s.shedTotals(hold("SHED=taintstorm SHED_KIDS=200", shedStorms, 200))
		s.T().Logf("%d children, %d readable", tried, leaked)
		s.Require().Equal(shedStorms*200, tried)
		s.Require().Zero(leaked, "a forked child lost its parent's taint")
	})
}

// The network guard's own copy of the mark.
func (s *IntegrationSuite) TestNetworkGuard_ForkKeepsSuspectMark() {
	c := s.netIntegrityContainer()
	const probe = netIntDir + "/shed"
	s.Require().NoError(c.CopyFileToContainer(s.ctx, absPath("./exploits/fork_shed"), probe, 0o755))
	s.startNetworkGuardStd(c, "-w", guardBinaryFlag(probe))
	defer s.stopNetGuard(c)
	const suspect = "LD_PRELOAD=" + netIntEvil + " SHED_PORT=1 "

	s.Require().Contains(s.netIntRun(c, "SHED_PORT=1 "+probe), "LEAK|", "a clean launch connects")
	s.Require().Contains(s.netIntRun(c, suspect+probe), "DENIED|", "LD_PRELOAD loses the network")
	s.Run("failed fork", func() {
		s.Require().Contains(s.netIntRun(c, suspect+"SHED=fail "+probe), "DENIED|", "a failed fork cleared the mark")
	})
	s.Run("overlapping forks", func() {
		tried, leaked := s.shedTotals(s.netIntRun(c, "{ "+strings.TrimSpace(atOnce(shedStorms, suspect+"SHED=storm SHED_SECS=6 "+probe))+"; }"))
		s.T().Logf("%d forks, %d children without the mark", tried, leaked)
		s.Require().Zero(leaked, "a forked child lost its parent's mark")
	})
}
