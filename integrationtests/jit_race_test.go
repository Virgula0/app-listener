package integrationtests

import (
	"regexp"
	"strconv"
)

// A whitelisted process may map code it wrote itself. Somebody else's writable fd on that file makes
// it their code, however the open is timed.
func (s *IntegrationSuite) TestDaemon_JitCodeForeignWriter() {
	c := s.startContainer("ubuntu:latest", "linux/amd64", true, amd64Bin)
	defer c.Terminate(s.ctx)
	const secret = "JIT-RACE-SECRET-5C1A"
	// Not root-only directories: files there would be trusted as system libraries.
	s.exec(c, []string{"sh", "-c", "mkdir -p /protected /etc/app-listener /work /late && chmod 777 /work /late && printf " + secret + " > /protected/secret"})
	for _, p := range []string{"/usr/local/bin/app", "/usr/local/bin/attacker"} {
		s.Require().NoError(c.CopyFileToContainer(s.ctx, absPath("./exploits/jit_race"), p, 0o755))
	}
	s.startDaemon(c, "[watch /protected]\nneed_encryption: false\n/usr/local/bin/app")

	s.Run("opened during the creation", func() {
		_, out := s.exec(c, []string{"sh", "-c",
			"for i in 1 2 3; do attacker attack /work & done; app victim /work 8; wait"})
		m := regexp.MustCompile(`RACE\|(\d+)\|(\d+)\|(\d+)`).FindStringSubmatch(out)
		s.Require().NotNil(m, out)
		s.T().Logf("%s rounds, %s with a foreign writer, %s mapped", m[1], m[2], m[3])
		held, err := strconv.Atoi(m[2])
		s.Require().NoError(err)
		s.Require().Greater(held, 100, "the attacker hardly ever got a writable fd: nothing was tested")
		s.Require().Equal("0", m[3], "a file another process holds open for writing was mapped executable")
	})

	s.Run("opened after the mapping", func() {
		_, out := s.exec(c, []string{"sh", "-c", "app late /late /protected/secret > /tmp/late.log 2>&1 & " +
			"for i in $(seq 50); do grep -q PATH= /tmp/late.log && break; sleep 0.1; done; " +
			"sh -c ': >> /late/code'; touch /late/go; wait; cat /tmp/late.log"})
		s.Require().Contains(out, "PATH=", "control: the app must map its own code")
		s.Require().Contains(out, "DENIED|", "another process can rewrite the code this one runs: %s", out)
	})

	s.Run("control: nobody else writes", func() {
		_, out := s.exec(c, []string{"sh", "-c", "rm /late/code; app late /late /protected/secret 2>&1"})
		s.Require().Contains(out, "LEAK|"+secret, out)
	})
}
