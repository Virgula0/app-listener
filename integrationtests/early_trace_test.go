package integrationtests

// PEEKDATA fires no hook: a tracer attached while its target was nothing special keeps reading the
// target's memory. Processes older than the daemon keep their access, so their tracers must cost it.
func (s *IntegrationSuite) TestDaemon_TracerOlderThanTheGuard() {
	c := s.startContainer("ubuntu:latest", "linux/amd64", true, amd64Bin)
	defer c.Terminate(s.ctx)
	const secret = "EARLY-TRACE-SECRET-8E4C"
	s.exec(c, []string{"sh", "-c", "mkdir -p /protected /etc/app-listener /early /late /plain && printf " + secret + " > /protected/secret"})
	for _, p := range []string{"/usr/local/bin/app", "/usr/local/bin/tracer"} {
		s.Require().NoError(c.CopyFileToContainer(s.ctx, absPath("./exploits/early_trace"), p, 0o755))
	}
	s.exec(c, []string{"sh", "-c", `for w in early late; do
	(setsid tracer trace /usr/local/bin/app /$w /protected/secret $w > /tmp/$w.log 2>&1 &)
	until [ -e /$w/up ]; do sleep 0.05; done
done
until [ -e /early/seized ]; do sleep 0.05; done
(setsid app app /plain /protected/secret > /dev/null 2>&1 &); until [ -e /plain/up ]; do sleep 0.05; done`})
	s.startDaemon(c, "[watch /protected]\nneed_encryption: false\n/usr/local/bin/app")

	result := func(dir string) string {
		_, out := s.exec(c, []string{"sh", "-c", "touch /" + dir + "/go; for i in $(seq 100); do [ -s /tmp/" + dir + ".log ] && break; sleep 0.1; done; cat /tmp/" + dir + ".log"})
		return out
	}
	s.Require().Contains(result("early"), "APP|denied", "attached before the daemon started:\n%s", s.readDaemonLog(c))
	s.exec(c, []string{"sh", "-c", "touch /late/attach; until [ -e /late/seized ]; do sleep 0.05; done"})
	s.Require().Contains(result("late"), "ATTACH|", "attached to a process older than the daemon that had read nothing yet")

	_, out := s.exec(c, []string{"sh", "-c", "touch /plain/go; until [ -e /plain/read ]; do sleep 0.05; done; cat /plain/read; touch /plain/end"})
	s.Require().Contains(out, "ok", "control: an untraced process older than the daemon keeps its access")
}
