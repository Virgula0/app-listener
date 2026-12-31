package integrationtests

import "strings"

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

// A perf event hands its opener the target's user stack through no ptrace or file hook: opened on a
// program before or after its exec, from inside it, into another event's buffer, or on a whole CPU.
func (s *IntegrationSuite) TestDaemon_PerfEventsRefused() {
	c := s.startContainer("ubuntu:latest", "linux/amd64", true, amd64Bin)
	defer c.Terminate(s.ctx)
	const app, perf, secret, plain = "/usr/local/bin/app", "/usr/local/bin/perf_sample", "/protected/secret", "/plain"
	s.exec(c, []string{"sh", "-c", "mkdir -p /protected /etc/app-listener && printf MARK-PERF-7D21 | tee " + plain + " > " + secret})
	for _, p := range []string{app, perf} {
		s.Require().NoError(c.CopyFileToContainer(s.ctx, absPath("./exploits/perf_sample"), p, 0o755))
	}
	sample := func(how, bin, file string) string {
		cmd := perf + " " + how + " " + bin + " hold " + file + " 6"
		if how == "attach" || how == "cpu" {
			cmd = bin + " hold " + file + " 4 & v=$!; sleep 0.5; " + perf + " " + how
			if how == "attach" {
				cmd += " $v"
			}
			cmd += "; kill $v"
		}
		_, out := s.exec(c, []string{"sh", "-c", "exec 2>&1; " + cmd})
		return out
	}
	ways := []string{"exec", "self", "redirect", "attach", "cpu"}
	for _, how := range ways {
		out := sample(how, app, secret)
		if how == "cpu" && strings.Contains(out, "perf_event_open: Operation not permitted") {
			// Any guard on the host refuses it: its own daemon's, or another test's.
			s.T().Log("no control for cpu-wide events: another guard on this host already refuses them")
			continue
		}
		s.Require().Containsf(out, "LEAKED|PERF-7D21", "control, no daemon: %s must reach the stack", how)
	}
	s.exec(c, []string{"sh", "-c", "(WATCH=600 setsid " + perf + " exec " + app + " hold " + secret + " 1 /go > /tmp/early.log 2>&1 &); sleep 0.5"})
	s.startDaemon(c, "[watch /protected]\nneed_encryption: false\n"+app)

	for _, how := range ways {
		s.Require().NotContainsf(sample(how, app, secret), "LEAKED|", "%s read the secret:\n%s", how, s.readDaemonLog(c))
		if how != "cpu" {
			s.Require().Containsf(sample(how, perf, plain), "LEAKED|", "%s: a program with no secret can be profiled", how)
		}
	}
	s.Require().Contains(s.readDaemonLog(c), "op=PERF")
	// The kernel refuses another user's open only after the guard's hook: it must leave no trace that
	// keeps the target from starting a whitelisted program.
	_, out := s.exec(c, []string{"sh", "-c", "exec 2>&1; sh -c 'sleep 1; exec " + app + " hold " + secret + " 0' & v=$!; sleep 0.3; " +
		"setpriv --reuid=65534 --regid=65534 --clear-groups " + perf + " attach $v; wait $v; echo victim=$?"})
	s.Require().Contains(out, "perf_event_open: ", "fixture: another user's perf open is refused")
	s.Require().Containsf(out, "victim=0", "another user's refused perf open kept app from starting:\n%s", s.readDaemonLog(c))
	_, out = s.exec(c, []string{"sh", "-c", app + " hold " + secret + " 0; echo code=$?; touch /go; sleep 1; cat /tmp/early.log"})
	s.Require().Contains(out, "code=0", "control: app reads its resource")
	s.Require().Containsf(out, "hold: ", "an app sampled since before the daemon kept its access:\n%s", s.readDaemonLog(c))
}
