package integrationtests

import "strings"

const launderTool = "/tmp/trace_launder"

// A tracer attached to an unprivileged child runs a whitelisted program (`ssh-agent CMD`) just while the
// child execs another, then itself again: judged at that exec only, it kept the reader's memory.
func (s *IntegrationSuite) TestDaemon_Bypass_LaunderedTracer() {
	c := s.startContainer("ubuntu:latest", "linux/amd64", true, amd64Bin)
	defer c.Terminate(s.ctx)
	const reader, launcher, secret = "/usr/local/bin/reader", "/usr/local/bin/launcher", "/protected/secret"
	s.exec(c, []string{"sh", "-c", "mkdir -p /protected /etc/app-listener && printf TRACE-SECRET-91C4 > " + secret})
	for _, p := range []string{launderTool, reader, launcher} {
		s.Require().NoError(c.CopyFileToContainer(s.ctx, absPath("./exploits/trace_launder"), p, 0o755))
	}
	direct := []string{launderTool, "direct", secret, reader}
	launder := []string{launderTool, "launder", secret, reader, launcher}
	for _, how := range [][]string{direct, launder} {
		_, out := s.exec(c, how)
		s.Require().Containsf(out, "LEAKED|TRACE-SECRET-91C4", "control, no daemon: %s", how[1])
	}
	s.startDaemon(c, "[watch /protected]\nneed_encryption: false\n"+reader+"\n"+launcher)

	for _, how := range [][]string{direct, launder} {
		_, out := s.exec(c, how)
		s.Require().NotContainsf(out, "LEAKED|", "%s read a whitelisted program's memory:\n%s", how[1], s.readDaemonLog(c))
		s.Require().Contains(out, "READER_EXEC|Operation not permitted", how[1])
		if how[1] == "launder" {
			s.Require().Contains(out, "LAUNCHER_EXEC|Operation not permitted", "a whitelisted tracer took its tracee along")
		}
	}
	s.Require().Contains(s.readDaemonLog(c), "op=TRACED_EXEC")

	// Controls: untraced, the reader reads and the launcher launches.
	_, out := s.exec(c, []string{"sh", "-c", "timeout 1 " + reader + " hold " + secret + "; echo code=$?; " +
		launcher + " launch /usr/bin/echo launched ok"})
	s.Require().Contains(out, "code=124", "control: the reader opens its resource")
	s.Require().Contains(out, "launched ok", "control: a whitelisted program execs another")
}

// A guarded file whose own row is another resource's (hard-linked in both, or moved between them by a program
// listed in both) is judged by the tree it is in: the rename looked no further than that row.
func (s *IntegrationSuite) TestDaemon_Bypass_StaleRowRenamedOut() {
	c := s.startContainer("ubuntu:latest", "linux/amd64", true, amd64Bin)
	defer c.Terminate(s.ctx)
	const attacker, mover = "/tmp/xres_move", "/usr/local/bin/mover"
	s.exec(c, []string{"sh", "-c", "mkdir -p /resourceA /resourceB /out /etc/app-listener && printf LINKED-SECRET > /resourceB/linked && " +
		"ln /resourceB/linked /resourceA/linked && printf MOVED-SECRET > /resourceB/moved"})
	for _, p := range []string{attacker, mover} {
		s.Require().NoError(c.CopyFileToContainer(s.ctx, absPath("./exploits/xres_move"), p, 0o755))
	}
	s.startDaemon(c, "[watch /resourceA]\nneed_encryption: false\n"+mover+"\n\n[watch /resourceB]\nneed_encryption: false\n"+mover)

	for _, mv := range [][]string{{"/resourceB/moved", "/out/moved"}, {"/out/moved", "/resourceA/moved"}} {
		code, out := s.exec(c, []string{mover, "rename", mv[0], mv[1]})
		s.Require().Zerof(code, "fixture: the listed mover moves %s: %s", mv[0], out)
	}
	for _, src := range []string{"/resourceA/linked", "/resourceB/linked", "/resourceA/moved"} {
		_, out := s.exec(c, []string{"sh", "-c", attacker + " rename " + src + " /out/stolen; " + attacker + " read /out/stolen; rm -f /out/stolen"})
		s.Require().Containsf(out, "DENIED", "%s renamed out by an unlisted program", src)
		s.Require().NotContainsf(out, "STOLEN|", "%s read outside every tree:\n%s", src, s.readDaemonLog(c))
	}
	code, out := s.exec(c, []string{mover, "rename", "/resourceA/moved", "/resourceA/renamed"})
	s.Require().Zerof(code, "control: a program listed for the tree renames in it: %s", out)
}

// ACL xattrs and file flags have LSM hooks of their own since 6.2 and 6.17, and a watch names files without
// opening any: each is judged as the xattr, the stat or the listing it stands for.
func (s *IntegrationSuite) TestDaemon_Bypass_MetadataSideDoors() {
	c := s.startContainer("ubuntu:latest", "linux/amd64", true, amd64Bin)
	defer c.Terminate(s.ctx)
	const attacker, listed, secret = "/tmp/meta_probe", "/usr/local/bin/meta_probe", "/protected/secret"
	s.exec(c, []string{"sh", "-c", "mkdir -p /protected /etc/app-listener && printf x > " + secret + " && chmod 600 " + secret})
	for _, p := range []string{attacker, listed} {
		s.Require().NoError(c.CopyFileToContainer(s.ctx, absPath("./exploits/meta_probe"), p, 0o755))
	}
	s.startDaemon(c, "[watch /protected]\nneed_encryption: false\n"+listed)

	ops := []struct{ op, path string }{{"setacl", secret}, {"getacl", secret}, {"delacl", secret}, {"setflags", secret},
		{"getflags", secret}, {"inotify", "/protected"}, {"inotify", secret}, {"fanotify", "/protected"}}
	for _, o := range ops {
		_, out := s.exec(c, []string{listed, o.op, o.path})
		if strings.Contains(out, "UNSUPPORTED") {
			s.T().Logf("%s: unsupported by this kernel or filesystem", o.op)
			continue
		}
		s.Require().Containsf(out, "OK", "control: a listed program's %s", o.op)
		_, out = s.exec(c, []string{attacker, o.op, o.path})
		s.Require().Containsf(out, "REFUSED|", "an unlisted program's %s on %s:\n%s", o.op, o.path, s.readDaemonLog(c))
	}
	_, out := s.exec(c, []string{"sh", "-c", "stat -c mode=%a " + secret + " 2>&1; " + attacker + " getacl /protected; ls -ld /protected; echo code=$?"})
	s.Require().Contains(out, "OK", "the watched directory's own metadata stays readable")
	s.Require().Contains(out, "code=0")
	s.Require().NotContains(out, "mode=")
}
