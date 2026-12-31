package integrationtests

import "strings"

// An overlay whose upperdir is above a guarded tree changes the names below it through the VFS, past
// every path_* hook: a subdirectory moved out stayed readable for good, and a library moved into a
// lib_dir loaded into the whitelisted app.
func (s *IntegrationSuite) TestDaemon_OverlayAboveTheTree() {
	c := s.startContainer("ubuntu:latest", "linux/amd64", true, amd64Bin)
	defer c.Terminate(s.ctx)
	const op, app = "/usr/local/bin/op", "/usr/local/bin/app"
	const secret, rt = "/.config/app", "/.local/rt"
	for _, p := range []string{op, app} {
		s.Require().NoError(c.CopyFileToContainer(s.ctx, absPath("./exploits/rawfsop"), p, 0o755))
	}
	// Two homes alike, each below an overlay: only /t/home is guarded.
	code, out := s.exec(c, []string{"sh", "-ec", `exec 2>&1
mkdir -p /t /etc/app-listener; mount -t tmpfs tmpfs /t
for h in home free; do
	mkdir -p /t/$h` + secret + `/dir/sub /t/$h` + secret + `/empty /t/$h` + rt + ` /t/$h.low /t/$h.work /t/$h.mnt
	for f in key old gone swap size dir/sub/token; do echo STACK-SECRET > /t/$h` + secret + `/$f; done
	echo lib > /t/$h/evil.so; echo other > /t/$h/other
	mount -t overlay overlay -o userxattr,lowerdir=/t/$h.low,upperdir=/t/$h,workdir=/t/$h.work /t/$h.mnt
done`})
	s.Require().Equalf(0, code, "setup: %s", out)
	s.startDaemon(c, "[watch /t/home"+secret+"]\nneed_encryption: false\n"+app+"\nlib_dir /t/home"+rt)

	// The first two would undo what later ones need: a run that is allowed takes them last.
	ops := []string{
		"rename SEC/dir /stolen", "rename SEC/key /key",
		"unlink SEC/gone", "rmdir SEC/empty", "mkdir SEC/new", "create SEC/planted", "mkfifo SEC/fifo", "symlink SEC/link",
		"link SEC/old /linked", "link /other SEC/linkedin", "exchange /other SEC/swap", "rename /evil.so RT/evil.so", "truncate SEC/size",
	}
	run := func(bin, base, what string) (int, string) {
		f := strings.Fields(what)
		for i := range f[1:] {
			f[i+1] = base + strings.NewReplacer("SEC", secret, "RT", rt).Replace(f[i+1])
		}
		return s.exec(c, append([]string{bin}, f...))
	}
	for i := range ops {
		what := ops[len(ops)-1-i]
		code, out := run(op, "/t/free.mnt", what)
		s.Require().Zerof(code, "control, unguarded tree: %s through the overlay: %s", what, out)
	}
	for _, base := range []string{"/t/home.mnt", "/t/home"} {
		for _, what := range ops {
			code, out := run(op, base, what)
			s.Require().NotZerof(code, "%s below %s was allowed\ndaemon log:\n%s", what, base, s.readDaemonLog(c))
			s.Require().Containsf(out, "not permitted", "%s below %s", what, base)
		}
	}
	_, out = s.exec(c, []string{"sh", "-c", "cat /t/home/stolen/sub/token /t/home/key /t/home/linked /t/home.mnt/stolen/sub/token 2>&1"})
	s.Require().NotContains(out, "STACK-SECRET")
	log := s.readDaemonLog(c)
	for _, t := range []string{"RENAME", "DELETE", "MKDIR", "MKNOD", "SYMLINK", "HARDLINK"} {
		s.Require().Contains(log, "DENIED  op="+t)
	}

	// The app changes its own tree through the overlay, and on it. Its lib_dir and what the tree's
	// content becomes are other tests' subject.
	for i := range ops[2:9] {
		what := ops[2+i]
		code, out := run(app, "/t/home.mnt", what)
		s.Require().Zerof(code, "the app's %s through the overlay: %s\ndaemon log:\n%s", what, out, s.readDaemonLog(c))
	}
	for _, what := range []string{"create SEC/a", "rename SEC/a SEC/b", "link SEC/b SEC/c", "exchange SEC/b SEC/old", "unlink SEC/c", "mkdir SEC/d", "rmdir SEC/d", "truncate SEC/size"} {
		code, out := run(app, "/t/home", what)
		s.Require().Zerof(code, "the app's %s: %s\ndaemon log:\n%s", what, out, s.readDaemonLog(c))
	}
}
