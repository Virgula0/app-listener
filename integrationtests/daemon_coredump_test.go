package integrationtests

import (
	"strings"

	"github.com/testcontainers/testcontainers-go"
)

const (
	coreMarker = "TOP-SECRET-COREDUMP-7A31"
	coreVictim = "/opt/core/victim"
	coreCtl    = "/opt/core/control"
)

// coreRun runs coredump_leak as bin in mode, reading file, dumping into a fresh dir, and returns its
// output plus every file the dump dir holds that carries coreMarker.
func (s *IntegrationSuite) coreRun(c testcontainers.Container, bin, mode, file string) (out, leaked string) {
	dir := "/tmp/cores-" + strings.TrimPrefix(bin, "/opt/core/") + "-" + mode
	_, out = s.exec(c, []string{"sh", "-c", "rm -rf " + dir + " && mkdir -m 1777 " + dir + " && " + bin + " " + mode +
		" " + file + " " + dir + " 2>&1"})
	_, leaked = s.exec(c, []string{"sh", "-c", "grep -rla " + coreMarker + " " + dir + " 2>/dev/null; true"})
	return out, strings.TrimSpace(leaked)
}

// A same-uid process that SIGSEGVs a whitelisted app reads its memory from the core dump, which the
// kernel writes past every file and ptrace gate. The daemon must refuse the dump (the app still dies
// of its signal) for an external signal, a raised one and a faulting thread, even once it is
// SIGKILLed (pinned links), while a binary no section whitelists keeps dumping.
func (s *IntegrationSuite) TestDaemon_CoredumpRefusedForWhitelisted() {
	c := s.startContainer("ubuntu:latest", "linux/amd64", true, amd64Bin)
	defer c.Terminate(s.ctx)
	s.exec(c, []string{"mkdir", "-p", "/exploits", "/opt/core", "/protected", "/etc/app-listener"})
	s.Require().NoError(c.CopyFileToContainer(s.ctx, absPath("./exploits/coredump_leak"), "/exploits/coredump_leak", 0o755),
		"copy coredump_leak (run make -C integrationtests/exploits)")
	code, out := s.exec(c, []string{"sh", "-c", "printf '" + coreMarker + "' > /protected/secret && chmod 644 /protected/secret" +
		" && printf '" + coreMarker + "' > /tmp/public && cp /exploits/coredump_leak " + coreVictim +
		" && cp /exploits/coredump_leak " + coreCtl + " 2>&1"})
	s.Require().Equalf(0, code, "setup: %s", out)

	out, _ = s.coreRun(c, coreCtl, "self", "/tmp/public")
	if !strings.Contains(out, "CORE=1") {
		s.T().Skipf("this host writes no core dumps (core_pattern or RLIMIT_CORE): %s", out)
	}

	s.startDaemon(c, "[watch /protected]\nneed_encryption: false\n"+coreVictim)
	check := func(when string) {
		for _, mode := range []string{"ext", "self", "thread"} {
			out, leaked := s.coreRun(c, coreVictim, mode, "/protected/secret")
			s.Require().Containsf(out, "READ|ok", "%s %s: the whitelisted victim must read its secret: %s\n%s",
				when, mode, out, s.readDaemonLog(c))
			s.Require().Containsf(out, "SIG=11 CORE=0", "%s %s: the whitelisted victim dumped core: %s\n%s",
				when, mode, out, s.readDaemonLog(c))
			s.Require().Emptyf(leaked, "%s %s: its secret is on disk in %s", when, mode, leaked)
		}
		out, _ := s.coreRun(c, coreCtl, "self", "/tmp/public")
		s.Require().Containsf(out, "SIG=11 CORE=1", "%s: a binary no section whitelists must still dump: %s", when, out)
	}
	check("daemon running")
	s.Require().Containsf(s.readDaemonLog(c), "op=COREDUMP", "the refused dump must be logged as op=COREDUMP:\n%s",
		s.readDaemonLog(c))

	s.exec(c, []string{"sh", "-c", "pkill -9 -f 'app-listener daemon'; sleep 1"})
	check("daemon SIGKILLed")
}

// Discord's chrome_crashpad_handler opens its --database (Crashpad) at start, and Discord aborts
// (SIGTRAP) when it can't. A scoped_binary line whitelists it on that watch path alone: it reads its
// database with the arguments Discord passes, never the vault's other trees, and the options that copy
// a file into a report (--attachment, in any getopt_long spelling) or dump another process mark it.
func (s *IntegrationSuite) TestDaemon_CrashpadHandlerScopedToItsDatabase() {
	c := s.startContainer("ubuntu:latest", "linux/amd64", true, amd64Bin)
	defer c.Terminate(s.ctx)
	const (
		vault    = "/vault/discord"
		crashpad = vault + "/Crashpad"
		storage  = vault + "/Local Storage"
		app      = "/opt/discord/Discord"
		handler  = "/opt/discord/chrome_crashpad_handler"
		dbMark   = "CRASHPAD-SETTINGS-51C0"
		tokMark  = "TOP-SECRET-DISCORD-TOKEN-9E22"
	)
	s.exec(c, []string{"mkdir", "-p", "/opt/discord", crashpad, storage, "/etc/app-listener"})
	for _, bin := range []string{app, handler} {
		s.Require().NoError(c.CopyFileToContainer(s.ctx, absPath("./exploits/launch_probe_plain"), bin, 0o755),
			"copy launch_probe_plain (run make -C integrationtests/exploits)")
	}
	code, out := s.exec(c, []string{"sh", "-c", "printf '" + dbMark + "' > " + crashpad + "/settings.dat && printf '" +
		tokMark + "' > '" + storage + "/leveldb' 2>&1"})
	s.Require().Equalf(0, code, "setup: %s", out)
	s.startDaemon(c, `[watch "`+vault+`"]
watch: "`+storage+`"
watch: "`+crashpad+`"
"`+app+`"
scoped_binary "`+crashpad+`" "`+handler+`"
need_encryption: false`)

	discordArgs := "--monitor-self-annotation=ptype=crashpad-handler --no-rate-limit --database=" + crashpad +
		" --url=https://f.a.k/e --annotation=_productName=discord --annotation=_version=1.0.175 " +
		"--annotation=plat=Linux --annotation=prod=Electron --annotation=ver=44.12.1 --initial-client-fd=33 " +
		"--shared-client-connection"
	run := func(bin, file, flags string) string {
		_, out := s.exec(c, []string{"sh", "-c", bin + " read '" + file + "' " + flags + " 2>&1"})
		return out
	}
	s.Require().Containsf(run(app, storage+"/leveldb", ""), "STOLEN|"+tokMark, "Discord must read its token store:\n%s",
		s.readDaemonLog(c))
	s.Require().Containsf(run(app, crashpad+"/settings.dat", ""), "STOLEN|"+dbMark, "Discord must read Crashpad")
	s.Require().Containsf(run(handler, crashpad+"/settings.dat", discordArgs), "STOLEN|"+dbMark,
		"the handler started as Discord starts it must read its database:\n%s", s.readDaemonLog(c))
	s.Require().NotContainsf(run(handler, storage+"/leveldb", discordArgs), tokMark,
		"the handler read the token store, outside its scope:\n%s", s.readDaemonLog(c))
	for _, flags := range []string{"--attachment=" + crashpad + "/settings.dat", "--att=/x", "--attachment /x",
		"--trace-parent-with-exception=0x1", "--monitor-self-argument=--attachment=/x"} {
		s.Require().NotContainsf(run(handler, crashpad+"/settings.dat", discordArgs+" "+flags), dbMark,
			"the handler started with %s read its database:\n%s", flags, s.readDaemonLog(c))
	}
	s.Require().Containsf(s.readDaemonLog(c), "op=LAUNCH  comm=chrome_crashpad", "the risky handler launches must "+
		"be marked:\n%s", s.readDaemonLog(c))
	s.exec(c, []string{"sh", "-c", "pkill -f 'app-listener daemon' || true"})
}
