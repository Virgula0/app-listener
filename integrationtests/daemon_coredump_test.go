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

	// [a]: or pkill kills this shell too, before the sleep. While the kernel detaches the dead daemon's
	// unpinned hooks, a launch marked but not judged is refused.
	s.exec(c, []string{"sh", "-c", "pkill -9 -f '[a]pp-listener daemon'; sleep 1"})
	check("daemon SIGKILLed")
}

// Discord's chrome_crashpad_handler opens its --database (Crashpad) at start, and Discord aborts
// (SIGTRAP) when it can't. A scoped_binary line whitelists it on that watch path alone: it reads its
// database with the arguments Discord passes, never the vault's other trees, and the options that copy
// a file into a report (--attachment, in any getopt_long spelling) or dump another process mark it.
// Whatever database it is pointed at, no report leaves Crashpad: no move or link out, no network.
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
		tokMark + "' > '" + storage + "/leveldb' && mkdir " + crashpad + "/completed " + crashpad + "/pending" +
		" && printf '" + dbMark + "' > " + crashpad + "/completed/r.dmp && mkdir -m 1777 /tmp/out 2>&1"})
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
	// A --database of the caller's choosing (its pending/ a relative symlink into Crashpad) has the
	// handler upload or move out every report it holds: nothing it reads leaves the tree.
	sh := func(cmd string) string {
		_, out := s.exec(c, []string{"sh", "-c", cmd + " 2>&1"})
		return out
	}
	s.Require().Containsf(sh(handler+" move "+crashpad+"/completed/r.dmp "+crashpad+"/pending/r.dmp "+discordArgs),
		"MOVED|", "the handler must move a report inside its database:\n%s", s.readDaemonLog(c))
	for _, verb := range []string{"move", "link"} {
		out := sh(handler + " " + verb + " " + crashpad + "/pending/r.dmp /tmp/out/r-" + verb + " " + discordArgs)
		s.Require().Containsf(out, "MOVE|EPERM", "the handler's %s of a report out of the tree: %s\n%s", verb, out,
			s.readDaemonLog(c))
	}
	s.Require().Emptyf(strings.TrimSpace(sh("ls /tmp/out")), "a report left the tree")
	out = sh(handler + " net 9 " + discordArgs)
	s.Require().Containsf(out, "CONNECT|EPERM", "the handler reached the network: %s", out)
	s.Require().Containsf(out, "\nSENDTO|EPERM", "the handler sent a datagram: %s", out)
	// libcurl dials a SOCKS proxy over a unix socket (ALL_PROXY=socks5h://localhost/path).
	s.Require().Containsf(out, "UNIX_CONNECT|EPERM", "the handler connected a unix socket: %s", out)
	s.Require().Containsf(out, "UNIX_SENDTO|EPERM", "the handler sent an addressed unix datagram: %s", out)
	out = sh(app + " net 9")
	s.Require().Containsf(out, "CONNECT|ECONNREFUSED", "Discord itself keeps the network: %s", out)
	s.Require().Containsf(out, "\nSENDTO|ok", "Discord itself keeps the network: %s", out)
	s.Require().Containsf(out, "UNIX_CONNECT|ENOENT", "Discord itself keeps unix sockets: %s", out)
	s.Require().Containsf(out, "UNIX_SENDTO|ENOENT", "Discord itself keeps unix sockets: %s", out)

	// Whichever LSM object judges first reports the mark: the trust guard (TRUST DENIED) or the guard.
	log := s.readDaemonLog(c)
	s.Require().Containsf(log, "op=CONNECT  comm=chrome_crashpad", "the handler's network denial must be logged:\n%s", log)
	s.Require().Containsf(log, "resource=network", "the network denial must name no resource:\n%s", log)
	s.Require().Containsf(log, "op=ARGV  comm=chrome_crashpad", "the risky handler launches must be marked:\n%s", log)
	s.Require().Containsf(log, "DENIED  op=OPEN  comm=chrome_crashpad", "the out-of-scope read must be denied:\n%s", log)
	s.exec(c, []string{"sh", "-c", "pkill -f 'app-listener daemon' || true"})
}

// VS Code guards its whole profile, Crashpad included, and aborts when its crash handler can't stat
// its --database (Crashpad). A scoped_binary subtree of that one tree whitelists the handler there
// alone: it stats, lists and fills its database, but reads nothing else of the profile, moves no
// report into it, and can't attach to a running Code process (a minidump of its memory), which a
// whitelisted Code can.
func (s *IntegrationSuite) TestDaemon_CrashpadHandlerScopedInWholeTree() {
	c := s.startContainer("ubuntu:latest", "linux/amd64", true, amd64Bin)
	defer c.Terminate(s.ctx)
	const (
		vault    = "/vault/Code"
		crashpad = vault + "/Crashpad"
		state    = vault + "/User/state.vscdb"
		app      = "/opt/code/code"
		handler  = "/opt/code/chrome_crashpad_handler"
		dbMark   = "CRASHPAD-SETTINGS-77B2"
		tokMark  = "TOP-SECRET-VSCODE-TOKEN-4F19"
	)
	s.exec(c, []string{"mkdir", "-p", "/opt/code", crashpad + "/completed", vault + "/User", "/etc/app-listener"})
	for _, bin := range []string{app, handler} {
		s.Require().NoError(c.CopyFileToContainer(s.ctx, absPath("./exploits/launch_probe_plain"), bin, 0o755),
			"copy launch_probe_plain (run make -C integrationtests/exploits)")
	}
	code, out := s.exec(c, []string{"sh", "-c", "printf '" + dbMark + "' > " + crashpad + "/settings.dat && printf '" +
		tokMark + "' > " + state + " && printf '" + dbMark + "' > " + crashpad + "/completed/r.dmp 2>&1"})
	s.Require().Equalf(0, code, "setup: %s", out)
	s.startDaemon(c, `[watch "`+vault+`"]
"`+app+`"
scoped_binary "`+crashpad+`" "`+handler+`"
need_encryption: false`)

	codeArgs := "--no-rate-limit --database=" + crashpad + " --url=https://f.a.k/e --annotation=_productName=VSCode " +
		"--annotation=plat=Linux --annotation=prod=Electron --initial-client-fd=33 --shared-client-connection"
	sh := func(cmd string) string {
		_, out := s.exec(c, []string{"sh", "-c", cmd + " 2>&1"})
		return out
	}
	s.Require().Containsf(sh(app+" read "+state), "STOLEN|"+tokMark, "Code must read its profile:\n%s", s.readDaemonLog(c))
	s.Require().Containsf(sh(app+" read "+crashpad+"/settings.dat"), "STOLEN|"+dbMark, "Code must read Crashpad")
	s.Require().Containsf(sh(handler+" stat "+crashpad+" "+codeArgs), "STAT|"+crashpad,
		"the handler must stat its database (Code aborts otherwise):\n%s", s.readDaemonLog(c))
	s.Require().Containsf(sh(handler+" ls "+crashpad+" "+codeArgs), "ENTRY|settings.dat", "the handler must list its database")
	s.Require().Containsf(sh(handler+" read "+crashpad+"/settings.dat "+codeArgs), "STOLEN|"+dbMark,
		"the handler must read its database:\n%s", s.readDaemonLog(c))
	s.Require().Containsf(sh(handler+" mkdir "+crashpad+"/pending "+codeArgs), "MADE|", "the handler must make its database dirs")
	s.Require().Containsf(sh(handler+" move "+crashpad+"/completed/r.dmp "+crashpad+"/pending/r.dmp "+codeArgs), "MOVED|",
		"the handler must move a report inside its database:\n%s", s.readDaemonLog(c))

	s.Require().NotContainsf(sh(handler+" read "+state+" "+codeArgs), tokMark,
		"the handler read the profile outside Crashpad:\n%s", s.readDaemonLog(c))
	s.Require().NotContainsf(sh(handler+" stat "+state+" "+codeArgs), "STAT|", "the handler stat'ed the profile")
	s.Require().NotContainsf(sh(handler+" mkdir "+vault+"/x "+codeArgs), "MADE|", "the handler wrote the profile")
	s.Require().Containsf(sh(handler+" move "+crashpad+"/pending/r.dmp "+vault+"/User/r.dmp "+codeArgs), "MOVE|EPERM",
		"the handler moved a report into the profile")
	s.Require().NotContainsf(sh(handler+" read "+crashpad+"/settings.dat "+codeArgs+" --attachment="+state), dbMark,
		"the handler started with --attachment read its database:\n%s", s.readDaemonLog(c))

	// A Code process holding its token: the handler must not attach (its minidump would carry the
	// token wherever --database points), a whitelisted Code may, and an untainted process is the
	// handler's to attach.
	s.exec(c, []string{"sh", "-c", app + " hold " + state + " >/tmp/victim.out 2>&1 & echo $! > /tmp/vpid; sleep 1"})
	s.Require().Containsf(sh("cat /tmp/victim.out"), "STOLEN|"+tokMark, "the victim must hold the token")
	s.Require().Containsf(sh(handler+" seize $(cat /tmp/vpid) "+codeArgs), "ATTACH|EPERM",
		"the handler attached to a Code process holding its token:\n%s", s.readDaemonLog(c))
	s.Require().Containsf(sh(app+" seize $(cat /tmp/vpid)"), "ATTACH|ok", "a whitelisted Code must attach")
	s.Require().Containsf(sh("sleep 30 & "+handler+" seize $! "+codeArgs), "ATTACH|ok",
		"the handler must attach to an untainted process")

	log := s.readDaemonLog(c)
	s.Require().Containsf(log, "DENIED  op=OPEN  comm=chrome_crashpad", "the out-of-scope read must be denied:\n%s", log)
	s.Require().Containsf(log, "op=PTRACE", "the refused attach must be logged:\n%s", log)
	s.exec(c, []string{"sh", "-c", "pkill -f 'hold " + state + "'; pkill -f 'app-listener daemon' || true"})
}

// The same scope in an encrypted profile: Crashpad is hidden while the vault is locked, so the scope
// is deferred, guarded once the vault unlocks (its guard attached before the unlock, as every
// deferred tree's), and the vault re-locks at stop.
func (s *IntegrationSuite) TestDaemon_CrashpadHandlerScopedInLockedWholeTree() {
	c := s.startContainer("ubuntu:latest", "linux/amd64", true, amd64Bin)
	defer c.Terminate(s.ctx)
	s.copyFscryptHarness(c)
	const (
		mnt     = "/mnt/fscrypt-scope"
		app     = "/opt/code/code"
		handler = "/opt/code/chrome_crashpad_handler"
		dbMark  = "CRASHPAD-SETTINGS-0D5E"
		tokMark = "TOP-SECRET-VSCODE-TOKEN-A83C"
	)
	s.setupFscryptDirFilesystem(c, mnt) // skips the test if unsupported here
	root := mnt + "/Code"
	crashpad, state := root+"/Crashpad", root+"/User/state.vscdb"
	s.exec(c, []string{"mkdir", "-p", "/opt/code", crashpad, root + "/User", "/etc/app-listener"})
	for _, bin := range []string{app, handler} {
		s.Require().NoError(c.CopyFileToContainer(s.ctx, absPath("./exploits/launch_probe_plain"), bin, 0o755),
			"copy launch_probe_plain (run make -C integrationtests/exploits)")
	}
	code, out := s.exec(c, []string{"sh", "-c", "printf '" + dbMark + "' > " + crashpad + "/settings.dat && printf '" +
		tokMark + "' > " + state + " && head -c 32 /dev/zero > /etc/app-listener/fscrypt.key && " +
		"chmod 600 /etc/app-listener/fscrypt.key 2>&1"})
	s.Require().Equalf(0, code, "setup: %s", out)
	s.harnessMigrate(c, root)
	s.Require().True(s.harnessIsEncrypted(c, root), "setup: the profile must be encrypted before the daemon starts")

	config := `[watch "` + root + `"]
"` + app + `"
scoped_binary "` + crashpad + `" "` + handler + `"
need_encryption: true`
	s.exec(c, []string{"sh", "-c", "cat > /etc/app-listener/daemon.conf <<'EOF'\n" + config + "\nEOF"})
	s.launchDaemon(c)
	s.awaitDaemonUp(c, "")

	sh := func(cmd string) string {
		_, out := s.exec(c, []string{"sh", "-c", cmd + " 2>&1"})
		return out
	}
	s.Require().Containsf(sh(app+" read "+state), "STOLEN|"+tokMark, "Code must read its unlocked profile:\n%s",
		s.readDaemonLog(c))
	s.Require().Containsf(sh(handler+" stat "+crashpad+" --database="+crashpad), "STAT|"+crashpad,
		"the handler must stat its database once the vault unlocks:\n%s", s.readDaemonLog(c))
	s.Require().Containsf(sh(handler+" read "+crashpad+"/settings.dat --database="+crashpad), "STOLEN|"+dbMark,
		"the handler must read its database")
	s.Require().NotContainsf(sh(handler+" read "+state+" --database="+crashpad), tokMark,
		"the handler read the profile outside Crashpad:\n%s", s.readDaemonLog(c))
	s.Require().NotContainsf(sh("cat "+crashpad+"/settings.dat"), dbMark, "an unlisted reader read Crashpad")

	s.sigDaemon(c, "TERM")
	s.Require().True(s.awaitDaemonDead(c, daemonShutdownTimeout), "daemon did not exit after SIGTERM")
	s.Require().Truef(s.harnessIsEncrypted(c, root), "a graceful stop must re-lock the profile")
	s.exec(c, []string{"sh", "-c", "umount " + mnt + " 2>/dev/null; " + s.loopDetach() + "; true"})
}
