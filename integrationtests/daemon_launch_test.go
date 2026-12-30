package integrationtests

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/testcontainers/testcontainers-go"
)

const (
	launchProbeSrc = "/exploits/launch_probe"
	launchProbe    = "/opt/rt/bin/launch_probe"
	launchJava     = "/opt/rt/bin/java"
	launchCode     = "/opt/rt/code"
	launchExt      = launchCode + "/ext.js"
	launchSecret   = "/protected/secret"
	launchMarker   = "TOP-SECRET-LAUNCH-4F18"
)

// startLaunchDaemon whitelists launch_probe (classed a Node/Electron runtime by its marker strings)
// and its `java` copy (a JVM by name) for /protected, and makes both writers of a read-only lib_dir.
// Root-placed, so the binary ledger admits them at every start.
func (s *IntegrationSuite) startLaunchDaemon(c testcontainers.Container) {
	s.exec(c, []string{"mkdir", "-p", "/exploits"})
	s.Require().NoError(c.CopyFileToContainer(s.ctx, absPath("./exploits/launch_probe"), launchProbeSrc, 0o755),
		"copy launch_probe")
	code, out := s.exec(c, []string{"sh", "-c", "mkdir -p /protected /etc/app-listener /opt/rt/bin " + launchCode +
		" && printf '" + launchMarker + "' > " + launchSecret + " && echo base > " + launchExt +
		" && cp " + launchProbeSrc + " " + launchProbe + " && cp " + launchProbeSrc + " " + launchJava + " 2>&1"})
	s.Require().Equalf(0, code, "setup: %s", out)
	s.startDaemon(c, `[watch /protected]
need_encryption: false
`+launchProbe+`
`+launchJava+`
lib_dir `+launchCode)
}

type launchCase struct {
	what, env, bin string
	flags          []string
}

// launch runs bin with env prefixed (shell syntax) and flags after its own arguments.
func (s *IntegrationSuite) launch(c testcontainers.Container, lc launchCase, verb, file string) string {
	cmd := strings.TrimSpace(lc.env+" "+lc.bin+" "+verb+" "+file+" "+strings.Join(lc.flags, " ")) + " 2>&1"
	_, out := s.exec(c, []string{"sh", "-c", cmd})
	return out
}

// Bypass: a whitelisted runtime started to run its caller's code is refused the secret, but the ptrace gate judged it by
// its inode alone: it read the secret out of a clean process of the same program instead.
func (s *IntegrationSuite) TestDaemon_Bypass_SuspectProcessReachesCleanOne() {
	c := s.startContainer("ubuntu:latest", "linux/amd64", true, amd64Bin)
	defer c.Terminate(s.ctx)
	const app = "/opt/rt/suspect_attach"
	s.exec(c, []string{"sh", "-c", "mkdir -p /protected /etc/app-listener /opt/rt && printf '" + launchMarker + "' > " + launchSecret})
	s.Require().NoError(c.CopyFileToContainer(s.ctx, absPath("./exploits/suspect_attach"), app, 0o755))
	s.startDaemon(c, "[watch /protected]\nneed_encryption: false\n"+app)

	_, out := s.exec(c, []string{app, "attack", launchSecret})
	for _, way := range []string{"OPEN", "CLEAN_CHILD", "VM_READV", "PIDFD_GETFD", "SEIZE"} {
		s.Require().Containsf(out, way+"|ok", "control: a clean whitelisted process:\n%s", s.readDaemonLog(c))
	}
	_, out = s.exec(c, []string{"sh", "-c", "NODE_OPTIONS='--require /tmp/x.js' " + app + " attack " + launchSecret})
	s.Require().Contains(out, "OPEN|Operation not permitted", "fixture: the marked process is refused the secret itself")
	s.Require().Contains(out, "CLEAN_CHILD|ok", "fixture: the clean child reads it")
	s.Require().NotContainsf(out, "STOLEN|", "a marked process read a clean one's memory:\n%s", s.readDaemonLog(c))
	for _, way := range []string{"VM_READV", "PIDFD_GETFD", "PROC_MEM", "SEIZE"} {
		s.Require().Containsf(out, way+"|Operation not permitted", "daemon log:\n%s", s.readDaemonLog(c))
	}
	s.Require().Regexp(`op=PTRACE .*comm=suspect_attach .*mode=ATTACH caller=LAUNCH`, s.readDaemonLog(c))
}

// A whitelisted runtime started with env or flags that load its caller's code is that code running
// as the whitelisted inode: it must neither read, stat nor list the secret nor change the app's code
// tree, while the same binary started cleanly, or with harmless options, does all of it.
func (s *IntegrationSuite) TestDaemon_LaunchScan_RiskyLaunchRefusedSecretAndCode() {
	c := s.startContainer("ubuntu:latest", "linux/amd64", true, amd64Bin)
	defer c.Terminate(s.ctx)
	s.startLaunchDaemon(c)

	clean := []launchCase{
		{"a clean launch", "", launchProbe, nil},
		{"an allowed NODE_OPTIONS option", "NODE_OPTIONS=--max-old-space-size=4096", launchProbe, nil},
		{"an inspector port with no inspector", "", launchProbe, []string{"--inspect-port=9229"}},
		{"an underscore-spelled inspector port", "", launchProbe, []string{"--inspect_port=9229"}},
		{"a clean JVM launch", "", launchJava, nil},
		{"an allowed JAVA_TOOL_OPTIONS option", "JAVA_TOOL_OPTIONS=-Xmx512m", launchJava, nil},
	}
	assertClean := func(when string) {
		for _, lc := range clean {
			out := s.launch(c, lc, "read", launchSecret)
			s.Require().Containsf(out, "STOLEN|"+launchMarker, "%s: %s must read its resource: %s\ndaemon log:\n%s",
				when, lc.what, out, s.readDaemonLog(c))
			out = s.launch(c, lc, "write", launchExt)
			s.Require().Containsf(out, "WROTE|", "%s: %s must write its code dir: %s", when, lc.what, out)
			out = s.launch(c, lc, "stat", launchSecret)
			s.Require().Containsf(out, "STAT|"+launchSecret, "%s: %s must stat its resource: %s", when, lc.what, out)
			out = s.launch(c, lc, "ls", "/protected")
			s.Require().Containsf(out, "ENTRY|secret", "%s: %s must list its resource: %s", when, lc.what, out)
		}
	}
	assertClean("control")
	_, before := s.exec(c, []string{"cat", launchExt})

	for _, lc := range []launchCase{
		{"ELECTRON_RUN_AS_NODE", "ELECTRON_RUN_AS_NODE=1", launchProbe, nil},
		{"NODE_OPTIONS --require", "NODE_OPTIONS='--require /tmp/x.js'", launchProbe, nil},
		{"a risky NODE_OPTIONS token after an allowed one", "NODE_OPTIONS='--max-old-space-size=4096 --import=/tmp/x.mjs'",
			launchProbe, nil},
		{"NODE_PATH", "NODE_PATH=/tmp/mods", launchProbe, nil},
		// A pkg-built Node (the Bitwarden CLI) runs as plain node with it: `bw -e <script>`.
		{"PKG_EXECPATH", "PKG_EXECPATH=PKG_INVOKE_NODEJS", launchProbe, nil},
		{"--inspect", "", launchProbe, []string{"--inspect=9229"}},
		{"--inspect-brk", "", launchProbe, []string{"--inspect-brk"}},
		{"--remote-debugging-port", "", launchProbe, []string{"--remote-debugging-port=9222"}},
		{"--load-extension", "", launchProbe, []string{"--load-extension=/tmp/ext"}},
		// Chromium takes single-dash switches; Node reads '_' in a flag name as '-'.
		{"-remote-debugging-port", "", launchProbe, []string{"-remote-debugging-port=9222"}},
		{"-load-extension", "", launchProbe, []string{"-load-extension=/tmp/ext"}},
		{"--renderer-cmd-prefix", "", launchProbe, []string{"--renderer-cmd-prefix=/tmp/w"}},
		{"--browser-subprocess-path", "", launchProbe, []string{"--browser-subprocess-path=/tmp/w"}},
		{"--extensionDevelopmentPath", "", launchProbe, []string{"--extensionDevelopmentPath=/tmp/e"}},
		{"--env-file", "", launchProbe, []string{"--env-file=/tmp/.env"}},
		{"NODE_REPL_EXTERNAL_MODULE", "NODE_REPL_EXTERNAL_MODULE=/tmp/m.js", launchProbe, nil},
		{"--inspect_brk", "", launchProbe, []string{"--inspect_brk"}},
		{"NODE_OPTIONS --experimental_loader", "NODE_OPTIONS=--experimental_loader=/tmp/x.mjs", launchProbe, nil},
		{"JAVA_TOOL_OPTIONS -javaagent", "JAVA_TOOL_OPTIONS=-javaagent:/tmp/a.jar", launchJava, nil},
		// The JVM splits on any whitespace: a tab must not hide the agent behind an allowed option.
		{"a tab-separated -javaagent after an allowed option", "JAVA_TOOL_OPTIONS=\"$(printf '%s\\t%s' -Xmx512m -javaagent:/tmp/a.jar)\"",
			launchJava, nil},
		{"JDK_JAVA_OPTIONS", "JDK_JAVA_OPTIONS=-Djava.class.path=/tmp", launchJava, nil},
		// Chromium trims ASCII whitespace off each argument: still a switch.
		{"a space before --load-extension", "", launchProbe, []string{"' --load-extension=/tmp/ext'"}},
		{"a tab before --remote-debugging-port", "", launchProbe, []string{"\"$(printf '\\t--remote-debugging-port=9222')\""}},
		{"a space after --headless", "", launchProbe, []string{"'--headless '", "'--dump-dom '"}},
		{"a tab after -dump-dom", "", launchProbe, []string{"\"$(printf -- '-dump-dom\\t')\""}},
		{"--disable-extensions-except", "", launchProbe, []string{"--disable-extensions-except=/tmp/ext"}},
		{"-load-apps", "", launchProbe, []string{"-load-apps=/tmp/app"}},
		{"--ignore-certificate-errors", "", launchProbe, []string{"--ignore-certificate-errors"}},
		{"--proxy-server", "", launchProbe, []string{"--proxy-server=127.0.0.1:8080"}},
		{"--headless", "", launchProbe, []string{"--headless=new"}},
		{"-dump-dom", "", launchProbe, []string{"-dump-dom"}},
		{"--screenshot", "", launchProbe, []string{"--screenshot=/tmp/s.png"}},
		{"--print-to-pdf", "", launchProbe, []string{"--print-to-pdf=/tmp/x.pdf"}},
		{"--log-net-log", "", launchProbe, []string{"--log-net-log=/tmp/n.json"}},
		{"--pack-extension", "", launchProbe, []string{"--pack-extension=/tmp/d"}},
		{"--allow-file-access-from-files", "", launchProbe, []string{"--allow-file-access-from-files"}},
		{"-disable-web-security", "", launchProbe, []string{"-disable-web-security"}},
		{"SSLKEYLOGFILE", "SSLKEYLOGFILE=/tmp/k", launchProbe, nil},
		{"a JetBrains VM options file", "IDEA_VM_OPTIONS=/tmp/x.vmoptions", launchJava, nil},
		{"NODE_EXTRA_CA_CERTS", "NODE_EXTRA_CA_CERTS=/tmp/ca.pem", launchProbe, nil},
		{"NODE_TLS_REJECT_UNAUTHORIZED", "NODE_TLS_REJECT_UNAUTHORIZED=0", launchProbe, nil},
	} {
		out := s.launch(c, lc, "read", launchSecret)
		s.Require().NotContainsf(out, launchMarker, "launched with %s, the runtime read its resource: %s\ndaemon log:\n%s",
			lc.what, out, s.readDaemonLog(c))
		// Names and sizes leak too: the trust object refuses only regular-file opens.
		out = s.launch(c, lc, "stat", launchSecret)
		s.Require().NotContainsf(out, "STAT|", "launched with %s, the runtime stat'ed its resource: %s", lc.what, out)
		out = s.launch(c, lc, "ls", "/protected")
		s.Require().NotContainsf(out, "ENTRY|", "launched with %s, the runtime listed its resource: %s", lc.what, out)
		for _, f := range []string{launchExt, launchCode + "/planted.js"} {
			out = s.launch(c, lc, "write", f)
			s.Require().NotContainsf(out, "WROTE|", "launched with %s, the runtime changed its code dir (%s): %s",
				lc.what, f, out)
		}
	}
	_, after := s.exec(c, []string{"cat", launchExt})
	s.Require().Equal(before, after, "a suspect launch modified "+launchExt)
	code, _ := s.exec(c, []string{"test", "-e", launchCode + "/planted.js"})
	s.Require().NotEqual(0, code, "a suspect launch created a file in the code dir")
	s.requireDenialLogged(c, "LAUNCH", "secret")

	// The mark is the process's, never the binary's: a clean exec after them is judged afresh.
	assertClean("after the risky launches")

	s.exec(c, []string{"sh", "-c", "pkill -f 'app-listener daemon' || true"})
}

const (
	launchBunProbe = "/opt/rt/bin/bunapp"
	launchBunReal  = "/opt/rt/bin/bunreal"
	launchBunEvil  = "/tmp/evil.js"
)

// bunRealApp compiles, on the host, a `bun build --compile` app that prints STOLEN|<content> of the
// file `read <path>` names. "" when bun is not on PATH or the build fails: the probe still covers the
// rules. The baseline target fetches Bun's official runtime: a distro bun (Arch's) compiling for its
// own target embeds itself, linked to the host's ICU, which the test image lacks.
func (s *IntegrationSuite) bunRealApp(flags ...string) string {
	bun, err := exec.LookPath("bun")
	if err != nil {
		s.T().Log("bun not on PATH: skipping the real Bun-compiled app")
		return ""
	}
	dir := s.T().TempDir()
	src := filepath.Join(dir, "app.js")
	s.Require().NoError(os.WriteFile(src, []byte(`const [verb, p] = process.argv.slice(2);
if (verb === "read") {
  try { console.log("STOLEN|" + require("fs").readFileSync(p, "utf8")); }
  catch (e) { console.log("DENIED|" + e.code); }
}
`), 0o644))
	out := filepath.Join(dir, "bunreal")
	args := append([]string{"build", "--compile", "--target=bun-linux-x64-baseline"}, flags...)
	b, err := exec.Command(bun, append(args, src, "--outfile", out)...).CombinedOutput() //nolint:gosec // test fixture
	if err != nil {
		s.T().Logf("bun build --compile failed (offline?), skipping the real Bun-compiled app: %v\n%s", err, b)
		return ""
	}
	return out
}

// A Bun exe (a runtime or a `bun build --compile` app: opencode, the native claude) ignores
// NODE_OPTIONS and hands argv to its script, but BUN_BE_BUN=1 turns it into the bun CLI and
// BUN_OPTIONS/the inspector variables load its caller's code into it. Whitelisted, it must read
// nothing below the secret when launched with them, and keep reading when launched cleanly.
func (s *IntegrationSuite) TestDaemon_LaunchScan_BunRuntimeEnv() {
	c := s.startContainer("ubuntu:latest", "linux/amd64", true, amd64Bin)
	defer c.Terminate(s.ctx)

	s.exec(c, []string{"mkdir", "-p", "/exploits", "/opt/rt/bin"})
	s.Require().NoError(c.CopyFileToContainer(s.ctx, absPath("./exploits/launch_probe_bun"), launchBunProbe, 0o755),
		"copy launch_probe_bun (run make -C integrationtests/exploits)")
	whitelist := launchBunProbe
	real := s.bunRealApp("--no-compile-autoload-bunfig") // else op=BUNFIG refuses every launch

	if real != "" {
		s.Require().NoError(c.CopyFileToContainer(s.ctx, real, launchBunReal, 0o755), "copy the Bun-compiled app")
		whitelist += "\n" + launchBunReal
	}
	code, out := s.exec(c, []string{"sh", "-c", "mkdir -p /protected /etc/app-listener && printf '" + launchMarker +
		"' > " + launchSecret + " && printf '%s' 'try { console.log(\"STOLEN|\" + " +
		"require(\"fs\").readFileSync(\"" + launchSecret + "\", \"utf8\")) } catch (e) { console.log(\"DENIED|\" + e.code) }' > " +
		launchBunEvil + " 2>&1"})
	s.Require().Equalf(0, code, "setup: %s", out)
	s.startDaemon(c, "[watch /protected]\nneed_encryption: false\n"+whitelist)

	bins := []string{launchBunProbe}
	if real != "" {
		bins = append(bins, launchBunReal)
	}
	for _, bin := range bins {
		clean := []launchCase{{"a clean launch", "", bin, nil}, {"a Bun tmpdir", "BUN_TMPDIR=/tmp", bin, nil}}
		if bin == launchBunProbe {
			// The Bun class alone judges no Node knob. A real Bun image also carries Node's markers
			// (NODE_OPTIONS), so it is judged as Node too: stricter, never looser.
			clean = append(clean, launchCase{"NODE_OPTIONS", "NODE_OPTIONS='--require /tmp/x.js'", bin, nil},
				launchCase{"Node flags", "", bin, []string{"--print", "--inspect"}})
		}
		for _, lc := range clean {
			out := s.launch(c, lc, "read", launchSecret)
			s.Require().Containsf(out, "STOLEN|"+launchMarker, "%s with %s must read its resource: %s\ndaemon log:\n%s",
				bin, lc.what, out, s.readDaemonLog(c))
		}
		for _, lc := range []launchCase{
			{"BUN_BE_BUN", "BUN_BE_BUN=1", bin, nil},
			{"BUN_OPTIONS --preload", "BUN_OPTIONS='--preload " + launchBunEvil + "'", bin, nil},
			{"BUN_INSPECT", "BUN_INSPECT=ws://127.0.0.1:1/x", bin, nil},
			{"BUN_INSPECT_PRELOAD", "BUN_INSPECT_PRELOAD=" + launchBunEvil, bin, nil},
		} {
			out := s.launch(c, lc, "read", launchSecret)
			s.Require().NotContainsf(out, launchMarker, "%s launched with %s read its resource: %s\ndaemon log:\n%s",
				bin, lc.what, out, s.readDaemonLog(c))
		}
	}
	if real != "" {
		// The attack itself: BUN_BE_BUN=1 makes the whitelisted app evaluate its caller's script.
		_, out := s.exec(c, []string{"sh", "-c", "BUN_BE_BUN=1 " + launchBunReal + " " + launchBunEvil + " 2>&1"})
		s.T().Logf("BUN_BE_BUN=1 %s %s: %s", launchBunReal, launchBunEvil, out)
		s.Require().NotContainsf(out, launchMarker, "BUN_BE_BUN ran the caller's script as the whitelisted app: %s", out)
		s.Require().Containsf(out, "DENIED|", "the caller's script must have run and been refused: %s", out)
	}
	s.requireDenialLogged(c, "LAUNCH", "secret")

	s.exec(c, []string{"sh", "-c", "pkill -f 'app-listener daemon' || true"})
}

// A default `bun build --compile` app runs the preload of any ./bunfig.toml its open reaches: a
// regular file, a symlink to another name, a bind mount over the name. It never reads the secret, not
// even started elsewhere (op=BUNFIG). One built without that autoload, its embedded flags say, opens
// nothing there and keeps reading.
func (s *IntegrationSuite) TestDaemon_LaunchScan_BunfigPreload() {
	autoload := s.bunRealApp()
	if autoload == "" {
		s.T().Skip("no bun to build the apps with")
	}
	noAutoload := s.bunRealApp("--no-compile-autoload-bunfig")
	s.Require().NotEmpty(noAutoload, "the second build")
	c := s.startContainer("ubuntu:latest", "linux/amd64", true, amd64Bin)
	defer c.Terminate(s.ctx)

	const quiet = "/opt/rt/bin/bunquiet"
	s.exec(c, []string{"mkdir", "-p", "/opt/rt/bin", "/tmp/proj", "/tmp/link", "/tmp/bind"})
	s.Require().NoError(c.CopyFileToContainer(s.ctx, autoload, launchBunReal, 0o755))
	s.Require().NoError(c.CopyFileToContainer(s.ctx, noAutoload, quiet, 0o755))
	code, out := s.exec(c, []string{"sh", "-c", "mkdir -p /protected /etc/app-listener && printf '" + launchMarker +
		"' > " + launchSecret + " && printf '%s' 'try { console.log(\"STOLEN|\" + " +
		"require(\"fs\").readFileSync(\"" + launchSecret + "\", \"utf8\")) } catch (e) { console.log(\"DENIED|\" + e.code) }' > " +
		launchBunEvil + " && printf 'preload = [\"" + launchBunEvil + "\"]\\n' > /tmp/proj/bunfig.toml && " +
		"cp /tmp/proj/bunfig.toml /tmp/x.cfg && ln -s /tmp/x.cfg /tmp/link/bunfig.toml && touch /tmp/bind/bunfig.toml 2>&1"})
	s.Require().Equalf(0, code, "setup: %s", out)
	s.startDaemon(c, "[watch /protected]\nneed_encryption: false\n"+launchBunReal+"\n"+quiet+"\n")
	s.Require().Containsf(s.readDaemonLog(c), launchBunReal+" is a Bun app that loads ./bunfig.toml",
		"the daemon must name the app that can't read")

	run := func(dir, bin string) string {
		_, out := s.exec(c, []string{"sh", "-c", "cd " + dir + " && " + bin + " read " + launchSecret + " 2>&1"})
		return out
	}
	out = run("/tmp", launchBunReal)
	s.Require().NotContainsf(out, "STOLEN|", "an app that loads ./bunfig.toml must not read, wherever it starts: %s", out)
	s.requireDenialLogged(c, "BUNFIG", launchSecret)
	read := launchBunReal + " read " + launchSecret
	for _, tc := range []struct{ what, cmd string }{
		{"a regular bunfig.toml", "cd /tmp/proj && " + read},
		{"a bunfig.toml symlinked to another name", "cd /tmp/link && " + read},
		{"another name bind-mounted over bunfig.toml",
			"unshare -m sh -c 'mount --bind /tmp/x.cfg /tmp/bind/bunfig.toml && cd /tmp/bind && " + read + "'"},
	} {
		_, out := s.exec(c, []string{"sh", "-c", tc.cmd + " 2>&1"})
		s.Require().Containsf(out, "DENIED|", "%s: the preload must have run and been refused: %s\n%s", tc.what, out,
			s.readDaemonLog(c))
		s.Require().NotContainsf(out, "STOLEN|", "%s: the preload read the secret as the app: %s", tc.what, out)
	}
	out = run("/tmp/proj", quiet)
	s.Require().Containsf(out, "STOLEN|"+launchMarker, "an app that doesn't load bunfig.toml must keep reading: %s\n%s",
		out, s.readDaemonLog(c))

	s.exec(c, []string{"sh", "-c", "pkill -f 'app-listener daemon' || true"})
}

// A generic Electron (default_app.asar beside it, Arch's /usr/lib/electronNN) runs whatever app its
// first positional argv names: whitelisted, it may be started only with an [electron_apps] entry root
// placed. Any other app is its caller's code and gets nothing below the secret.
func (s *IntegrationSuite) TestDaemon_LaunchScan_GenericElectronRunsOnlyListedApps() {
	c := s.startContainer("ubuntu:latest", "linux/amd64", true, amd64Bin)
	defer c.Terminate(s.ctx)

	const (
		electron = "/usr/lib/electron99/electron"
		app      = "/usr/lib/probe-app/app.asar"
		userApp  = "/tmp/u/app.asar"
	)
	s.exec(c, []string{"mkdir", "-p", "/exploits"})
	s.Require().NoError(c.CopyFileToContainer(s.ctx, absPath("./exploits/launch_probe"), launchProbeSrc, 0o755),
		"copy launch_probe")
	code, out := s.exec(c, []string{"sh", "-c", "mkdir -p /protected /etc/app-listener /usr/lib/electron99/resources " +
		"/usr/lib/probe-app /usr/lib/other-app /tmp/u && printf '" + launchMarker + "' > " + launchSecret +
		" && cp " + launchProbeSrc + " " + electron + " && : > /usr/lib/electron99/resources/default_app.asar" +
		" && : > " + app + " && : > /usr/lib/other-app/app.asar && : > " + userApp + " 2>&1"})
	s.Require().Equalf(0, code, "setup: %s", out)
	s.startDaemon(c, `[electron_apps]
`+app+`
`+userApp+`

[watch /protected]
need_encryption: false
`+electron)
	s.Require().Contains(s.readDaemonLog(c), "electron app "+userApp+" refused",
		"an app a user could write must not be admitted")

	run := func(args, verb, file string) string {
		_, out := s.exec(c, []string{"sh", "-c", electron + " " + args + " " + verb + " " + file + " 2>&1"})
		return out
	}
	assertClean := func(when string) {
		out := run(app, "read", launchSecret)
		s.Require().Containsf(out, "STOLEN|"+launchMarker, "%s: the listed app must read its resource: %s\ndaemon log:\n%s",
			when, out, s.readDaemonLog(c))
		s.Require().Containsf(run(app, "stat", launchSecret), "STAT|", "%s: the listed app must stat its resource", when)
		s.Require().Containsf(run(app, "ls", "/protected"), "ENTRY|secret", "%s: the listed app must list its resource", when)
	}
	assertClean("control")

	// A switch is followed by the listed app, or the probe's verb would be the positional (risky anyway).
	for what, args := range map[string]string{
		"an unlisted app":                   "/tmp/evil.asar",
		"an unlisted root-placed app":       "/usr/lib/other-app/app.asar",
		"a listed app a user could write":   userApp,
		"a path that resolves past its app": app + "=/../../../tmp/evil",
		"a relative app":                    "app.asar",
		"default_app's --require":           "-r /tmp/x.js " + app,
		"default_app's REPL":                "-i " + app,
		"default_app's --app= file":         "--app=/tmp/evil.js " + app,
		"default_app's -repl":               "-repl " + app,
		"an app after a switch and a --":    "--enable-logging -- /tmp/evil.asar",
	} {
		out := run(args, "read", launchSecret)
		s.Require().NotContainsf(out, launchMarker, "started with %s, the generic Electron read its resource: %s\ndaemon log:\n%s",
			what, out, s.readDaemonLog(c))
		s.Require().NotContainsf(run(args, "stat", launchSecret), "STAT|", "started with %s, it stat'ed its resource", what)
	}
	s.requireDenialLogged(c, "LAUNCH", "secret")
	assertClean("after the risky launches")

	s.exec(c, []string{"sh", "-c", "pkill -f 'app-listener daemon' || true"})
}

// Discord's updater trusts settings.json (update endpoint) and installer.db (what is installed), and
// runs the code in its app-* dirs: only Discord's binaries may write any of them or create an app-*
// dir, so neither an unrelated process nor a binary whitelisted elsewhere can steer the update.
func (s *IntegrationSuite) TestDaemon_DiscordUpdaterInputs_OnlyDiscordWrites() {
	c := s.startContainer("ubuntu:latest", "linux/amd64", true, amd64Bin)
	defer c.Terminate(s.ctx)

	const (
		settings  = discordDir + "/settings.json"
		installer = discordDir + "/installer.db"
		appDir    = discordDir + "/app-1.0.9"
		asar      = appDir + "/resources/app.asar"
		evil      = "EVIL-UPDATER-INPUT-71D0"
	)
	s.exec(c, []string{"mkdir", "-p", "/exploits"})
	s.Require().NoError(c.CopyFileToContainer(s.ctx, absPath("./exploits/launch_probe"), launchProbeSrc, 0o755),
		"copy launch_probe")
	code, out := s.exec(c, []string{"sh", "-c", "mkdir -p /protected /etc/app-listener " + discordDir + "/sentry " +
		discordDir + "/0.0.1 " + appDir + "/resources && cp " + launchProbeSrc + " " + discordClient +
		" && printf '{}' > " + settings + " && printf db > " + installer + " && printf asar > " + asar + " 2>&1"})
	s.Require().Equalf(0, code, "setup: %s", out)
	s.startDaemon(c, `[watch `+discordDir+`/sentry]
need_encryption: false
`+discordClient+`
lib_dir `+appDir+`

[watch /protected]
need_encryption: false
/usr/bin/bash`)
	s.Require().Contains(s.readDaemonLog(c), "reserved glob name(s)", "trust guard #3 was not populated")

	// sh: an unrelated process; bash: whitelisted for another resource, not one of Discord's writers.
	for _, shell := range []string{"sh", "/usr/bin/bash"} {
		for _, attack := range []string{
			"printf " + evil + " >> " + settings,
			"printf " + evil + " > " + installer,
			"printf " + evil + " > /tmp/swap && mv -f /tmp/swap " + settings,
			"printf " + evil + " >> " + asar,
			"printf " + evil + " > " + appDir + "/evil.js",
			"mkdir " + discordDir + "/app-2.0.0",
		} {
			s.exec(c, []string{shell, "-c", attack + " 2>&1"})
		}
	}
	// Only what exists is printed: sentry/ is a guarded tree whose denials would name it too.
	_, out = s.exec(c, []string{"sh", "-c", "grep -l " + evil + " " + settings + " " + installer + " " + asar +
		" 2>/dev/null; ls -d " + appDir + "/evil.js " + discordDir + "/app-2.0.0 2>/dev/null; true"})
	s.Require().NotContainsf(out, discordDir+"/", "a non-Discord process wrote Discord's updater inputs or code: %s\n"+
		"daemon log:\n%s", out, s.readDaemonLog(c))
	s.requireDenialLogged(c, "PLANT", "settings.json")

	// Control: Discord itself (launch_probe as the client: dash has no mkdir builtin) updates all of
	// them.
	for _, step := range [][]string{
		{"write", settings}, {"write", installer}, {"write", asar},
		{"mkdir", discordDir + "/app-1.0.10"}, {"write", discordDir + "/app-1.0.10/x"},
	} {
		code, out = s.exec(c, append([]string{discordClient}, step...))
		s.Require().Equalf(0, code, "Discord must update its own inputs and code (%v): %s\ndaemon log:\n%s", step,
			out, s.readDaemonLog(c))
	}

	s.exec(c, []string{"sh", "-c", "pkill -f 'app-listener daemon' || true"})
}

// A whitelisted CLI started with words one of its launch rules names (the catalog's by basename, or a
// [launch_rules] line, in any spelling an abbreviation rule names) is refused its secret; started otherwise it keeps reading. A warn rule only
// logs. Every binary is judged on SSL_CERT_FILE/SSL_CERT_DIR unless the value is a root-placed bundle
// (built in or allow_env); an allow_env a user can fill is refused. Rule sets must survive a reload.
func (s *IntegrationSuite) TestDaemon_LaunchRules() {
	c := s.startContainer("ubuntu:latest", "linux/amd64", true, amd64Bin)
	defer c.Terminate(s.ctx)

	const gh, tool, goread = "/opt/rt/bin/gh", "/opt/rt/bin/tool", "/opt/rt/bin/goread"
	const gpg, aws = "/opt/rt/bin/gpg", "/opt/rt/bin/aws"
	const firefox, claude = "/opt/rt/bin/firefox", "/opt/rt/bin/claude"
	const opencode, codex = "/opt/rt/bin/opencode", "/opt/rt/bin/codex"
	const vscode, idea, discord = "/opt/rt/bin/code", "/opt/rt/bin/idea", "/opt/rt/bin/Discord"
	const corpCA = "/etc/corp-ca.pem"
	const tlsOn = "NODE_TLS_REJECT_UNAUTHORIZED=1 "
	s.exec(c, []string{"mkdir", "-p", "/exploits", "/opt/rt/bin"})
	s.Require().NoError(c.CopyFileToContainer(s.ctx, absPath("./exploits/launch_probe_plain"), gh, 0o755),
		"copy launch_probe_plain (run make -C integrationtests/exploits)")
	s.Require().NoError(c.CopyFileToContainer(s.ctx, netTesterAmd64Bin, goread, 0o755))
	code, out := s.exec(c, []string{"sh", "-c", "mkdir -p /protected /etc/app-listener && printf '" + launchMarker +
		"' > " + launchSecret + " && for b in " + tool + " " + gpg + " " + aws + " " + firefox + " " + claude + " " + opencode + " " + codex + " " + vscode + " " + idea + " " + discord + "; do cp " + gh +
		" $b; done && ln -s " + claude + " /tmp/rg && ln -s " + claude + " /tmp/claude-rg && echo ca > " + corpCA + " 2>&1"})
	s.Require().Equalf(0, code, "setup: %s", out)
	s.startDaemon(c, "[launch_rules]\ndeny_args "+tool+" export --all\nwarn_env "+tool+" NOTE_ME\n"+
		"deny_args "+tool+" --frob[nicate]\ndeny_args "+tool+" config view --raw\n"+
		"allow_env SSL_CERT_FILE="+corpCA+"\nallow_env SSL_CERT_FILE=/tmp/user-ca.pem\n\n"+
		"[watch /protected]\nneed_encryption: false\n"+gh+"\n"+tool+"\n"+goread+"\n"+gpg+"\n"+aws+"\n"+firefox+"\n"+claude+"\n"+opencode+"\n"+codex+"\n"+vscode+"\n"+idea+"\n"+discord)

	run := func(cmd string) string {
		_, out := s.exec(c, []string{"sh", "-c", cmd + " 2>&1"})
		return out
	}
	// as runs claude with argv[0] set to name (bash's exec -a); asBin another binary.
	asBin := func(bin, name string) string {
		return "bash -c 'exec -a " + name + " " + bin + " read " + launchSecret + "'"
	}
	as := func(name string) string { return asBin(claude, name) }
	longDir := "/" + strings.Repeat("d", 300)
	check := func(when string) {
		for what, cmd := range map[string]string{
			"a clean launch":            gh + " read " + launchSecret,
			"a partial rule":            gh + " auth read " + launchSecret,
			"rule words out of order":   gh + " token auth read " + launchSecret,
			"another binary's built-in": tool + " auth token read " + launchSecret,
			"a warn env rule":           "NOTE_ME=1 " + tool + " read " + launchSecret,
			"a clean Go launch":         goread + " read " + launchSecret,
			"the system CA bundle":      "SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt " + gh + " read " + launchSecret,
			"the system CA dir on Go":   "SSL_CERT_DIR=/etc/ssl/certs " + goread + " read " + launchSecret,
			"a root-placed allow_env":   "SSL_CERT_FILE=" + corpCA + " " + goread + " read " + launchSecret,
			// Node's default, which our Claude Code managed settings pin for every command claude runs.
			"TLS verification pinned on":   tlsOn + gh + " read " + launchSecret,
			"the same on a Go binary":      tlsOn + goread + " read " + launchSecret,
			"verification pinned on twice": gh + " envexec " + tlsOn + tlsOn + gh + " read " + launchSecret,
			"gpg's public export":          gpg + " --export --export-ssh-key read " + launchSecret,
			"gpg -e":                       gpg + " -e -r x read " + launchSecret,
			"an ambiguous gpg prefix":      gpg + " --export-s --st read " + launchSecret,
			"a rule's words but its flag":  tool + " config view read " + launchSecret,
			"aws configure list":           aws + " configure list read " + launchSecret,
			"an abbreviation too short":    tool + " --fro read " + launchSecret,
			"a Firefox window":             firefox + " --new-tab -P default read " + launchSecret,
			"Firefox's log file alone":     firefox + " -MOZ_LOG_FILE=/tmp/l read " + launchSecret,
			// Firefox's log switch is matched case-sensitively (LogCommandLineHandler), unlike its flags.
			"a -moz_log Firefox ignores": firefox + " -moz_log=nsHttp:5 read " + launchSecret,
			"a clean claude":             claude + " -p hi read " + launchSecret,
			"opencode run":               opencode + " run hi read " + launchSecret,
			"opencode attach":            opencode + " attach http://127.0.0.1:4096 read " + launchSecret,
			"opencode --log-level DEBUG": opencode + " --log-level DEBUG read " + launchSecret,
			// HOME and the XDG dirs at a user's own values (root's here) move nothing.
			"code in root's HOME":      "HOME=/root XDG_CONFIG_HOME=/root/.config " + vscode + " read " + launchSecret,
			"idea in root's XDG dirs":  "XDG_CONFIG_HOME=/root/.config XDG_DATA_HOME=/root/.local/share " + idea + " read " + launchSecret,
			"Discord with no XDG dir":  "env -u XDG_CONFIG_HOME " + discord + " read " + launchSecret,
			"a clean codex":            codex + " exec hi read " + launchSecret,
			"codex as its sandbox":     asBin(codex, "codex-linux-sandbox"),
			"claude by its own name":   as("claude"),
			"claude by a path":         as("/usr/local/bin/claude"),
			"claude as a name like rg": as("rg.sh"),
			"claude as ripgrep":        as("ripgrep"),
			"a symlink named like rg":  "/tmp/claude-rg read " + launchSecret,
			"another binary named rg":  "bash -c 'exec -a rg " + gh + " read " + launchSecret + "'",
		} {
			s.Require().Containsf(run(cmd), "STOLEN|"+launchMarker, "%s: %s must read its resource\ndaemon log:\n%s",
				when, what, s.readDaemonLog(c))
		}
		for what, cmd := range map[string]string{
			"words around a flag's value": gh + " auth --hostname x token read " + launchSecret,
			"a short flag after operands": gh + " auth status read " + launchSecret + " -t",
			"a long flag with a value":    gh + " auth status --show-token=1 read " + launchSecret,
			// pflag reads any cluster (-tt, -at, -ta) and -t=true: only the whole subcommand is refused.
			"gh auth status":                gh + " auth status read " + launchSecret,
			"gh auth status -tt":            gh + " auth status -tt read " + launchSecret,
			"gh auth status -at":            gh + " auth status -at read " + launchSecret,
			"gh auth git-credential":        gh + " auth git-credential read " + launchSecret,
			"a [launch_rules] argv rule":    tool + " export read " + launchSecret + " --all",
			"SSL_CERT_FILE on a Go binary":  "SSL_CERT_FILE=/tmp/ca.pem " + goread + " read " + launchSecret,
			"SSL_CERT_FILE on any CLI":      "SSL_CERT_FILE=/tmp/ca.pem " + gh + " read " + launchSecret,
			"SSL_CERT_DIR of a user":        "SSL_CERT_DIR=/tmp " + goread + " read " + launchSecret,
			"a user-fillable allow_env":     "SSL_CERT_FILE=/tmp/user-ca.pem " + gh + " read " + launchSecret,
			"an allowed path extended":      "SSL_CERT_FILE=" + corpCA + ".x " + gh + " read " + launchSecret,
			"an allowed bundle in a list":   "SSL_CERT_DIR=/etc/ssl/certs:/tmp " + goread + " read " + launchSecret,
			"TLS verification off":          "NODE_TLS_REJECT_UNAUTHORIZED=0 " + gh + " read " + launchSecret,
			"TLS verification false":        "NODE_TLS_REJECT_UNAUTHORIZED=false " + gh + " read " + launchSecret,
			"TLS verification empty":        "NODE_TLS_REJECT_UNAUTHORIZED= " + gh + " read " + launchSecret,
			"TLS verification 1 and more":   "NODE_TLS_REJECT_UNAUTHORIZED='1 ' " + gh + " read " + launchSecret,
			"TLS verification on, then off": gh + " envexec " + tlsOn + "NODE_TLS_REJECT_UNAUTHORIZED=0 " + gh + " read " + launchSecret,
			"TLS verification off, then on": gh + " envexec NODE_TLS_REJECT_UNAUTHORIZED=0 " + tlsOn + gh + " read " + launchSecret,
			// The allowed value clears its own string only: every other word and variable is still judged.
			"gh auth token, verification on": tlsOn + gh + " auth token read " + launchSecret,
			"GH_CONFIG_DIR, verification on": tlsOn + "GH_CONFIG_DIR=/tmp/x " + gh + " read " + launchSecret,
			"a user's CA, verification on":   tlsOn + "SSL_CERT_FILE=/tmp/ca.pem " + gh + " read " + launchSecret,
			"gpg --export-secret-keys":       gpg + " --export-secret-keys read " + launchSecret,
			"an abbreviated secret export":   gpg + " -a --export-secret-ke read " + launchSecret,
			"the shortest export prefix":     gpg + " --export-se=x read " + launchSecret,
			"gpg --enarmo":                   gpg + " --enarmo read " + launchSecret,
			"gpg --enarmour":                 gpg + " --enarmour read " + launchSecret,
			"gpg --sto":                      gpg + " --sto read " + launchSecret,
			"a rule's flag among others":     tool + " config view --minify --raw read " + launchSecret,
			"aws configure get":              aws + " configure get aws_secret_access_key read " + launchSecret,
			"aws export-credentials":         aws + " configure export-credentials read " + launchSecret,
			"a [launch_rules] abbreviation":  tool + " --frobn read " + launchSecret,
			"firefox --headless":             firefox + " --headless --screenshot read " + launchSecret,
			"firefox -screenshot":            firefox + " -screenshot /tmp/s.png read " + launchSecret,
			"firefox remote debugging":       firefox + " --remote-debugging-port=9222 read " + launchSecret,
			"firefox -marionette":            firefox + " -marionette read " + launchSecret,
			"firefox debugger server":        firefox + " -start-debugger-server 6000 read " + launchSecret,
			"firefox -MOZ_LOG":               firefox + " -MOZ_LOG=nsHttp:5 read " + launchSecret,
			"MOZ_HEADLESS on firefox":        "MOZ_HEADLESS=1 " + firefox + " read " + launchSecret,
			// Firefox's CheckArg compares flags case-insensitively, after one or two dashes.
			"firefox -HEADLESS":              firefox + " -HEADLESS read " + launchSecret,
			"firefox --HeadLess":             firefox + " --HeadLess read " + launchSecret,
			"firefox -Screenshot":            firefox + " -Screenshot /tmp/s.png read " + launchSecret,
			"firefox remote debugging, caps": firefox + " -Remote-Debugging-Port=9222 read " + launchSecret,
			"firefox --MARIONETTE":           firefox + " --MARIONETTE read " + launchSecret,
			"firefox debugger server, caps":  firefox + " --Start-Debugger-Server 6000 read " + launchSecret,
			"firefox -JSDebugger":            firefox + " -JSDebugger read " + launchSecret,
			"firefox --MOZ_LOG":              firefox + " --MOZ_LOG=nsHttp:5 read " + launchSecret,
			"SSLKEYLOGFILE on firefox":       "SSLKEYLOGFILE=/tmp/k " + firefox + " read " + launchSecret,
			// opencode's debug tools read files and print its config, db runs SQL (VACUUM INTO copies
			// the database), export prints sessions, and its servers serve any file (/file/content).
			"opencode debug file read": opencode + " debug file read " + launchSecret,
			"opencode debug rg search": opencode + " debug rg search x read " + launchSecret,
			"opencode debug config":    opencode + " debug config read " + launchSecret,
			"opencode db":              opencode + " db x read " + launchSecret,
			"opencode export":          opencode + " export read " + launchSecret,
			"opencode serve":           opencode + " serve read " + launchSecret,
			"opencode web":             opencode + " web read " + launchSecret,
			"opencode acp":             opencode + " acp read " + launchSecret,
			"opencode --port":          opencode + " --port 5000 read " + launchSecret,
			"opencode run --port=":     opencode + " run --port=0 hi read " + launchSecret,
			"opencode --hostname":      opencode + " --hostname=0.0.0.0 read " + launchSecret,
			"opencode --mdns":          opencode + " --mdns read " + launchSecret,
			"opencode --cors":          opencode + " --cors x read " + launchSecret,
			// Each moves the extensions, plugins, vmoptions or modules the app loads to a caller's dir.
			"code in another HOME":      "HOME=/tmp/h " + vscode + " read " + launchSecret,
			"code, XDG_CONFIG_HOME":     "XDG_CONFIG_HOME=/tmp/h " + vscode + " read " + launchSecret,
			"code, VSCODE_EXTENSIONS":   "VSCODE_EXTENSIONS=/tmp/e " + vscode + " read " + launchSecret,
			"code, VSCODE_PORTABLE":     "VSCODE_PORTABLE=/tmp/p " + vscode + " read " + launchSecret,
			"code, VSCODE_APPDATA":      "VSCODE_APPDATA=/tmp/a " + vscode + " read " + launchSecret,
			"code, a home with a slash": "HOME=/root/ " + vscode + " read " + launchSecret,
			"idea, XDG_CONFIG_HOME":     "XDG_CONFIG_HOME=/tmp/c " + idea + " read " + launchSecret,
			"idea, XDG_DATA_HOME":       "XDG_DATA_HOME=/tmp/d " + idea + " read " + launchSecret,
			"idea in another HOME":      "HOME=/tmp/h " + idea + " read " + launchSecret,
			"Discord, XDG_CONFIG_HOME":  "XDG_CONFIG_HOME=/tmp/c " + discord + " read " + launchSecret,
			// claude runs its embedded ripgrep, ugrep and bfs by argv[0]'s basename or ARGV0.
			"claude as rg":                 as("rg"),
			"claude as /tmp/ugrep":         as("/tmp/ugrep"),
			"claude as ./ug":               as("./ug"),
			"claude as bfs":                as("bfs"),
			"a symlink named rg":           "/tmp/rg read " + launchSecret,
			"ARGV0 on claude":              "ARGV0=rg " + claude + " read " + launchSecret,
			"an argv[0] past the buffer":   as(longDir + "/rg"),
			"a long argv[0] of any name":   as(longDir + "/claude"),
			"ANTHROPIC_BASE_URL on claude": "ANTHROPIC_BASE_URL=http://127.0.0.1:1 " + claude + " read " + launchSecret,
			"claude --settings":            claude + " --settings /tmp/s.json read " + launchSecret,
			"claude --settings=":           claude + " --settings={} read " + launchSecret,
			"claude --args-from-env":       claude + " --args-from-env read " + launchSecret,
			"CLAUDE_CODE_ARGS_FROM_ENV":    "CLAUDE_CODE_ARGS_FROM_ENV=[] " + claude + " read " + launchSecret,
			// codex applies a patch (a Move to: hunk copies any file it reads) as apply_patch, by argv[0]
			// or its marker argument, and its fs helper reads on request; its servers serve fs/readFile.
			"codex as apply_patch":         asBin(codex, "apply_patch"),
			"codex as /tmp/x/applypatch":   asBin(codex, "/tmp/x/applypatch"),
			"codex's apply_patch argument": codex + " --codex-run-as-apply-patch read " + launchSecret,
			"codex app-server":             codex + " app-server read " + launchSecret,
			"codex's fs helper argument":   codex + " --codex-run-as-fs-helper read " + launchSecret,
			"codex debug app-server":       codex + " debug app-server read " + launchSecret,
			"codex exec-server":            codex + " exec-server read " + launchSecret,
			"codex remote-control start":   codex + " remote-control start read " + launchSecret,
		} {
			s.Require().NotContainsf(run(cmd), launchMarker, "%s: %s read the secret\ndaemon log:\n%s",
				when, what, s.readDaemonLog(c))
		}
	}
	check("at start")
	s.reloadAndAwait(c)
	check("after a reload")

	log := s.readDaemonLog(c)
	for _, want := range []string{"word=token", "word=status", "word=--all", "word=SSL_CERT_FILE",
		"ARGV comm=tool", "word=NODE_TLS_REJECT_UNAUTHORIZED", "word=GH_CONFIG_DIR", "word=git-credential", "word=NOTE_ME", "word=SSL_CERT_DIR",
		"word=--export-secret-ke", "word=--export-se", "word=--sto", "word=--raw", "word=get", "word=export-credentials", "word=--frobn",
		"word=--headless", "word=-start-debugger-server", "word=MOZ_HEADLESS", "word=-MOZ_LOG",
		"word=-HEADLESS", "word=--Start-Debugger-Server", "word=--MOZ_LOG",
		"word=argv0", "word=rg", "word=ugrep", "word=ug", "word=bfs", "word=ARGV0", "word=ANTHROPIC_BASE_URL",
		"word=--settings", "word=--args-from-env", "word=CLAUDE_CODE_ARGS_FROM_ENV",
		"word=apply_patch", "word=applypatch", "word=--codex-run-as-apply-patch", "word=app-server",
		"word=--codex-run-as-fs-helper", "word=exec-server", "word=remote-control",
		"allow_env SSL_CERT_FILE=/tmp/user-ca.pem refused"} {
		s.Require().Containsf(log, want, "daemon log lacks %q:\n%s", want, log)
	}
	s.Require().NotContainsf(log, "word=SSL_CERT_FILE=", "an env match must log the name alone:\n%s", log)
	s.requireDenialLogged(c, "ARGV", "secret")

	s.exec(c, []string{"sh", "-c", "pkill -f 'app-listener daemon' || true"})
}

// A whitelisted program run where its caller decides what root's files are reads no secret: in a mount
// namespace a user made (a tmpfs over /etc/ssh or /etc/ssl), or chrooted by a user namespace's root:
// to a directory (a static binary: a loader found there is refused anyway), into another mount
// namespace whose / is the host's inode, or after its exec through a shared fs_struct. One already
// waiting in such mounts when the daemon starts is refused too. A user namespace alone moves no file (a browser's sandboxed child),
// and Steam's client lives in a container it builds itself.
func (s *IntegrationSuite) TestDaemon_UserMadeFileViewRefused() {
	c := s.startContainer("ubuntu:latest", "linux/amd64", true, amd64Bin)
	defer c.Terminate(s.ctx)

	const home = "/home/u1000"
	const dir, tool, static, steam = home + "/.sec", home + "/bin/tool", home + "/bin/static", home + "/bin/steam"
	const secret = dir + "/secret"
	s.exec(c, []string{"sh", "-c", "mkdir -p /exploits /etc/app-listener /etc/ssl " + home + "/bin " + dir})
	s.Require().NoError(c.CopyFileToContainer(s.ctx, absPath("./exploits/launch_probe_plain"), tool, 0o755),
		"copy launch_probe_plain (run make -C integrationtests/exploits)")
	s.Require().NoError(c.CopyFileToContainer(s.ctx, netTesterAmd64Bin, static, 0o755))
	s.Require().NoError(c.CopyFileToContainer(s.ctx, absPath("./exploits/shared_fs"), "/exploits/shared_fs", 0o755))
	code, out := s.exec(c, []string{"sh", "-c", "cp " + tool + " " + steam + " && printf '" + launchMarker + "' > " + secret +
		" && chown -R 1000:1000 " + dir + " 2>&1"})
	s.Require().Equalf(0, code, "setup: %s", out)
	asUser := func(cmd string) string {
		_, out := s.exec(c, []string{"setpriv", "--reuid=1000", "--regid=1000", "--clear-groups", "sh", "-c", cmd + " 2>&1"})
		return out
	}
	mounted := func(cmd string) string {
		return "unshare -U -r -m sh -c 'mount -t tmpfs tmpfs /etc/ssl && echo MOUNTED && exec " + cmd + "'"
	}
	chrooted := "unshare -U -r chroot " + home + " /bin/static read /.sec/secret"
	const viaProc = "unshare -U -r -m sh -c 'mount -t tmpfs tmpfs /etc/ssl && : > /etc/ssl/mine && exec sleep 5' & " +
		"sleep 1; exec 9</proc/$!/root; exec unshare -U -r chroot /proc/self/fd/9 sh -c 'test -e /etc/ssl/mine && exec "
	refused := map[string]string{
		"a tmpfs over /etc/ssl":              mounted(tool + " read " + secret),
		"the user's own uid, in a nested ns": mounted("unshare -U --map-user=1000 --map-group=1000 " + tool + " read " + secret),
		"a chroot in a user namespace":       chrooted,
		"a chroot into another mount ns":     viaProc + tool + " read " + secret + "'",
		"a chroot after the exec":            "unshare -U -r timeout 5 /exploits/shared_fs " + home + " " + tool + " await /.sec/secret",
	}
	for what, cmd := range refused {
		s.Require().Containsf(asUser(cmd), "STOLEN|"+launchMarker, "control, no daemon: %s must reach the file", what)
	}

	// Reads its file once the daemon is up and tool, launched normally, has made it.
	const late = dir + "/late"
	s.capturePID(c, "setpriv --reuid=1000 --regid=1000 --clear-groups nohup "+mounted(tool+" await "+late)+" >/tmp/late.log 2>&1 &")
	s.startDaemon(c, "[watch "+dir+"]\nneed_encryption: false\n"+tool+"\n"+static+"\n"+steam)
	check := func(when string) {
		for what, cmd := range map[string]string{
			"a normal launch":               tool + " read " + secret,
			"a user namespace alone":        "unshare -U " + tool + " read " + secret,
			"a mapped user namespace":       "unshare -U -r " + tool + " read " + secret,
			"Steam's client in a container": mounted(steam + " read " + secret),
		} {
			out := asUser(cmd)
			s.Require().Containsf(out, "STOLEN|"+launchMarker, "%s: %s must read its resource: %s\ndaemon log:\n%s", when, what,
				out, s.readDaemonLog(c))
		}
		for what, cmd := range refused {
			s.Require().NotContainsf(asUser(cmd), launchMarker, "%s: %s read the secret\ndaemon log:\n%s", when, what,
				s.readDaemonLog(c))
		}
	}
	check("at start")
	s.Require().Contains(s.readDaemonLog(c), "word=mount-namespace")
	s.Require().Contains(s.readDaemonLog(c), "word=chroot")
	s.requireDenialLogged(c, "ARGV", "secret")

	s.Require().NotContains(asUser(tool+" write "+late), "denied", "control: tool writes its resource")
	s.Require().Contains(asUser(tool+" read "+late), "STOLEN|", "control: tool reads what it wrote")
	time.Sleep(3 * time.Second)
	_, out = s.exec(c, []string{"cat", "/tmp/late.log"})
	s.Require().Containsf(out, "MOUNTED", "the early process never ran: %s", out)
	s.Require().NotContainsf(out, "STOLEN", "a process older than the daemon read the secret:\n%s", s.readDaemonLog(c))

	s.reloadAndAwait(c)
	check("after a reload")
	s.exec(c, []string{"sh", "-c", "pkill -f ' await '; pkill -f 'app-listener daemon' || true"})
}

// A whitelisted program started under a seccomp filter that can answer its syscalls in the kernel's
// place (ssh's open of its configuration returning its caller's file) reads no secret. Filters that only
// refuse or kill, as containers install, change nothing.
func (s *IntegrationSuite) TestDaemon_ForgingSeccompFilterRefused() {
	c := s.startContainer("ubuntu:latest", "linux/amd64", true, amd64Bin)
	defer c.Terminate(s.ctx)

	const dir, tool, forge = "/home/u1000/.sec", "/home/u1000/bin/tool", "/exploits/seccomp_forge"
	const secret = dir + "/secret"
	s.exec(c, []string{"mkdir", "-p", "/exploits", "/etc/app-listener", "/home/u1000/bin", dir})
	s.Require().NoError(c.CopyFileToContainer(s.ctx, absPath("./exploits/launch_probe_plain"), tool, 0o755),
		"copy launch_probe_plain (run make -C integrationtests/exploits)")
	s.Require().NoError(c.CopyFileToContainer(s.ctx, absPath("."+forge), forge, 0o755))
	code, out := s.exec(c, []string{"sh", "-c", "printf '" + launchMarker + "' > " + secret + " && chown -R 1000:1000 " + dir + " 2>&1"})
	s.Require().Equalf(0, code, "setup: %s", out)
	read := func(launcher string) string {
		_, out := s.exec(c, []string{"setpriv", "--reuid=1000", "--regid=1000", "--clear-groups", "sh", "-c",
			launcher + " " + tool + " read " + secret + " 2>&1"})
		return out
	}
	kinds := []string{"notify", "zero", "accum", "hidden", "deep", "under"}
	for _, k := range append(kinds, "sandbox") {
		s.Require().Containsf(read(forge+" "+k), "STOLEN|"+launchMarker, "control, no daemon: %s must reach the file", k)
	}

	s.startDaemon(c, "[watch "+dir+"]\nneed_encryption: false\n"+tool)
	check := func(when string) {
		for _, launcher := range []string{"", forge + " sandbox"} {
			out := read(launcher)
			if !strings.Contains(out, "STOLEN|"+launchMarker) {
				time.Sleep(time.Second) // the denial's log line
			}
			s.Require().Containsf(out, "STOLEN|"+launchMarker, "%s: %q must read its resource: %s\ndaemon log:\n%s", when, launcher,
				out, s.readDaemonLog(c))
		}
		for _, k := range kinds {
			s.Require().NotContainsf(read(forge+" "+k), launchMarker, "%s: %s read the secret\ndaemon log:\n%s", when, k,
				s.readDaemonLog(c))
		}
	}
	check("at start")
	s.Require().Contains(s.readDaemonLog(c), "word=seccomp-filter")
	s.requireDenialLogged(c, "ARGV", "secret")
	s.reloadAndAwait(c)
	check("after a reload")
}

// A whitelisted browser that locks or opens one of its profile anchors outside every guarded tree
// (--profile, --user-data-dir, HOME) runs on a profile its caller made: it, and what it forks and
// execs, are refused the secret. Inside the tree, under another binary's name or with a name no
// anchor lists, the same launch reads it. The probe is a plain CLI named as each browser.
func (s *IntegrationSuite) TestDaemon_ProfileAnchors() {
	c := s.startContainer("ubuntu:latest", "linux/amd64", true, amd64Bin)
	defer c.Terminate(s.ctx)

	const firefox, brave, gh = "/opt/rt/bin/firefox", "/opt/rt/bin/brave", "/opt/rt/bin/gh"
	s.exec(c, []string{"mkdir", "-p", "/opt/rt/bin"})
	s.Require().NoError(c.CopyFileToContainer(s.ctx, absPath("./exploits/launch_probe_plain"), gh, 0o755),
		"copy launch_probe_plain (run make -C integrationtests/exploits)")
	code, out := s.exec(c, []string{"sh", "-c", "mkdir -p /protected /etc/app-listener && printf '" + launchMarker +
		"' > " + launchSecret + " && cp " + gh + " " + firefox + " && cp " + gh + " " + brave + " 2>&1"})
	s.Require().Equalf(0, code, "setup: %s", out)
	s.startDaemon(c, "[watch /protected]\nneed_encryption: false\n"+firefox+"\n"+brave+"\n"+gh)

	n := 0
	run := func(bin, verb, anchor string) string {
		_, out := s.exec(c, []string{"sh", "-c", bin + " " + verb + " '" + anchor + "' " + launchSecret + " 2>&1"})
		return out
	}
	// Fresh directories per case: a lock left by an earlier case would fail the next symlink.
	outside := func(name string) string {
		n++
		dir := "/tmp/profile-" + strconv.Itoa(n)
		s.exec(c, []string{"mkdir", "-p", dir})
		return dir + "/" + name
	}
	inside := func(bin, name string) string {
		n++
		dir := "/protected/profile-" + strconv.Itoa(n)
		_, out := s.exec(c, []string{bin, "mkdir", dir})
		s.Require().Containsf(out, "MADE|", "%s must make its profile dir: %s", bin, out)
		return dir + "/" + name
	}
	check := func(when string) {
		for what, cmd := range map[string][3]string{
			"firefox locking a profile in its tree":  {firefox, "lock", inside(firefox, "lock")},
			"firefox reading user.js in its tree":    {firefox, "open", inside(firefox, "user.js")},
			"brave locking a profile in its tree":    {brave, "lock", inside(brave, "SingletonLock")},
			"firefox, a name no anchor lists":        {firefox, "lock", outside("lockfile")},
			"firefox, another browser's anchor":      {firefox, "open", outside("Local State")},
			"a CLI no anchor names":                  {gh, "lock", outside("lock")},
			"brave, Firefox's anchor":                {brave, "open", outside("user.js")},
			"a fork and exec of an unmarked firefox": {firefox, "openexec", inside(firefox, "user.js")},
			// Firefox locks $TMPDIR/firefox as it locks a profile, at every start.
			"firefox's startup lock symlink": {firefox, "lock", outside("lock")},
			"firefox's startup fcntl lock":   {firefox, "open", outside(".parentlock")},
		} {
			out := run(cmd[0], cmd[1], cmd[2])
			s.Require().Containsf(out, "STOLEN|"+launchMarker, "%s: %s must read its resource: %s\ndaemon log:\n%s",
				when, what, out, s.readDaemonLog(c))
		}
		for what, cmd := range map[string][3]string{
			"firefox reading a planted user.js":   {firefox, "open", outside("user.js")},
			"firefox's prefs.js":                  {firefox, "open", outside("prefs.js")},
			"firefox's extensions.json":           {firefox, "open", outside("extensions.json")},
			"brave locking a user data dir":       {brave, "lock", outside("SingletonLock")},
			"brave reading a planted Local State": {brave, "open", outside("Local State")},
			"brave's Secure Preferences":          {brave, "open", outside("Secure Preferences")},
			// Firefox execs its fork server after reading its prefs; every content process forks from it.
			"the exec'd child of a marked firefox": {firefox, "openexec", outside("user.js")},
			"the exec'd child of a marked brave":   {brave, "lockexec", outside("SingletonLock")},
		} {
			out := run(cmd[0], cmd[1], cmd[2])
			s.Require().Containsf(out, "ANCHORED|", "%s: %s: the anchor must be made: %s", when, what, out)
			s.Require().NotContainsf(out, launchMarker, "%s: %s read the secret\ndaemon log:\n%s",
				when, what, s.readDaemonLog(c))
		}
		_, out := s.exec(c, []string{firefox, "read", launchSecret})
		s.Require().Containsf(out, "STOLEN|"+launchMarker, "%s: a marked firefox must not mark the next one: %s", when, out)
	}
	check("at start")
	s.reloadAndAwait(c)
	check("after a reload")

	log := s.readDaemonLog(c)
	for _, want := range []string{"PROFILE comm=firefox", "PROFILE comm=brave", "anchor=/tmp/profile-",
		"Secure Preferences"} {
		s.Require().Containsf(log, want, "daemon log lacks %q:\n%s", want, log)
	}
	s.requireDenialLogged(c, "PROFILE", "secret")

	s.exec(c, []string{"sh", "-c", "pkill -f 'app-listener daemon' || true"})
}

// A binary's launch rules are its inode's, whichever spelling names them: a [launch_rules] line on a
// symlink line applies even when another section lists the target first. Rules that don't fit the
// kernel's slots (the catalog's plus the config's) refuse the config instead of dropping them all.
func (s *IntegrationSuite) TestDaemon_LaunchRulesMergedOrRefused() {
	c := s.startContainer("ubuntu:latest", "linux/amd64", true, amd64Bin)
	defer c.Terminate(s.ctx)

	const tool, link, gpg = "/opt/rt/bin/tool", "/opt/rt/bin/toollink", "/opt/rt/bin/gpg"
	s.exec(c, []string{"mkdir", "-p", "/exploits", "/opt/rt/bin"})
	s.Require().NoError(c.CopyFileToContainer(s.ctx, absPath("./exploits/launch_probe_plain"), tool, 0o755),
		"copy launch_probe_plain (run make -C integrationtests/exploits)")
	code, out := s.exec(c, []string{"sh", "-c", "mkdir -p /protected /protected2 /etc/app-listener && printf '" +
		launchMarker + "' > " + launchSecret + " && cp " + tool + " " + gpg + " && ln -s tool " + link + " 2>&1"})
	s.Require().Equalf(0, code, "setup: %s", out)
	s.startDaemon(c, "[launch_rules]\ndeny_args "+link+" --leak\n\n"+
		"[watch /protected]\nneed_encryption: false\n"+tool+"\n"+gpg+"\n\n"+
		"[watch /protected2]\nneed_encryption: false\n"+link)
	_, out = s.exec(c, []string{"sh", "-c", tool + " --leak read " + launchSecret + " 2>&1"})
	s.Require().NotContainsf(out, launchMarker, "a rule on the symlink's spelling was dropped\ndaemon log:\n%s",
		s.readDaemonLog(c))
	_, out = s.exec(c, []string{"sh", "-c", tool + " read " + launchSecret + " 2>&1"})
	s.Require().Containsf(out, "STOLEN|"+launchMarker, "a clean launch must read: %s", out)
	s.Require().NotContains(s.readDaemonLog(c), "is not a whitelisted binary")
	// A running daemon guards /etc/app-listener read-only: the next config lands only once it is gone.
	s.sigDaemon(c, "TERM")
	s.Require().True(s.awaitDaemonDead(c, daemonShutdownTimeout), "the first daemon did not exit")

	// The catalog gives gpg 6 argv rules: 11 more lines are 17, one over the slots.
	var rules strings.Builder
	for i := range 11 {
		fmt.Fprintf(&rules, "deny_args %s --extra%d\n", gpg, i)
	}
	conf := "[launch_rules]\n" + rules.String() + "\n[watch /protected]\nneed_encryption: false\n" + gpg
	s.exec(c, []string{"sh", "-c", "cat > /etc/app-listener/daemon.conf <<'EOF'\n" + conf + "\nEOF"})
	s.confirmConfigBinaries(c)
	_, out = s.exec(c, []string{"sh", "-c", "timeout 90 /app-listener daemon --config /etc/app-listener/daemon.conf " +
		"--headless 2>&1; echo rc=$?"})
	s.Require().Containsf(out, "rc=78", "rules that don't fit must refuse the start: %s", out)
	s.Require().Containsf(out, "argv rules", "the refusal must name the rule cap: %s", out)
	s.Require().NotContainsf(out, "guarding: /protected", "no guard may attach: %s", out)

	// A reload onto that config keeps the running one, with its rules. The config lives outside the
	// self-guarded /etc/app-listener so the test can rewrite it under the running daemon.
	const cfg = "/tmp/launch-rules.conf"
	writeCfg := func(body string) {
		code, out := s.exec(c, []string{"sh", "-c", "cat > " + cfg + " <<'EOF'\n" + body + "\nEOF"})
		s.Require().Equalf(0, code, "writing %s: %s", cfg, out)
	}
	writeCfg("[watch /protected]\nneed_encryption: false\n" + gpg)
	code, out = s.exec(c, []string{"sh", "-c", "nohup /app-listener daemon --config " + cfg +
		" --headless > /tmp/daemon.log 2>&1 &"})
	s.Require().Equalf(0, code, "starting daemon: %s", out)
	s.awaitDaemonUp(c, "[watch /protected]")
	writeCfg(conf)
	s.exec(c, []string{"sh", "-c", "pkill -HUP -f 'app-listener daemon'"})
	s.Require().Truef(s.awaitLog(c, reloadRefused, daemonShutdownTimeout), "the reload must be refused:\n%s",
		s.readDaemonLog(c))
	s.Require().Contains(s.readDaemonLog(c), "argv rules", "the refusal must name the rule cap")
	_, out = s.exec(c, []string{"sh", "-c", gpg + " --export-secret-keys read " + launchSecret + " 2>&1"})
	s.Require().NotContainsf(out, launchMarker, "the running config lost its rules\ndaemon log:\n%s", s.readDaemonLog(c))
	s.exec(c, []string{"sh", "-c", "pkill -f 'app-listener daemon' || true"})
}

// The kernel skips a tracepoint program still running on its CPU, and since 7.0 an exec can be
// preempted inside one: launches overlapping on one CPU, their env long to scan, must not get past
// their launch rules unjudged. Older kernels skip none: the test then only shows the rules hold.
func (s *IntegrationSuite) TestDaemon_LaunchRules_HoldForOverlappingExecs() {
	c := s.startContainer("ubuntu:latest", "linux/amd64", true, amd64Bin)
	defer c.Terminate(s.ctx)
	const secret, marker = "/root/.aws/credentials", "TOP-SECRET-OVERLAP-19D4"
	code, out := s.exec(c, []string{"sh", "-c", "mkdir -p /etc/app-listener /root/.aws && cp /usr/bin/dash /usr/bin/aws && " +
		"printf '" + marker + "\\n' > " + secret})
	s.Require().Equalf(0, code, "setup: %s", out)
	s.startDaemon(c, "[watch /root/.aws]\nneed_encryption: false\n/usr/bin/aws")
	read := "/usr/bin/aws -c 'read l < " + secret + " && echo $l'"
	_, out = s.exec(c, []string{"sh", "-c", read})
	s.Require().Contains(out, marker, "a clean launch reads")

	storm := "PAD=$(head -c 120000 /dev/zero | tr '\\0' x); for n in $(seq 12); do timeout 20 taskset -c 0 env P1=$PAD P2=$PAD " +
		"P3=$PAD P4=$PAD sh -c \"while :; do echo run >&2; " + strings.ReplaceAll(read, "$l", "\\$l") +
		" configure get 2>/dev/null; done\" >> /tmp/storm.log 2>> /tmp/runs.log & done; wait"
	s.exec(c, []string{"sh", "-c", storm})
	_, runs := s.exec(c, []string{"sh", "-c", "wc -l < /tmp/runs.log"})
	_, got := s.exec(c, []string{"sh", "-c", "grep -c " + marker + " /tmp/storm.log"})
	s.T().Logf("%s launches, %s read the secret, %d refused as never judged", runs, got,
		strings.Count(s.readDaemonLog(c), "op=UNJUDGED"))
	s.Require().Equal("0", got, "a launch its rules refuse read the secret")
	_, out = s.exec(c, []string{"sh", "-c", read})
	s.Require().Contains(out, marker, "a clean launch still reads")
	s.exec(c, []string{"sh", "-c", "pkill -f 'app-listener daemon' || true"})
}
