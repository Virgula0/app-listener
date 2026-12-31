package integrationtests

import (
	"strings"
	"time"

	"github.com/testcontainers/testcontainers-go"
)

const (
	refreshMarker = "TOP-SECRET-LIVE-REFRESH-9E34"
	refreshSecret = discordDir + "/sentry/secret"
	refreshLine   = "DAEMON catalog-refresh"
)

// startRefreshDaemon guards Discord's sentry dir with root's dash copy standing in for the client.
func (s *IntegrationSuite) startRefreshDaemon(c testcontainers.Container) {
	s.exec(c, []string{"sh", "-c", "mkdir -p /etc/app-listener /exploits " + discordDir + "/sentry $(dirname " +
		discordClient + ") && cp /usr/bin/dash " + discordClient + " && printf '" + refreshMarker + "' > " +
		refreshSecret})
	s.startDaemon(c, `[watch `+discordDir+`/sentry]
need_encryption: false
`+discordClient)
	s.Require().Contains(s.readDaemonLog(c), "catalog watch:", "the catalog watch must start")
}

// readAs runs a dash-compatible binary that reads the secret with a builtin (no child exec).
func (s *IntegrationSuite) readAs(c testcontainers.Container, bin string) string {
	_, out := s.exec(c, []string{"sh", "-c", bin + " -c 'read l < " + refreshSecret + "; echo \"STOLEN|$l\"' 2>&1"})
	return out
}

// installDiscordVersion has the whitelisted client install a new version, as its updater does.
func (s *IntegrationSuite) installDiscordVersion(c testcontainers.Container, version string) string {
	bin := discordDir + "/" + version + "/Discord"
	code, out := s.exec(c, []string{discordClient, "-c", "mkdir -p " + discordDir + "/" + version + " && cat /usr/bin/dash > " +
		bin + " && chmod 755 " + bin})
	s.Require().Equalf(0, code, "the client must install its own update: %s", out)
	return bin
}

func (s *IntegrationSuite) TestDaemon_CatalogRefresh_UpdaterVersionAdmittedLive() {
	c := s.startContainer("ubuntu:latest", "linux/amd64", true, amd64Bin)
	defer c.Terminate(s.ctx)
	s.startRefreshDaemon(c)
	s.Require().Contains(s.readAs(c, discordClient), "STOLEN|"+refreshMarker, "baseline")

	bin := s.installDiscordVersion(c, "0.0.2")
	s.Require().Truef(s.awaitLog(c, refreshLine, 30*time.Second), "no catalog refresh ran; daemon log:\n%s",
		s.readDaemonLog(c))
	s.Require().Truef(s.awaitLog(c, "configuration reloaded from", 30*time.Second), "the refresh did not reload")
	s.Require().Containsf(s.readAs(c, bin), "STOLEN|"+refreshMarker, "the new version was not admitted; daemon log:\n%s",
		s.readDaemonLog(c))
	_, conf := s.exec(c, []string{"cat", "/etc/app-listener/daemon.conf"})
	s.Require().Contains(conf, bin, "the refresh must persist the new version")

	s.exec(c, []string{"sh", "-c", "pkill -f 'app-listener daemon' || true"})
}

// The client installs a new version and deletes its own old one before the refresh runs, as Discord
// does: no line of the running config names any binary the refresh adds, and the creator's inode is
// freed. perl stands in for the client (dash has no unlink); the new version is dash, for readAs.
func (s *IntegrationSuite) TestDaemon_CatalogRefresh_VersionAdmittedAfterOldVersionDeleted() {
	c := s.startContainer("ubuntu:latest", "linux/amd64", true, amd64Bin)
	defer c.Terminate(s.ctx)
	oldDir := discordDir + "/0.0.1"
	s.exec(c, []string{"sh", "-c", "mkdir -p /etc/app-listener " + discordDir + "/sentry " + oldDir + " && cp /usr/bin/perl " +
		discordClient + " && printf '" + refreshMarker + "' > " + refreshSecret})
	s.startDaemon(c, `[watch `+discordDir+`/sentry]
need_encryption: false
`+discordClient)
	s.Require().Contains(s.readDaemonLog(c), "catalog watch:", "the catalog watch must start")

	bin := discordDir + "/0.0.2/Discord"
	code, out := s.exec(c, []string{discordClient, "-e", `
mkdir "` + discordDir + `/0.0.2" or die "mkdir $!\n";
open(I, "<", "/usr/bin/dash") or die "read $!\n"; binmode I;
open(O, ">", "` + bin + `") or die "create $!\n"; binmode O;
{ local $/; print O <I>; } close O or die "close $!\n";
chmod 0755, "` + bin + `" or die "chmod $!\n";
unlink "` + discordClient + `" or die "unlink $!\n";
rmdir "` + oldDir + `" or die "rmdir $!\n"; print "UPDATED\n"`})
	s.Require().Truef(code == 0 && strings.Contains(out, "UPDATED"), "the client must update itself: %s", out)

	s.Require().Truef(s.awaitLog(c, refreshLine, 30*time.Second), "no catalog refresh ran; daemon log:\n%s",
		s.readDaemonLog(c))
	s.Require().Truef(s.awaitLog(c, "configuration reloaded from", 30*time.Second), "the refresh did not reload")
	s.Require().Containsf(s.readAs(c, bin), "STOLEN|"+refreshMarker, "the new version was not admitted; daemon log:\n%s",
		s.readDaemonLog(c))
	s.Require().NotContains(s.readDaemonLog(c), "binary-unconfirmed", "the updater's version must need no trust")
	_, conf := s.exec(c, []string{"cat", "/etc/app-listener/daemon.conf"})
	s.Require().Contains(conf, bin, "the refresh must persist the new version")
	s.Require().NotContains(conf, discordClient, "the refresh must drop the deleted version")

	s.exec(c, []string{"sh", "-c", "pkill -f 'app-listener daemon' || true"})
}

// awaitConf polls daemon.conf until it holds needle (want) or no longer does (!want).
func (s *IntegrationSuite) awaitConf(c testcontainers.Container, needle string, want bool, timeout time.Duration) string {
	var conf string
	for dl := time.Now().Add(timeout); time.Now().Before(dl); time.Sleep(300 * time.Millisecond) {
		_, conf = s.exec(c, []string{"cat", "/etc/app-listener/daemon.conf"})
		if strings.Contains(conf, needle) == want {
			break
		}
	}
	return conf
}

// Discord installs app-<new> while app-<old> still exists (both admitted, each a lib_dir), and
// deletes app-<old> hours later on its next start. Only that deletion happens then: the refresh must
// still run and drop the old version's lines and lib_dir, or its guard's sweep fails every tick.
func (s *IntegrationSuite) TestDaemon_CatalogRefresh_OldVersionDroppedWhenDeletedLater() {
	c := s.startContainer("ubuntu:latest", "linux/amd64", true, amd64Bin)
	defer c.Terminate(s.ctx)
	oldDir, newDir := discordDir+"/app-0.0.1", discordDir+"/app-0.0.2"
	oldBin, newBin := oldDir+"/Discord", newDir+"/Discord"
	s.exec(c, []string{"sh", "-c", "mkdir -p /etc/app-listener " + discordDir + "/sentry " + oldDir + " && cp /usr/bin/perl " +
		oldBin + " && printf '" + refreshMarker + "' > " + refreshSecret})
	s.startDaemon(c, `[watch `+discordDir+`/sentry]
need_encryption: false
`+oldBin)
	conf := s.awaitConf(c, `lib_dir "`+oldDir+`"`, true, 30*time.Second)
	s.Require().Containsf(conf, `lib_dir "`+oldDir+`"`, "the startup refresh must adopt the old version's lib_dir")

	code, out := s.exec(c, []string{oldBin, "-e", `
mkdir "` + newDir + `" or die "mkdir $!\n";
open(I, "<", "/usr/bin/dash") or die "read $!\n"; binmode I;
open(O, ">", "` + newBin + `") or die "create $!\n"; binmode O;
{ local $/; print O <I>; } close O or die "close $!\n";
chmod 0755, "` + newBin + `" or die "chmod $!\n"; print "UPDATED\n"`})
	s.Require().Truef(code == 0 && strings.Contains(out, "UPDATED"), "the client must install its update: %s", out)
	conf = s.awaitConf(c, `lib_dir "`+newDir+`"`, true, 30*time.Second)
	s.Require().Containsf(conf, `lib_dir "`+newDir+`"`, "the new version's lib_dir must be adopted; log:\n%s",
		s.readDaemonLog(c))
	s.Require().Contains(conf, oldBin, "the old version still exists: its line stays")

	code, out = s.exec(c, []string{oldBin, "-e", `unlink "` + oldBin + `" or die "unlink $!\n";
rmdir "` + oldDir + `" or die "rmdir $!\n"; print "REMOVED\n"`})
	s.Require().Truef(code == 0 && strings.Contains(out, "REMOVED"), "the client must remove its old version: %s", out)

	conf = s.awaitConf(c, oldDir, false, 45*time.Second)
	s.Require().NotContainsf(conf, oldDir, "the deleted version must leave daemon.conf; log:\n%s", s.readDaemonLog(c))
	time.Sleep(65 * time.Second) // two sweep ticks
	s.Require().LessOrEqualf(strings.Count(s.readDaemonLog(c), "periodic inode sweep for "+oldDir), 1,
		"the dropped lib_dir's sweep must not keep failing; log:\n%s", s.readDaemonLog(c))
	s.Require().Containsf(s.readAs(c, newBin), "STOLEN|"+refreshMarker, "the new version must keep reading")

	s.exec(c, []string{"sh", "-c", "pkill -f 'app-listener daemon' || true"})
}

// A non-writer's mkdir is allowed (version names are free) but planting the binary name is not,
// and nothing it does gets a refresh to admit anything.
func (s *IntegrationSuite) TestDaemon_CatalogRefresh_NonWriterPlantAdmitsNothing() {
	c := s.startContainer("ubuntu:latest", "linux/amd64", true, amd64Bin)
	defer c.Terminate(s.ctx)
	s.startRefreshDaemon(c)
	s.Require().NoError(c.CopyFileToContainer(s.ctx, absPath("./exploits/swap_reader"), swapReaderPath, 0o755))

	plant := discordDir + "/0.0.9/Discord"
	_, out := s.exec(c, []string{"sh", "-c", "mkdir -p " + discordDir + "/0.0.9 && cp " + swapReaderPath + " " + plant +
		"; cp " + swapReaderPath + " /tmp/Discord && mv /tmp/Discord " + plant + "; ls -l " + plant + " 2>&1"})
	s.T().Logf("plant attempts: %s", out)
	s.requireDenialLogged(c, "PLANT", "Discord")

	time.Sleep(15 * time.Second) // past the refresh debounce
	_, conf := s.exec(c, []string{"cat", "/etc/app-listener/daemon.conf"})
	s.Require().NotContainsf(conf, "0.0.9", "a non-writer's plant reached daemon.conf:\n%s", conf)
	_, out = s.exec(c, []string{"sh", "-c", plant + " " + refreshSecret + " 2>&1"})
	s.Require().NotContains(out, refreshMarker, "the plant must not read the resource")

	s.exec(c, []string{"sh", "-c", "pkill -f 'app-listener daemon' || true"})
}

// Steam's container runtime (issue #142): the new version appears two glob levels below the fixed
// path, inside a directory that existed when the daemon started. The updater's is admitted with no
// restart and no trust prompt; a non-writer can't put one there.
func (s *IntegrationSuite) TestDaemon_CatalogRefresh_SecondGlobLevelAdmittedLive() {
	c := s.startContainer("ubuntu:latest", "linux/amd64", true, amd64Bin)
	defer c.Terminate(s.ctx)
	const (
		steamDir = "/root/.local/share/Steam"
		client   = steamDir + "/ubuntu12_32/steam"
		runtimes = steamDir + "/steamrt64/pv-runtime/steam-runtime-steamrt"
		secret   = steamDir + "/config/loginusers.vdf"
	)
	lsof := func(v string) string { return runtimes + "/steamrt3c_platform_" + v + "/files/libexec/lsof" }
	read := func(bin string) string {
		_, out := s.exec(c, []string{"sh", "-c", bin + " -c 'read l < " + secret + "; echo \"STOLEN|$l\"' 2>&1"})
		return out
	}
	s.exec(c, []string{"sh", "-c", "mkdir -p /etc/app-listener " + steamDir + "/config $(dirname " + client + ") $(dirname " +
		lsof("1") + ") && cp /usr/bin/perl " + client + " && cp /usr/bin/dash " + lsof("1") + " && printf '" +
		refreshMarker + "' > " + secret})
	s.startDaemon(c, `[watch `+steamDir+`/config]
need_encryption: false
`+client+`
`+lsof("1"))
	conf := s.awaitConf(c, `lib_dir "`+steamDir+`/steamrt64"`, true, 30*time.Second)
	s.Require().Containsf(conf, `lib_dir "`+steamDir+`/steamrt64"`, "the startup refresh must adopt the runtime dir; log:\n%s",
		s.readDaemonLog(c))
	s.Require().Contains(read(lsof("1")), "STOLEN|"+refreshMarker, "baseline")

	_, out := s.exec(c, []string{"sh", "-c", "mkdir -p $(dirname " + lsof("9") + ") && cp /usr/bin/dash " + lsof("9") +
		"; ls " + lsof("9") + " 2>&1"})
	s.Require().Containsf(out, "No such file", "a non-writer planted a runtime: %s", out)

	code, out := s.exec(c, []string{client, "-e", `my $d = "` + runtimes + `/steamrt3c_platform_2";
for ("", "/files", "/files/libexec") { mkdir "$d$_" or die "mkdir $!\n"; }
open(I, "<", "/usr/bin/dash") or die "read $!\n"; binmode I;
open(O, ">", "` + lsof("2") + `") or die "create $!\n"; binmode O;
{ local $/; print O <I>; } close O or die "close $!\n";
chmod 0755, "` + lsof("2") + `" or die "chmod $!\n"; print "UPDATED\n"`})
	s.Require().Truef(code == 0 && strings.Contains(out, "UPDATED"), "the client must install its runtime: %s", out)

	conf = s.awaitConf(c, lsof("2"), true, 45*time.Second)
	s.Require().Containsf(conf, lsof("2"), "the new runtime's lsof never reached daemon.conf; log:\n%s", s.readDaemonLog(c))
	var got string
	for dl := time.Now().Add(20 * time.Second); time.Now().Before(dl); time.Sleep(500 * time.Millisecond) {
		if got = read(lsof("2")); strings.Contains(got, refreshMarker) {
			break
		}
	}
	s.Require().Containsf(got, "STOLEN|"+refreshMarker, "the new runtime's lsof was not admitted; log:\n%s", s.readDaemonLog(c))
	s.Require().NotContains(s.readDaemonLog(c), "binary-unconfirmed", "the updater's version must need no trust")
	s.Require().NotContains(conf, "steamrt3c_platform_9", "nothing planted may be listed")

	s.exec(c, []string{"sh", "-c", "pkill -f 'app-listener daemon' || true"})
}

// Filling the glob root with directories costs rescans, not a stalled daemon: the client's real
// update is still admitted.
func (s *IntegrationSuite) TestDaemon_CatalogRefresh_DirectoryFloodDoesNotStall() {
	c := s.startContainer("ubuntu:latest", "linux/amd64", true, amd64Bin)
	defer c.Terminate(s.ctx)
	s.startRefreshDaemon(c)

	code, out := s.exec(c, []string{"sh", "-c", "cd " + discordDir + " && i=0; while [ $i -lt 5000 ]; do " +
		"mkdir junk$i/sub 2>/dev/null || mkdir -p junk$i/sub; i=$((i+1)); done; echo FLOODED"})
	s.Require().Truef(code == 0 && strings.Contains(out, "FLOODED"), "flood: %s", out)

	bin := s.installDiscordVersion(c, "0.0.3")
	deadline := time.Now().Add(60 * time.Second)
	for time.Now().Before(deadline) && !strings.Contains(s.readAs(c, bin), "STOLEN|"+refreshMarker) {
		time.Sleep(time.Second)
	}
	s.Require().Containsf(s.readAs(c, bin), "STOLEN|"+refreshMarker,
		"after a directory flood the update was not admitted within a minute; daemon log:\n%s", s.readDaemonLog(c))

	s.exec(c, []string{"sh", "-c", "pkill -f 'app-listener daemon' || true"})
}

// A package-style replacement of a whitelisted system binary is admitted from the watch, well inside
// the 30s re-sync: the app launched right after reads its resource, and the version already running
// keeps reading.
func (s *IntegrationSuite) TestDaemon_CatalogWatch_SystemBinaryReplacedWithinDebounce() {
	c := s.startContainer("ubuntu:latest", "linux/amd64", true, amd64Bin)
	defer c.Terminate(s.ctx)
	s.exec(c, []string{"mkdir", "-p", "/exploits"})
	for _, f := range []string{"supersede_probe", "swap_reader"} {
		s.Require().NoError(c.CopyFileToContainer(s.ctx, absPath("./exploits/"+f), "/exploits/"+f, 0o755), "copy "+f)
	}
	const app = "/usr/local/bin/app"
	s.exec(c, []string{"sh", "-c", "mkdir -p /protected /etc/app-listener " + supersedeCtl + " && printf '" +
		supersedeMarker + "' > /protected/secret && cp " + supersedeProbe + " " + app})
	s.startDaemon(c, `[watch /protected]
need_encryption: false
`+app)
	s.exec(c, []string{"sh", "-c", "nohup " + app + " hold /protected/secret " + supersedeCtl + " >/dev/null 2>&1 &"})
	s.Require().Contains(s.probeAsk(c, "read"), "STOLEN|"+supersedeMarker, "baseline")

	code, out := s.exec(c, []string{"sh", "-c", "cp " + swapReaderPath + " /usr/local/bin/.app.tmp && mv -f " +
		"/usr/local/bin/.app.tmp " + app + " 2>&1"})
	s.Require().Equalf(0, code, "the package-style upgrade: %s", out)
	s.Require().Truef(s.awaitLog(c, "re-synced", 10*time.Second),
		"the replacement was not re-synced within the watch's debounce; daemon log:\n%s", s.readDaemonLog(c))

	_, out = s.exec(c, []string{app, "/protected/secret"})
	s.Require().Containsf(out, "STOLEN|"+supersedeMarker, "the first launch after the upgrade must read: %s", out)
	s.Require().NotContains(s.readDaemonLog(c), "configuration reloaded", "admission must need no reload")
	s.Require().Contains(s.probeAsk(c, "read"), "STOLEN|"+supersedeMarker,
		"the version running before the upgrade must keep reading")

	s.exec(c, []string{"sh", "-c", "pkill -f 'bin/app hold'; pkill -f 'app-listener daemon' || true"})
}

// A code-suspect client (started with env or flags that run its caller's code) holds none of the
// client's updater or reserved-name writer rights: it can neither plant a version binary the refresh
// would admit as updater-made nor steer the updater's inputs. The same client started clean can.
func (s *IntegrationSuite) TestDaemon_CatalogRefresh_SuspectClientPlantsNothing() {
	c := s.startContainer("ubuntu:latest", "linux/amd64", true, amd64Bin)
	defer c.Terminate(s.ctx)
	s.exec(c, []string{"mkdir", "-p", "/exploits"})
	s.Require().NoError(c.CopyFileToContainer(s.ctx, absPath("./exploits/launch_probe"), launchProbeSrc, 0o755),
		"copy launch_probe")
	s.exec(c, []string{"sh", "-c", "mkdir -p /etc/app-listener " + discordDir + "/sentry $(dirname " + discordClient +
		") && cp " + launchProbeSrc + " " + discordClient + " && printf '" + refreshMarker + "' > " + refreshSecret})
	s.startDaemon(c, `[watch `+discordDir+`/sentry]
need_encryption: false
`+discordClient)
	_, out := s.exec(c, []string{discordClient, "read", refreshSecret})
	s.Require().Containsf(out, "STOLEN|"+refreshMarker, "baseline: %s\ndaemon log:\n%s", out, s.readDaemonLog(c))

	const settings = discordDir + "/settings.json"
	for i, risky := range []struct{ env, flag string }{
		{"ELECTRON_RUN_AS_NODE=1", ""},
		{"", "--remote-debugging-port=9222"},
	} {
		run := func(args ...string) string {
			cmd := append(append([]string{"env"}, strings.Fields(risky.env)...), discordClient)
			_, out := s.exec(c, append(append(cmd, args...), strings.Fields(risky.flag)...))
			return out
		}
		dir := discordDir + "/0.0.9" + string(rune('0'+i))
		run("mkdir", dir) // version names are free
		out = run("copy", launchProbeSrc, dir+"/Discord")
		s.Require().NotContainsf(out, "COPIED|", "a suspect client (%v) planted a version binary: %s", risky, out)
		out = run("write", settings)
		s.Require().NotContainsf(out, "WROTE|", "a suspect client (%v) wrote the updater's settings: %s", risky, out)
	}
	s.requireDenialLogged(c, "PLANT", "Discord")
	s.requireDenialLogged(c, "PLANT", "settings.json")

	time.Sleep(15 * time.Second) // past the refresh debounce
	_, conf := s.exec(c, []string{"cat", "/etc/app-listener/daemon.conf"})
	s.Require().NotContainsf(conf, "0.0.9", "a suspect client's plant reached daemon.conf:\n%s", conf)
	for _, v := range []string{"0.0.90", "0.0.91"} {
		_, out = s.exec(c, []string{"sh", "-c", discordDir + "/" + v + "/Discord read " + refreshSecret + " 2>&1"})
		s.Require().NotContains(out, refreshMarker, "a suspect client's plant read the resource")
	}

	// Control: the same client started clean installs a version and writes its settings.
	bin := discordDir + "/0.0.80/Discord"
	for _, step := range [][]string{{"mkdir", discordDir + "/0.0.80"}, {"copy", launchProbeSrc, bin}, {"write", settings}} {
		code, out := s.exec(c, append([]string{discordClient}, step...))
		s.Require().Equalf(0, code, "the clean client must %v: %s\ndaemon log:\n%s", step, out, s.readDaemonLog(c))
	}
	deadline := time.Now().Add(60 * time.Second)
	for time.Now().Before(deadline) {
		if _, out = s.exec(c, []string{bin, "read", refreshSecret}); strings.Contains(out, "STOLEN|"+refreshMarker) {
			break
		}
		time.Sleep(time.Second)
	}
	s.Require().Containsf(out, "STOLEN|"+refreshMarker, "the clean client's update was not admitted: %s\ndaemon log:\n%s",
		out, s.readDaemonLog(c))

	s.exec(c, []string{"sh", "-c", "pkill -f 'app-listener daemon' || true"})
}

// With the daemon stopped, `install catalog refresh` unlocks the vault under a guard of its own to look for the
// programs in it, and locks it again: a link opened and removed before must not read it meanwhile. TakenOut: nor
// one whose name in the vault went too, since the daemon stopped.
func (s *IntegrationSuite) TestInstall_CatalogRefreshUnlocksVaultGuarded() {
	s.refreshUnlocksGuarded(false)
}

func (s *IntegrationSuite) TestInstall_CatalogRefreshUnlocksVaultGuarded_TakenOut() {
	s.refreshUnlocksGuarded(true)
}

func (s *IntegrationSuite) refreshUnlocksGuarded(takenOut bool) {
	c := s.startContainer("ubuntu:latest", "linux/amd64", true, amd64Bin)
	defer c.Terminate(s.ctx)
	s.copyFscryptHarness(c)
	const marker, home = "REFRESH-VAULT-SECRET-77D0", "/home/ubuntu"
	const vault, secret = home + "/.config/discord", home + "/.config/discord/Local Storage/db"
	s.setupFscryptDirFilesystem(c, home) // skips the test if unsupported here
	defer s.exec(c, []string{"sh", "-c", "umount " + home + " 2>/dev/null; " + s.loopDetach() + "; true"})
	s.exec(c, []string{"sh", "-c", "mkdir -p /exploits /etc/app-listener " + home + "/drop '" + vault + "/Local Storage' " + vault + "/app-1.0.1" +
		" && head -c 32 /dev/zero > /etc/app-listener/fscrypt.key && chmod 600 /etc/app-listener/fscrypt.key" +
		" && echo " + marker + " > '" + secret + "' && cp /usr/bin/dash " + vault + "/app-1.0.1/Discord && chmod 1777 " + home + "/drop"})
	s.Require().NoError(c.CopyFileToContainer(s.ctx, absPath("./exploits/held_alias"), "/exploits/held_alias", 0o755))
	s.harnessMigrate(c, vault)
	s.exec(c, []string{"sh", "-c", "chown -R 1000:1000 " + home + "/.config; cat > /etc/app-listener/daemon.conf <<'EOF'\n[watch " + vault +
		"]\nneed_encryption: true\nwatch: " + vault + "/Local Storage\n/usr/bin/true\nEOF"})

	remove := ""
	if takenOut {
		s.launchDaemon(c)
		s.awaitDaemonUp(c, "[watch "+vault+"/Local Storage]")
		s.sigDaemon(c, "TERM")
		s.Require().True(s.awaitDaemonDead(c, daemonShutdownTimeout), "daemon did not exit after SIGTERM")
		remove = " && if [ $(stat -c %s \"$f\") -lt 100 ]; then unlink \"$f\"; fi" // the secret, not the program
	}

	// No name tells which locked file is the secret: hold each.
	code, out := s.exec(c, []string{"sh", "-c", "i=0; find " + vault + " -type f | while read -r f; do i=$((i+1)); ln \"$f\" " + home +
		"/drop/$i && chown 1000:1000 " + home + "/drop/$i" + remove + " || exit 1; done; ls " + home + "/drop | wc -l"})
	s.Require().Equalf(0, code, "fixture: %s", out)
	s.Require().Equal("2", strings.TrimSpace(out), "fixture: the vault holds two files")
	for _, i := range []string{"1", "2"} {
		s.holdAlias(c, false, "path", "unlink", home+"/drop/"+i, "/tmp/ctl-"+i, marker, false)
	}

	// The held files keep the key busy, and the refresh retries its lock with the guard on: let them go once it has.
	s.exec(c, []string{"sh", "-c", "(/app-listener install catalog refresh --yes > /tmp/refresh.log 2>&1; echo \"exit=$?\" >> /tmp/refresh.log) &"})
	refreshLog := func(want string) func() bool {
		return func() bool {
			_, out = s.exec(c, []string{"cat", "/tmp/refresh.log"})
			return strings.Contains(out, want)
		}
	}
	s.Require().Eventuallyf(refreshLog("is still unlocked"), 90*time.Second, 200*time.Millisecond, "the refresh never reached its lock: %s", out)
	for _, i := range []string{"1", "2"} {
		s.Require().Contains(s.heldAliasResult(c, "/tmp/ctl-"+i), "read=0", "a held descriptor read the vault's plaintext")
	}
	// Any exit code: with no systemd here, starting the daemon again fails.
	finished := s.Assert().Eventually(refreshLog("exit="), 60*time.Second, 200*time.Millisecond)
	s.Require().Truef(finished, "the refresh did not finish: %s", out)
	_, conf := s.exec(c, []string{"cat", "/etc/app-listener/daemon.conf"})
	s.Require().Containsf(conf, vault+"/app-1.0.1/Discord", "the refresh must have looked into the unlocked vault: %s", out)
	_, names := s.exec(c, []string{"ls", vault})
	s.Require().NotContains(names, "app-1.0.1", "the vault must be locked again")
}
