package integrationtests

import (
	"crypto/ed25519"
	"crypto/x509"
	"encoding/json/v2"
	"encoding/pem"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/moby/moby/api/types/container"
	"github.com/testcontainers/testcontainers-go"

	"github.com/Virgula0/app-listener/internal/catalog"
	"github.com/Virgula0/app-listener/internal/editbackend"
	"github.com/Virgula0/app-listener/internal/install"
)

const (
	updateMarker  = "TOP-SECRET-CATALOG-UPDATE-51C7"
	updateSecret  = "/root/.aws/credentials"
	updateNewBin  = "/usr/bin/awsnew"
	updateThread  = "/usr/bin/awsthread" // exploits/exited_leader, whitelisted by the release too
	updateVersion = "1.99.0"
	updateConf    = "[watch /root/.aws]\nneed_encryption: false\n/usr/bin/aws"
	updatePort    = "18765"
	// Refused to awsnew by the release that whitelists it.
	updateBadEnv = "AWSNEW_PLUGIN=/tmp/evil"
)

// newProgram is a change of the aws entry: awsnew is whitelisted, with a launch rule.
func newProgram(aws map[string]any) {
	aws["whitelist"].(map[string]any)[updateNewBin] = []string{"*"}
	aws["whitelist"].(map[string]any)[updateThread] = []string{"*"}
	aws["launch_rules"].(map[string]any)["awsnew"] = []any{map[string]any{"env": "AWSNEW_PLUGIN"}}
}

// newRule only restricts: aws itself is refused updateBadEnv.
func newRule(aws map[string]any) {
	rules := aws["launch_rules"].(map[string]any)
	old, _ := rules["aws"].([]any)
	rules["aws"] = append(old, map[string]any{"env": "AWSNEW_PLUGIN"})
}

// signedRelease is the embedded catalog with its aws entry changed, as a release signed by a new key.
func (s *IntegrationSuite) signedRelease(change func(aws map[string]any)) (cat, index, sig, pub []byte) {
	base := install.EmbeddedBundle()
	var doc map[string]any
	s.Require().NoError(json.Unmarshal(base.Catalog, &doc))
	doc["version"] = updateVersion
	for _, e := range doc["entries"].([]any) {
		if e := e.(map[string]any); e["id"] == "aws" {
			change(e)
		}
	}
	cat, err := json.Marshal(doc)
	s.Require().NoError(err)
	next, err := (*catalog.Index)(nil).Add(updateVersion, catalog.Requires{}, cat)
	s.Require().NoError(err)
	next.Serial = 1000
	index, err = json.Marshal(next)
	s.Require().NoError(err)
	public, private, err := ed25519.GenerateKey(nil)
	s.Require().NoError(err)
	der, err := x509.MarshalPKIXPublicKey(public)
	s.Require().NoError(err)
	return cat, index, ed25519.Sign(private, index), pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
}

const updateServer = `use IO::Socket::INET; $SIG{PIPE} = "IGNORE";
my $s = IO::Socket::INET->new(LocalAddr => "127.0.0.1", LocalPort => ` + updatePort + `, Listen => 5, ReuseAddr => 1) or die;
while (my $c = $s->accept) { my $r = <$c>; while (my $h = <$c>) { last if $h =~ /^\r?\n$/ }
my ($p) = $r =~ m{^GET (/[A-Za-z0-9._/-]*) }; my $d; if ($p && $p !~ /\.\./ && open(F, "<", "/release$p")) { local $/; $d = <F>; close F }
print $c defined $d ? "HTTP/1.0 200 OK\r\nContent-Length: " . length($d) . "\r\n\r\n$d" : "HTTP/1.0 404 No\r\n\r\n"; close $c }`

// startUpdateDaemon runs the daemon on the embedded catalog with a newer release waiting on a local
// server, which it returns the pid of.
func (s *IntegrationSuite) startUpdateDaemon(opts ...func(*testcontainers.ContainerRequest)) (c testcontainers.Container, server int) {
	return s.startDaemonWithRelease(newProgram, opts...)
}

func (s *IntegrationSuite) startDaemonWithRelease(change func(aws map[string]any), opts ...func(*testcontainers.ContainerRequest)) (
	c testcontainers.Container, server int) {
	env := func(req *testcontainers.ContainerRequest) {
		req.Env["APPLISTENER_TEST_CATALOG_KEY"] = "/release/key.pub"
		req.Env["APPLISTENER_TEST_CATALOG_URL"] = "http://127.0.0.1:" + updatePort
	}
	c = s.startContainer("ubuntu:latest", "linux/amd64", true, amd64Bin, append(opts, env)...)
	cat, index, sig, pub := s.signedRelease(change)
	code, out := s.exec(c, []string{"sh", "-c", "mkdir -p /etc/app-listener /root/.aws /release/latest/download /release/download/v" +
		updateVersion + " && cp /usr/bin/dash /usr/bin/aws && cp /usr/bin/dash " + updateNewBin + " && printf '" + updateMarker +
		"\\n' > " + updateSecret})
	s.Require().Equalf(0, code, "setup: %s", out)
	for path, data := range map[string][]byte{"key.pub": pub, "latest/download/index.json": index,
		"latest/download/index.json.sig": sig, "download/v" + updateVersion + "/catalog.json": cat, "server.pl": []byte(updateServer)} {
		s.Require().NoError(c.CopyToContainer(s.ctx, data, "/release/"+path, 0o644))
	}
	s.Require().NoError(c.CopyFileToContainer(s.ctx, absPath("./exploits/exited_leader"), updateThread, 0o755))
	server = s.capturePID(c, "nohup perl /release/server.pl > /tmp/server.log 2>&1 &")
	s.Require().True(s.waitPortListening(c, 18765, 10*time.Second), "the release server must listen")
	s.startDaemon(c, updateConf)
	s.Require().Contains(s.updateRead(c, "", "/usr/bin/aws"), updateMarker, "baseline: aws reads its credentials")
	s.Require().NotContains(s.updateRead(c, "", updateNewBin), updateMarker, "baseline: awsnew isn't whitelisted")
	return c, server
}

func (s *IntegrationSuite) updateRead(c testcontainers.Container, env, bin string) string {
	_, out := s.exec(c, []string{"sh", "-c", env + " " + bin + " -c 'read l < " + updateSecret + "; echo \"GOT|$l\"' 2>&1"})
	return out
}

// signalDaemon signals the daemon by its pid file: pkill would reach the host's own daemon from a
// container sharing its pid namespace.
func (s *IntegrationSuite) signalDaemon(c testcontainers.Container, sig string) {
	code, out := s.exec(c, []string{"sh", "-c", "kill -" + sig + " $(cat /run/app-listener-daemon.pid)"})
	s.Require().Equalf(0, code, "signalling the daemon: %s", out)
}

func (s *IntegrationSuite) stopUpdateDaemon(c testcontainers.Container) {
	s.signalDaemon(c, "TERM")
	code, _ := s.exec(c, []string{"sh", "-c", "for i in $(seq 300); do [ -f /run/app-listener-daemon.pid ] || exit 0; sleep 0.1; done; exit 1"})
	s.Require().Equalf(0, code, "the daemon must stop; log:\n%s", s.readDaemonLog(c))
	time.Sleep(2 * time.Second) // the pid file goes before the guards
}

func (s *IntegrationSuite) updateCatalog(c testcontainers.Container, args ...string) string {
	code, out := s.exec(c, append([]string{"/app-listener", "update", "catalog"}, args...))
	s.Require().Equalf(0, code, "update catalog %v: %s", args, out)
	return out
}

// reloadUntilInUse reloads the daemon until it uses the approved version. Forks all over the host can
// keep RefusePrior from a quiet look at /proc: the release then waits for the next reload, sent here.
// Any other outcome fails.
func (s *IntegrationSuite) reloadUntilInUse(c testcontainers.Container, version string) {
	const tries = 8
	wait := `for i in $(seq 300); do grep -q "catalog $0 is in use" /tmp/daemon.log && echo applied && exit; ` +
		`[ "$(grep -c "catalog $0: .*too many processes start at once" /tmp/daemon.log)" -ge "$1" ] && echo busy && exit; ` +
		`sleep 0.2; done; echo timeout`
	for try := 1; try <= tries; try++ {
		s.signalDaemon(c, "HUP")
		_, got := s.exec(c, []string{"sh", "-c", wait, version, strconv.Itoa(try)})
		if got == "applied" {
			return
		}
		s.Require().Equalf("busy", got, "catalog %s not applied; status:\n%s\nlog:\n%s", version,
			s.updateCatalog(c, "status"), s.readDaemonLog(c))
		s.T().Logf("catalog %s postponed: the host starts too many processes (try %d)", version, try)
	}
	s.Require().Failf("the host never settled", "catalog %s was postponed %d times", version, tries)
}

func (s *IntegrationSuite) killPIDs(c testcontainers.Container, pids ...int) {
	for _, pid := range pids {
		s.exec(c, []string{"sh", "-c", fmt.Sprintf("kill -9 %d 2>/dev/null || true", pid)})
	}
}

// A release whitelists awsnew and refuses it AWSNEW_PLUGIN. Neither a process running since before the
// update, nor launches racing it, may read once with the flag; then the catalog survives a start with
// no network, and a rollback takes the access back.
//
// The container shares the host's pid namespace: only there can the daemon mark a running process.
func (s *IntegrationSuite) TestDaemon_CatalogUpdate_RulesBeforeAccess() {
	c, server := s.startUpdateDaemon(func(req *testcontainers.ContainerRequest) {
		base := req.HostConfigModifier
		req.HostConfigModifier = func(hc *container.HostConfig) { base(hc); hc.PidMode = "host" }
	})
	defer c.Terminate(s.ctx)
	loop := "while :; do if read l < " + updateSecret + "; then echo \"$l\"; fi; i=0; while [ $i -lt 20000 ]; do i=$((i+1)); done; done"
	early := s.capturePID(c, updateBadEnv+" nohup "+updateNewBin+" -c '"+loop+"' > /tmp/early.log 2>/dev/null &")
	clean := s.capturePID(c, "nohup "+updateNewBin+" -c '"+loop+"' > /tmp/clean.log 2>/dev/null &")
	race := s.capturePID(c, "nohup sh -c 'while :; do "+updateBadEnv+" "+updateNewBin+" -c \"read l < "+updateSecret+
		" && echo \\\"\\$l\\\"\"; done' > /tmp/race.log 2>/dev/null &")
	leader := s.capturePID(c, "nohup "+updateThread+" "+updateSecret+" > /tmp/leader.log 2>/dev/null &")
	defer s.killPIDs(c, early, clean, race, leader)
	code, _ := s.exec(c, []string{"sh", "-c", fmt.Sprintf("sleep 1; ! readlink /proc/%d/exe", leader)})
	s.Require().Zero(code, "the main thread must be gone")

	out := s.updateCatalog(c, "--yes")
	s.Require().Contains(out, updateNewBin+" may do everything", "the new access must be shown")
	s.reloadUntilInUse(c, updateVersion)
	s.Require().Contains(s.updateRead(c, "", updateNewBin), updateMarker, "a clean launch must read now")
	time.Sleep(3 * time.Second)
	_, conf := s.exec(c, []string{"cat", "/etc/app-listener/daemon.conf"})
	s.Require().Contains(conf, updateNewBin)
	s.Require().NotContains(s.updateRead(c, updateBadEnv, updateNewBin), updateMarker, "the new rule must hold")
	for _, log := range []string{"early", "clean", "race", "leader"} {
		_, got := s.exec(c, []string{"sh", "-c", "head -c 300 /tmp/" + log + ".log"})
		s.Require().NotContainsf(got, updateMarker, "%s read the secret; daemon log:\n%s", log, s.readDaemonLog(c))
	}
	for _, pid := range []int{early, clean, race, leader} {
		code, _ := s.exec(c, []string{"sh", "-c", fmt.Sprintf("kill -0 %d", pid)})
		s.Require().Equalf(0, code, "pid %d must have kept trying", pid)
	}
	s.killPIDs(c, early, clean, race, leader, server)
	_, fresh := s.exec(c, []string{"sh", "-c", "timeout 2 " + updateThread + " " + updateSecret + " | head -c 200"})
	s.Require().Contains(fresh, updateMarker, "a fresh start of the same program must read")

	s.stopUpdateDaemon(c)
	s.launchDaemon(c)
	s.awaitDaemonUp(c, updateConf)
	s.Require().NotContains(s.updateRead(c, updateBadEnv, updateNewBin), updateMarker, "offline start: the rule must hold")
	s.Require().Contains(s.updateRead(c, "", updateNewBin), updateMarker, "offline start: the access stays")
	s.Require().NotContains(s.readDaemonLog(c), "CRITICAL", "offline start")

	s.updateCatalog(c, "rollback", "--yes")
	base := install.Embedded().Version()
	s.reloadUntilInUse(c, base)
	s.Require().NotContains(s.updateRead(c, "", updateNewBin), updateMarker, "a rollback must take the access back")
	s.Require().Contains(s.updateRead(c, "", "/usr/bin/aws"), updateMarker, "aws keeps it")
	s.Require().Contains(s.updateCatalog(c, "status"), "rolled back to "+base)
	s.stopUpdateDaemon(c)
}

// Outside the init pid namespace a running copy of a new program can't be marked: the update must wait
// with nothing changed, and apply once that copy is gone.
func (s *IntegrationSuite) TestDaemon_CatalogUpdate_WaitsForARunningProgram() {
	c, _ := s.startUpdateDaemon()
	defer c.Terminate(s.ctx)
	early := s.capturePID(c, "nohup "+updateNewBin+" -c 'while :; do if read l < "+updateSecret+
		"; then echo \"$l\"; fi; i=0; while [ $i -lt 20000 ]; do i=$((i+1)); done; done' > /tmp/early.log 2>/dev/null &")
	s.updateCatalog(c, "--yes")
	s.signalDaemon(c, "HUP")
	s.Require().Truef(s.awaitLog(c, "stays approved", 60*time.Second), "log:\n%s", s.readDaemonLog(c))
	s.Require().Contains(s.updateCatalog(c, "status"), "stop it first")
	_, conf := s.exec(c, []string{"cat", "/etc/app-listener/daemon.conf"})
	s.Require().NotContains(conf, updateNewBin)
	s.Require().NotContains(s.updateRead(c, "", updateNewBin), updateMarker)
	s.Require().Contains(s.updateRead(c, "", "/usr/bin/aws"), updateMarker, "the running catalog must be in force again")

	s.killPIDs(c, early)
	s.signalDaemon(c, "HUP")
	s.Require().Truef(s.awaitLog(c, "catalog "+updateVersion+" is in use", 60*time.Second), "log:\n%s", s.readDaemonLog(c))
	s.Require().Contains(s.updateRead(c, "", updateNewBin), updateMarker)
	_, got := s.exec(c, []string{"sh", "-c", "head -c 300 /tmp/early.log"})
	s.Require().NotContains(strings.TrimSpace(got), updateMarker)
	s.stopUpdateDaemon(c)
}

// checksItself makes the daemon look for a release soon after its start, not only once a day.
func checksItself(req *testcontainers.ContainerRequest) {
	req.Env["APPLISTENER_TEST_CATALOG_CHECK_AFTER"] = "2s"
}

// The daemon's own check, through its unprivileged worker: a release that gives a program access is only
// staged, over a reload and a restart too, until the operator (here the window's backend) says yes.
func (s *IntegrationSuite) TestDaemon_CatalogUpdate_OwnCheckAsksForNewAccess() {
	c, server := s.startDaemonWithRelease(newProgram, checksItself)
	defer c.Terminate(s.ctx)
	s.Require().Truef(s.awaitLog(c, "catalog "+updateVersion+" is available and waits for your yes", 60*time.Second), "log:\n%s", s.readDaemonLog(c))
	s.killPIDs(c, server)
	refused := func(when string) {
		s.Require().NotContainsf(s.updateRead(c, "", updateNewBin), updateMarker, "%s; log:\n%s", when, s.readDaemonLog(c))
		s.Require().Containsf(s.updateCatalog(c, "status"), "staged:     "+updateVersion, "%s", when)
	}
	refused("after the check")
	s.signalDaemon(c, "HUP")
	s.Require().True(s.awaitLogCount(c, "configuration reloaded", 1, 30*time.Second))
	time.Sleep(2 * time.Second) // the reload's own look at what waits
	refused("after a reload")
	s.stopUpdateDaemon(c)
	s.launchDaemon(c)
	s.awaitDaemonUp(c, updateConf)
	time.Sleep(5 * time.Second) // the first refresh, then a check that finds the server gone
	refused("after a restart")

	r := s.runBackend(c, s.backendScript(
		editbackend.Request{Op: editbackend.OpHello},
		editbackend.Request{Op: editbackend.OpCatalogStatus},
		editbackend.Request{Op: editbackend.OpCatalogUse, Version: updateVersion},
		editbackend.Request{Op: editbackend.OpCatalogCheck}))
	s.Require().Truef(r[2].Catalog != nil && len(r[2].Catalog.Stored) == 1 && r[2].Catalog.Stored[0].State == "staged", "status: %+v", r[2])
	s.Require().Contains(r[3].Err, "not reviewed", "used without a review")
	s.Require().NotEmpty(r[4].Err, "the server is gone")

	s.capturePID(c, "nohup perl /release/server.pl > /tmp/server.log 2>&1 &")
	s.Require().True(s.waitPortListening(c, 18765, 10*time.Second))
	r = s.runBackend(c, s.backendScript(
		editbackend.Request{Op: editbackend.OpHello},
		editbackend.Request{Op: editbackend.OpCatalogCheck},
		editbackend.Request{Op: editbackend.OpCatalogUse, Version: updateVersion}))
	s.Require().Truef(r[2].CatalogOffer != nil && strings.Contains(strings.Join(r[2].CatalogOffer.Gains, "\n"), updateNewBin), "offer: %+v", r[2])
	s.Require().Emptyf(r[3].Err, "use: %+v", r[3])
	s.signalDaemon(c, "HUP")
	s.Require().Truef(s.awaitLog(c, "catalog "+updateVersion+" is in use", 60*time.Second), "log:\n%s", s.readDaemonLog(c))
	s.Require().Contains(s.updateRead(c, "", updateNewBin), updateMarker)
	s.stopUpdateDaemon(c)
}

// A release that only restricts is applied by the daemon alone. The binary is root's alone, as installed:
// the worker must not depend on another user being able to run it.
func (s *IntegrationSuite) TestDaemon_CatalogUpdate_OwnCheckAppliesRestrictions() {
	c, _ := s.startDaemonWithRelease(newRule, checksItself, func(req *testcontainers.ContainerRequest) {
		req.Files[0].FileMode = 0o700
	})
	defer c.Terminate(s.ctx)
	_, mode := s.exec(c, []string{"stat", "-c", "%a", "/app-listener"})
	s.Require().Equal("700", strings.TrimSpace(mode))
	s.Require().Truef(s.awaitLog(c, "catalog "+updateVersion+" is in use", 60*time.Second), "log:\n%s", s.readDaemonLog(c))
	s.Require().NotContains(s.updateRead(c, updateBadEnv, "/usr/bin/aws"), updateMarker, "the new rule must hold")
	s.Require().Contains(s.updateRead(c, "", "/usr/bin/aws"), updateMarker, "a clean launch still reads")
	s.Require().Contains(s.updateCatalog(c, "status"), "In use:     "+updateVersion)
	s.stopUpdateDaemon(c)
}

// The reload that would admit the new program is refused (a guarded tree was unmounted, and a reload
// never drops a guard): daemon.conf, the stored catalog and the rules must be the old ones again, with
// aws still working.
func (s *IntegrationSuite) TestDaemon_CatalogUpdate_FailedReloadRestoresAll() {
	c, _ := s.startUpdateDaemon()
	defer c.Terminate(s.ctx)
	s.stopUpdateDaemon(c)
	code, out := s.exec(c, []string{"sh", "-c", "mkdir -p /srv/t && mount -t tmpfs none /srv/t && mkdir /srv/t/w"})
	s.Require().Equalf(0, code, "setup: %s", out)
	s.startDaemon(c, updateConf+"\n[watch /srv/t/w]\nneed_encryption: false\n/usr/bin/true")
	_, before := s.exec(c, []string{"sha256sum", "/etc/app-listener/daemon.conf"})
	code, out = s.exec(c, []string{"umount", "-l", "/srv/t"})
	s.Require().Equalf(0, code, "umount: %s", out)

	s.updateCatalog(c, "--yes")
	s.signalDaemon(c, "HUP")
	s.Require().Truef(s.awaitLog(c, "catalog "+updateVersion+" was not applied", 60*time.Second), "log:\n%s", s.readDaemonLog(c))
	_, after := s.exec(c, []string{"sha256sum", "/etc/app-listener/daemon.conf"})
	s.Require().Equal(before, after, "daemon.conf must be the old one")
	status := s.updateCatalog(c, "status")
	s.Require().Contains(status, "In use:     "+install.Embedded().Version())
	s.Require().Contains(status, "rejected:   "+updateVersion)
	s.Require().NotContains(s.updateRead(c, "", updateNewBin), updateMarker)
	s.Require().Contains(s.updateRead(c, "", "/usr/bin/aws"), updateMarker)
	s.stopUpdateDaemon(c)
}
