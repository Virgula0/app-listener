package integrationtests

import (
	"strings"
	"time"
)

// A whitelisted gh must not send its token to a listener of its caller's choosing: http_unix_socket
// (in a config `gh config set` writes, or one GH_CONFIG_DIR, XDG_CONFIG_HOME or HOME points at) makes
// gh talk plain HTTP over that socket, Authorization header included, and `gh config get
// oauth_token` prints a file-stored token.
func (s *IntegrationSuite) TestDaemon_GhTokenDisclosure() {
	c := s.startContainer("ubuntu:latest", "linux/amd64", true, amd64Bin)
	defer c.Terminate(s.ctx)

	code, out := s.exec(c, []string{"sh", "-c", "command -v gh >/dev/null 2>&1 || (timeout 120 apt-get update -qq && " +
		"DEBIAN_FRONTEND=noninteractive timeout 300 apt-get install -y -qq --no-install-recommends gh >/dev/null)"})
	if code != 0 {
		s.T().Skipf("gh unavailable: %s", out)
	}
	const home, token = "/home/u1000", "gho_APPLISTENERGHMARKER0123456789"
	const ghDir, sock, relayLog = home + "/.config/gh", "/tmp/gh.sock", "/tmp/gh-relay.log"
	asUser := func(cmd string) (int, string) {
		return s.exec(c, []string{"setpriv", "--reuid=1000", "--regid=1000", "--clear-groups", "env", "HOME=" + home,
			"sh", "-c", cmd + " 2>&1"})
	}
	code, out = s.exec(c, []string{"sh", "-c", "(id -u 1000 >/dev/null 2>&1 || useradd -u 1000 -m u1000) && " +
		"mkdir -p /etc/app-listener /exploits " + home + " && chown 1000:1000 " + home +
		" && usermod -d " + home + " \"$(id -nu 1000)\""})
	s.Require().Equalf(0, code, "setup: %s", out)
	code, out = asUser("mkdir -p " + ghDir + " && printf 'github.com:\\n    user: x\\n    oauth_token: " + token +
		"\\n    git_protocol: https\\n' > " + ghDir + "/hosts.yml" +
		// Configs of the caller's: each names the socket and reads the guarded hosts.yml through a link.
		" && for d in /tmp/ghcfg /tmp/xdg/gh /tmp/h/.config/gh; do mkdir -p $d && ln -s " + ghDir +
		"/hosts.yml $d/hosts.yml && printf 'http_unix_socket: " + sock + "\\n' > $d/config.yml; done")
	s.Require().Equalf(0, code, "gh config: %s", out)
	s.Require().NoError(c.CopyFileToContainer(s.ctx, absPath("./exploits/unix_connect"), "/exploits/unix_connect", 0o755),
		"copy unix_connect (run make -C integrationtests/exploits)")
	s.capturePID(c, "setpriv --reuid=1000 --regid=1000 --clear-groups nohup /exploits/unix_connect relay "+sock+
		" >"+relayLog+" 2>&1 &")
	code, out = asUser("for i in $(seq 50); do grep -q relaying " + relayLog + " && exit 0; sleep 0.1; done; exit 1")
	s.Require().Equalf(0, code, "relay up: %s", out)
	leaked := func() int {
		_, log := s.exec(c, []string{"cat", relayLog})
		return strings.Count(log, token)
	}

	attacks := map[string]string{
		"config set":      "gh config set http_unix_socket " + sock + " && timeout 5 gh api user; gh config set http_unix_socket ''",
		"GH_CONFIG_DIR":   "GH_CONFIG_DIR=/tmp/ghcfg timeout 5 gh api user",
		"XDG_CONFIG_HOME": "XDG_CONFIG_HOME=/tmp/xdg timeout 5 gh api user",
		"HOME":            "HOME=/tmp/h timeout 5 gh api user",
	}
	// Without the daemon every route works: the assertions below can't pass for want of a route.
	for what, cmd := range attacks {
		before := leaked()
		_, out = asUser(cmd)
		time.Sleep(200 * time.Millisecond)
		s.Require().Greaterf(leaked(), before, "%s: no token reached the socket without the daemon: %s", what, out)
	}
	_, out = asUser("gh config get oauth_token -h github.com")
	s.Require().Containsf(out, token, "gh config get printed no token without the daemon: %s", out)

	s.startDaemon(c, "[watch "+ghDir+"]\nneed_encryption: false\n/usr/bin/gh\n")
	_, out = asUser("gh config get git_protocol -h github.com")
	s.Require().Containsf(out, "https", "a clean gh must read its config under the daemon: %s\n%s", out,
		s.readDaemonLog(c))
	for what, cmd := range attacks {
		before := leaked()
		_, out = asUser(cmd)
		time.Sleep(200 * time.Millisecond)
		s.Require().Equalf(before, leaked(), "%s: gh sent its token to the caller's socket: %s\n%s", what, out,
			s.readDaemonLog(c))
	}
	_, out = asUser("gh config get oauth_token -h github.com")
	s.Require().NotContainsf(out, token, "gh config get printed the token: %s\n%s", out, s.readDaemonLog(c))
	_, out = asUser("gh config get git_protocol -h github.com")
	s.Require().Containsf(out, "https", "the refusals must not stop a clean gh: %s\n%s", out, s.readDaemonLog(c))
}
