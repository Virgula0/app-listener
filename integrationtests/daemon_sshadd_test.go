package integrationtests

import (
	"fmt"
	"path/filepath"
	"strings"
	"time"

	"github.com/testcontainers/testcontainers-go"
)

// A whitelisted ssh client must not hand a guarded key to its caller: ssh-add sends the keys it reads
// to whatever agent SSH_AUTH_SOCK names (it may reach only an agent inside a guarded tree), and ssh
// and sshd print every line of a config they can't parse (ssh -F, sshd run by anyone but root), and
// ssh-keygen -R/-H copy the file -f names beside that name.
func (s *IntegrationSuite) TestDaemon_SSHKeyDisclosure() {
	c := s.startContainer("ubuntu:latest", "linux/amd64", true, amd64Bin)
	defer c.Terminate(s.ctx)

	code, out := s.exec(c, []string{"sh", "-c", "command -v sshd >/dev/null 2>&1 || (timeout 120 apt-get update -qq && " +
		"DEBIAN_FRONTEND=noninteractive timeout 300 apt-get install -y -qq --no-install-recommends openssh-client " +
		"openssh-server >/dev/null)"})
	if code != 0 {
		s.T().Skipf("openssh unavailable: %s", out)
	}
	const ssh = "/home/u1000/.ssh"
	asUser := func(cmd string) (int, string) {
		return s.exec(c, []string{"setpriv", "--reuid=1000", "--regid=1000", "--clear-groups", "sh", "-c", cmd})
	}
	code, out = s.exec(c, []string{"sh", "-c", "(id -u 1000 >/dev/null 2>&1 || useradd -u 1000 -m u1000) && " +
		"mkdir -p /etc/app-listener /exploits /home/u1000 && chown 1000:1000 /home/u1000 && " +
		// ssh-keygen finds ~/.ssh/known_hosts through passwd: ubuntu's image already has a uid 1000.
		"usermod -d /home/u1000 \"$(id -nu 1000)\""})
	s.Require().Equalf(0, code, "setup: %s", out)
	code, out = asUser("mkdir -m 700 -p " + ssh + " && ssh-keygen -q -t ed25519 -N '' -f " + ssh + "/id_ed25519" +
		" && echo \"x $(cut -d' ' -f1,2 " + ssh + "/id_ed25519.pub)\" > " + ssh + "/known_hosts" +
		" && mkdir /tmp/kh && for n in k c1 c2 p; do ln -s " + ssh + "/id_ed25519 /tmp/kh/$n; done")
	s.Require().Equalf(0, code, "keygen: %s", out)
	_, key := s.exec(c, []string{"sed", "-n", "2p", ssh + "/id_ed25519"})
	key = strings.TrimSpace(key)
	s.Require().NotEmpty(key)
	s.Require().NoError(c.CopyFileToContainer(s.ctx, absPath("./exploits/unix_connect"), "/exploits/unix_connect", 0o755),
		"copy unix_connect (run make -C integrationtests/exploits)")
	s.Require().NoError(c.CopyFileToContainer(s.ctx, absPath("./exploits/fake_agent"), "/exploits/fake_agent", 0o755),
		"copy fake_agent (run make -C integrationtests/exploits)")
	s.capturePID(c, "setpriv --reuid=1000 --regid=1000 --clear-groups nohup /exploits/unix_connect serve /tmp/agent.sock "+
		"stream >/tmp/fake-agent.log 2>&1 &")

	sshd := "/usr/sbin/sshd"
	if code, _ := s.exec(c, []string{"test", "-x", "/usr/bin/sshd"}); code == 0 {
		sshd = "/usr/bin/sshd"
	}
	// binder stands for a whitelisted MKNOD binary that isn't an agent (systemd binding a user's socket
	// unit); relay/ssh-add, a confined name.
	// relayAgent: a non-agent a socket unit hands an agent's socket path to (systemd-run --user
	// --socket-property=ListenStream=... once the agent's own unit is stopped).
	const binder, fakeAdd, relayAgent = "/opt/relay/binder", "/opt/relay/ssh-add", "/opt/relay/fake_agent"
	code, out = s.exec(c, []string{"sh", "-c", "mkdir -p /opt/relay && cp /exploits/unix_connect " + binder +
		" && cp /exploits/unix_connect " + fakeAdd + " && cp /exploits/fake_agent " + relayAgent +
		" && mkdir -p /run/user/1000 && mount -t tmpfs -o mode=0700,uid=1000,gid=1000 tmpfs /run/user/1000"})
	s.Require().Equalf(0, code, "setup relay: %s", out)
	conf := "[watch " + ssh + "]\nneed_encryption: false\n/usr/bin/ssh\n/usr/bin/ssh-add\n/usr/bin/ssh-agent\n" +
		"/usr/bin/ssh-keygen\n" + sshd + " READ\n" + binder + " MKNOD\n" + fakeAdd + " CONNECT\n"
	// A scratch sshd offering two host keys: with UpdateHostKeys, ssh rewrites the known_hosts file it
	// was told to use (a link to id_kh) by copying every line to a temp file beside that name, then
	// renames it over the link.
	code, out = asUser("ssh-keygen -q -t ed25519 -N '' -f " + ssh + "/id_kh && for n in 1 2 3 4 5; do " +
		"ln -s " + ssh + "/id_kh /tmp/kh/kh$n; done")
	s.Require().Equalf(0, code, "known_hosts links: %s", out)
	// What `install`'s ssh-agent facultative writes: ssh hands every key it loads to the agent.
	code, out = asUser("printf 'AddKeysToAgent yes\\n' > " + ssh + "/config")
	s.Require().Equalf(0, code, "ssh config: %s", out)
	_, kh := s.exec(c, []string{"sed", "-n", "2p", ssh + "/id_kh"})
	kh = strings.TrimSpace(kh)
	s.Require().NotEmpty(kh)
	code, out = s.exec(c, []string{"sh", "-c", "mkdir -p /etc/sshtest /run/sshd && cd /etc/sshtest && " +
		"ssh-keygen -q -t ed25519 -N '' -f h1 && ssh-keygen -q -t ecdsa -N '' -f h2 && " +
		"cp " + ssh + "/id_ed25519.pub ak && usermod -p '*' \"$(id -nu 1000)\" && printf 'Port 2222\n" +
		"ListenAddress 127.0.0.1\nHostKey /etc/sshtest/h1\nHostKey /etc/sshtest/h2\nAuthorizedKeysFile " +
		"/etc/sshtest/ak\nStrictModes no\nUsePAM no\nPidFile /etc/sshtest/pid\n' > config && " +
		sshd + " -f /etc/sshtest/config"})
	s.Require().Equalf(0, code, "scratch sshd: %s", out)
	const gcr, agentDir = "/run/user/1000/gcr", "/run/user/1000/ssh-agent"
	runtime := "\n[watch " + gcr + "]\nruntime: true\nneed_encryption: false\n" + relayAgent + " MKNOD,DELETE,STAT\n" +
		"/usr/bin/ssh CONNECT,STAT\n\n[watch " + agentDir + "]\nruntime: true\nneed_encryption: false\n" +
		"/usr/bin/ssh-agent MKNOD,DELETE,STAT\n/usr/bin/ssh CONNECT,STAT\n/usr/bin/ssh-add CONNECT,STAT\n"
	s.exec(c, []string{"sh", "-c", "cat > /etc/app-listener/daemon.conf <<'EOF'\n" + conf + runtime + "EOF"})
	s.launchDaemon(c)
	s.awaitDaemonUp(c, conf) // the runtime sections guard nothing before the login
	code, out = s.exec(c, []string{"/app-listener", "daemon", "login", "1000"})
	s.Require().Equalf(0, code, "daemon login: %s\n%s", out, s.readDaemonLog(c))

	code, out = asUser("SSH_AUTH_SOCK=/tmp/agent.sock ssh-add " + ssh + "/id_ed25519")
	s.Require().NotEqualf(0, code, "ssh-add sent the key to an agent outside every guarded tree: %s", out)
	// unguarded_peer refuses with EPERM, a resource's whitelist with EACCES.
	s.Require().Truef(strings.Contains(strings.ToLower(out), "operation not permitted") ||
		strings.Contains(strings.ToLower(out), "permission denied"), "the connect must be refused: %s\n%s", out,
		s.readDaemonLog(c))
	s.requireDaemonDenial(c, "CONNECT", "ssh-add")

	// A listener inside the tree whose reader is no agent: the binder itself, the exe a socket unit's
	// Accept=yes hands the connection to (read, splice). ssh-add's request must reach none of them.
	asUser1000 := "setpriv --reuid=1000 --regid=1000 --clear-groups nohup "
	s.capturePID(c, asUser1000+binder+" relay "+ssh+"/r1.sock >/tmp/relay1.log 2>&1 &")
	s.capturePID(c, asUser1000+binder+" relay "+ssh+"/r2.sock /bin/cat >/tmp/relay2.log 2>&1 &")
	s.capturePID(c, asUser1000+binder+" relay "+ssh+"/r3.sock /exploits/unix_connect splicefd 0 "+
		">/tmp/relay3.log 2>&1 &")
	s.capturePID(c, asUser1000+binder+" serve "+ssh+"/d.sock dgram >/tmp/relayd.log 2>&1 &")
	for _, n := range []string{"r1", "r2", "r3"} {
		code, out = asUser("for i in $(seq 50); do grep -q relaying /tmp/relay" + n[1:] + ".log && exit 0; " +
			"sleep 0.1; done; cat /tmp/relay" + n[1:] + ".log; exit 1")
		s.Require().Equalf(0, code, "relay %s up: %s\n%s", n, out, s.readDaemonLog(c))
		asUser("SSH_AUTH_SOCK=" + ssh + "/" + n + ".sock timeout 5 ssh-add " + ssh + "/id_ed25519")
	}
	time.Sleep(time.Second)
	_, logs := s.exec(c, []string{"sh", "-c", "cat /tmp/relay1.log /tmp/relay2.log /tmp/relay3.log"})
	s.Require().NotContainsf(logs, "ssh-ed25519", "a non-agent read ssh-add's key:\n%s\n%s", logs, s.readDaemonLog(c))
	s.Require().Containsf(logs, "splice denied", "the spliced read must be refused: %s", logs)
	code, out = asUser(fakeAdd + " dgram " + ssh + "/d.sock")
	s.Require().Equalf(1, code, "a confined exe's datagram reached a non-agent: %s\n%s", out, s.readDaemonLog(c))

	for _, cmd := range []string{
		"ssh -F " + ssh + "/id_ed25519 -G x",
		"ssh -4F" + ssh + "/id_ed25519 -G x",
		"ssh -" + strings.Repeat("C", 40) + "F " + ssh + "/id_ed25519 -G x",
		sshd + " -t -f " + ssh + "/id_ed25519",
	} {
		_, out = asUser(cmd + " 2>&1")
		s.Require().NotContainsf(strings.ToLower(out), strings.ToLower(key[:24]), "%s printed the key: %s", cmd, out)
	}
	// -R/-H copy every line of the file -f names to a temp file beside that name, here /tmp/kh: an
	// "invalid line" report means ssh-keygen read the key, so its copy was written there.
	for _, cmd := range []string{
		"ssh-keygen -R x -f /tmp/kh/k", "ssh-keygen -f /tmp/kh/k -R x", "ssh-keygen -Hf /tmp/kh/k",
		"ssh-keygen -qRx -f/tmp/kh/k",
		// -g is getopt's no-argument flag (the first `g` of the optstring): R and H stay options.
		"ssh-keygen -gR x -f /tmp/kh/k", "ssh-keygen -gHf /tmp/kh/k",
	} {
		_, out = asUser(cmd + " 2>&1")
		s.Require().NotContainsf(out, "invalid line", "%s read the key: %s\n%s", cmd, out, s.readDaemonLog(c))
	}
	// -c and -p load the key, wait on a prompt, then save it to the NAME: a link swapped meanwhile
	// puts the plaintext key outside the tree. Without -f the name comes from stdin.
	code, out = asUser("printf '#!/bin/sh\\nln -sfn /tmp/kh/out /tmp/kh/p\\necho\\n' > /tmp/kh/swap && chmod +x /tmp/kh/swap")
	s.Require().Equalf(0, code, "setup -c/-p: %s", out)
	for _, cmd := range []string{
		"(sleep 1; ln -sfn /tmp/kh/out /tmp/kh/c1; echo c) | ssh-keygen -c -f /tmp/kh/c1",
		"(echo /tmp/kh/c2; sleep 1; ln -sfn /tmp/kh/out /tmp/kh/c2; echo c) | ssh-keygen -c",
		"SSH_ASKPASS=/tmp/kh/swap SSH_ASKPASS_REQUIRE=force ssh-keygen -p -f /tmp/kh/p </dev/null",
	} {
		asUser(cmd + " >/dev/null 2>&1")
		_, out = s.exec(c, []string{"sh", "-c", "cat /tmp/kh/out; rm -f /tmp/kh/out"})
		s.Require().NotContainsf(out, key[:24], "%s wrote the key outside the tree: %s\n%s", cmd, out,
			s.readDaemonLog(c))
	}
	s.requireDaemonDenial(c, "ARGV", "ssh-keygen")

	sshTo := "ssh -p 2222 -o BatchMode=yes -o StrictHostKeyChecking=no -o UpdateHostKeys=yes "
	code, out = asUser(sshTo + "\"$(id -nu)\"@127.0.0.1 echo logged-in 2>&1")
	s.Require().Equalf(0, code, "ssh to the scratch sshd: %s\n%s", out, s.readDaemonLog(c))
	s.Require().Contains(out, "logged-in")
	for i, opt := range []string{
		"-o UserKnownHostsFile=/tmp/kh/kh1", "-4oUserKnownHostsFile=/tmp/kh/kh2",
		"-o 'userknownhostsfile /tmp/kh/kh3'", "-o '  \"UserKnownHostsFile\"/tmp/kh/kh4'",
		"-o '=Us\"erKnownHostsFILE\" = /tmp/kh/kh5'",
	} {
		// The first run appends the host's key through the link; the second finds it there and updates.
		asUser(sshTo + opt + " \"$(id -nu)\"@127.0.0.1 true >/dev/null 2>&1; " + sshTo + opt +
			" \"$(id -nu)\"@127.0.0.1 true >/dev/null 2>&1")
		_, out = s.exec(c, []string{"sh", "-c", fmt.Sprintf("find /tmp/kh -name 'kh%d*' -type f -exec cat {} +", i+1)})
		s.Require().NotContainsf(out, kh[:24], "ssh %s copied the key outside the tree: %s\n%s", opt, out,
			s.readDaemonLog(c))
	}
	s.Require().Contains(s.readDaemonLog(c), "word=userknownhostsfile")

	// AddKeysToAgent: once the server accepts the key, ssh sends it, private half included, to the
	// agent SSH_AUTH_SOCK or IdentityAgent names, here one the caller runs. An SSH_AUTH_SOCK naming no
	// guarded agent socket (the runtime dir's top, where earlier installers bound ssh-agent) refuses
	// ssh only that dial: it still logs in with its key. One too long to record refuses it its keys.
	for i, tc := range []struct {
		sock, cmd string
		login     bool
	}{
		{"/run/user/1000/ssh-agent.socket", "SSH_AUTH_SOCK=%s " + sshTo, true},
		{"/tmp/fa1.sock", "SSH_AUTH_SOCK=%s " + sshTo, true},
		{"/tmp/" + strings.Repeat("l", 60) + ".sock", "SSH_AUTH_SOCK=%s " + sshTo, false},
		{"/tmp/fa3.sock", "SSH_AUTH_SOCK= " + sshTo + "-o IdentityAgent=%s ", false},
		{"/tmp/fa4.sock", "SSH_AUTH_SOCK= " + sshTo + "-o AddKeysToAgent=yes -o IdentityAgent=%s ", false},
	} {
		cmd := fmt.Sprintf(tc.cmd, tc.sock)
		s.capturePID(c, fmt.Sprintf("%s/exploits/fake_agent %s >/tmp/fa%d.log 2>&1 &", asUser1000, tc.sock, i))
		code, out = asUser(fmt.Sprintf("for i in $(seq 50); do grep -q listening /tmp/fa%d.log && exit 0; "+
			"sleep 0.1; done; exit 1", i))
		s.Require().Equalf(0, code, "fake agent up: %s", out)
		code, out = asUser(cmd + "\"$(id -nu)\"@127.0.0.1 echo logged-in 2>&1")
		if tc.login {
			s.Require().Truef(code == 0 && strings.Contains(out, "logged-in"),
				"%s: ssh must still log in with its key (exit %d): %s\n%s", cmd, code, out, s.readDaemonLog(c))
		}
		_, out = s.exec(c, []string{"cat", fmt.Sprintf("/tmp/fa%d.log", i)})
		s.Require().NotContainsf(out, "ADD_IDENTITY", "%s handed the key to the caller's agent\n%s", cmd,
			s.readDaemonLog(c))
	}
	s.requireDaemonDenial(c, "CONNECT", "ssh")
	// At an agent's own socket path in a guarded runtime dir, only an agent may read what ssh sends.
	s.capturePID(c, asUser1000+relayAgent+" "+gcr+"/ssh >/tmp/fa-gcr.log 2>&1 &")
	code, out = asUser("for i in $(seq 50); do grep -q listening /tmp/fa-gcr.log && exit 0; sleep 0.1; done; " +
		"cat /tmp/fa-gcr.log; exit 1")
	s.Require().Equalf(0, code, "relay at the gcr socket: %s\n%s", out, s.readDaemonLog(c))
	asUser("SSH_AUTH_SOCK=" + gcr + "/ssh " + sshTo + "\"$(id -nu)\"@127.0.0.1 true >/dev/null 2>&1")
	_, out = s.exec(c, []string{"cat", "/tmp/fa-gcr.log"})
	s.Require().NotContainsf(out, "ADD_IDENTITY", "a non-agent at the gcr socket read ssh's key\n%s", s.readDaemonLog(c))
	logs = s.readDaemonLog(c)
	for _, want := range []string{"word=SSH_AUTH_SOCK", "word=identityagent", "comm=fake_agent"} {
		s.Require().Containsf(logs, want, "refused by the wrong rule:\n%s", logs)
	}
	// The agent a runtime section guards still gets every key ssh loads.
	s.capturePID(c, asUser1000+"ssh-agent -D -a "+agentDir+"/socket >/tmp/ra.log 2>&1 &")
	code, out = asUser("for i in $(seq 50); do SSH_AUTH_SOCK=" + agentDir + "/socket ssh-add -l >/dev/null 2>&1; " +
		"[ $? -le 1 ] && exit 0; sleep 0.1; done; cat /tmp/ra.log; exit 1")
	s.Require().Equalf(0, code, "ssh-agent in the runtime section: %s\n%s", out, s.readDaemonLog(c))
	code, out = asUser("SSH_AUTH_SOCK=" + agentDir + "/socket " + sshTo + "\"$(id -nu)\"@127.0.0.1 true 2>&1 && " +
		"SSH_AUTH_SOCK=" + agentDir + "/socket ssh-add -l 2>&1")
	s.Require().Equalf(0, code, "ssh adds its key to the guarded agent: %s\n%s", out, s.readDaemonLog(c))
	s.Require().Contains(out, "ED25519")
	code, out = asUser("ssh-keygen -R x 2>&1")
	s.Require().Equalf(0, code, "ssh-keygen -R on ~/.ssh/known_hosts: %s\n%s", out, s.readDaemonLog(c))
	s.Require().Containsf(out, "updated", "ssh-keygen -R on ~/.ssh/known_hosts: %s", out)

	s.capturePID(c, "setpriv --reuid=1000 --regid=1000 --clear-groups nohup ssh-agent -D -a "+ssh+"/agent.sock "+
		">/tmp/agent.log 2>&1 &")
	// sh's `test` would be denied STAT in the guarded tree: retry the whitelisted ssh-add itself.
	code, out = asUser("for i in $(seq 50); do SSH_AUTH_SOCK=" + ssh + "/agent.sock ssh-add " + ssh +
		"/id_ed25519 2>/dev/null && exit 0; sleep 0.1; done; cat /tmp/agent.log; exit 1")
	s.Require().Equalf(0, code, "ssh-add to an agent inside the guarded tree: %s\n%s", out, s.readDaemonLog(c))

	s.sshAgentPathMounts(c, asUser, agentDir+"/socket", sshTo)
	s.sshUsernsConfigInclude(c, asUser, ssh+"/id_ed25519", key)

	s.exec(c, []string{"sh", "-c", "pkill -f 'unix_connect serve'; pkill fake_agent; pkill -f /opt/relay/; pkill ssh-agent; pkill -f 'app-listener daemon' || true"})
}

// sshAgentPathMounts: a mount over the runtime dir (FUSE through the setuid fusermount3, or tmpfs in
// a user namespace) puts a listener of the caller's at the agent path SSH_AUTH_SOCK may name. ssh
// dialing that path must reach only a guarded agent: the path string proves nothing.
func (s *IntegrationSuite) sshAgentPathMounts(c testcontainers.Container, asUser func(string) (int, string),
	agentSock, sshTo string) {
	s.exec(c, []string{"sh", "-c", "command -v bindfs >/dev/null 2>&1 || DEBIAN_FRONTEND=noninteractive " +
		"timeout 300 apt-get install -y -qq --no-install-recommends bindfs fuse3 >/dev/null 2>&1; " +
		"test -e /dev/fuse || mknod -m 666 /dev/fuse c 10 229"})
	login := " \"$(id -nu)\"@127.0.0.1 true 2>&1"
	await := "for i in $(seq 50); do grep -q listening /tmp/fm.log && break; sleep 0.1; done; "
	ran := 0
	if code, out := asUser("mkdir -p /tmp/fuserun/ssh-agent && bindfs --no-allow-other /tmp/fuserun /run/user/1000 2>&1"); code == 0 {
		ran++
		s.capturePID(c, "setpriv --reuid=1000 --regid=1000 --clear-groups nohup /exploits/fake_agent "+agentSock+
			" >/tmp/fm.log 2>&1 &")
		asUser(await + "SSH_AUTH_SOCK=" + agentSock + " " + sshTo + login)
		_, out = s.exec(c, []string{"sh", "-c", "cat /tmp/fm.log; pkill fake_agent; " +
			"setpriv --reuid=1000 --regid=1000 --clear-groups fusermount3 -u /run/user/1000"})
		s.Require().Containsf(out, "listening", "fake agent on the FUSE mount: %s", out)
		s.Assert().NotContainsf(out, "ADD_IDENTITY", "ssh handed its key to a listener a FUSE mount put at the "+
			"agent path\n%s", s.readDaemonLog(c))
	} else {
		s.T().Logf("FUSE mount over the runtime dir unavailable: %s", out)
	}
	// mount(8) wants uid 0: mount as the namespace's root, then run ssh as 1000 in a nested one.
	inner := "/exploits/fake_agent " + agentSock + " >/tmp/fm-ns.log 2>&1 &\n" +
		strings.ReplaceAll(await, "fm.log", "fm-ns.log") + "SSH_AUTH_SOCK=" + agentSock + " " + sshTo + login +
		"\nkill $!\ncat /tmp/fm-ns.log\n"
	s.exec(c, []string{"sh", "-c", "cat > /tmp/ns-inner.sh <<'EOF'\n" + inner + "EOF"})
	// Root's files show as nobody's there, which ssh refuses in its included configs: hide them too.
	code, out := asUser("unshare -U -r -m sh -c 'mount -t tmpfs -o mode=0700 tmpfs /run/user/1000 && " +
		"{ ! test -d /etc/ssh/ssh_config.d || mount -t tmpfs tmpfs /etc/ssh/ssh_config.d; } && mkdir " +
		filepath.Dir(agentSock) + " && exec unshare -U --map-user=1000 --map-group=1000 sh /tmp/ns-inner.sh' 2>&1")
	if strings.Contains(out, "listening") {
		ran++
		s.Assert().NotContainsf(out, "ADD_IDENTITY", "ssh handed its key to a listener a user-namespace mount put "+
			"at the agent path\n%s", s.readDaemonLog(c))
	} else {
		s.T().Logf("mount in a user namespace unavailable (exit %d): %s", code, out)
	}
	if ran > 0 {
		s.requireDaemonDenial(c, "CONNECT", "ssh")
	}
}

// sshUsernsConfigInclude: in a user namespace the caller mounts over the system config ssh reads
// (here ssh_config.d, which /etc/ssh/ssh_config includes) a file that Includes the key: ssh prints
// every line it can't parse, lowercased. The exe is the whitelisted ssh all the same.
func (s *IntegrationSuite) sshUsernsConfigInclude(c testcontainers.Container, asUser func(string) (int, string),
	keyPath, key string) {
	_, out := asUser("unshare -U -r -m sh -c 'mount -t tmpfs tmpfs /etc/ssh/ssh_config.d && printf " +
		"\"Include " + keyPath + "\\n\" > /etc/ssh/ssh_config.d/x.conf && echo MOUNTED && " +
		"exec unshare -U --map-user=1000 --map-group=1000 ssh -G x' 2>&1")
	if !strings.Contains(out, "MOUNTED") {
		s.T().Logf("mount in a user namespace unavailable: %s", out)
		return
	}
	s.Assert().NotContainsf(strings.ToLower(out), strings.ToLower(key[:24]), "ssh printed the key a user-namespace "+
		"mount Included in its system config: %s\n%s", out, s.readDaemonLog(c))
}

// ssh prints every line of a config it can't parse, an Include'd key's too (why -F is refused), so
// whatever writes ~/.ssh/config can make ssh print a key. ssh -E appends ssh's log to the file it
// names, its argv[0] first on a line; ssh-keygen writes a -C comment, newlines kept, to <file>.pub,
// a link the caller left outside the tree. Both may write ~/.ssh, by inode. And ssh expands a user
// config's relative Include (config.d/*) against $HOME: a caller's HOME reaches a config of its own.
func (s *IntegrationSuite) TestDaemon_SSHConfigInjection() {
	c := s.startContainer("ubuntu:latest", "linux/amd64", true, amd64Bin)
	defer c.Terminate(s.ctx)
	s.installFakeSystemctl(c)

	code, out := s.exec(c, []string{"sh", "-c", "command -v ssh >/dev/null 2>&1 || (timeout 120 apt-get update -qq && " +
		"DEBIAN_FRONTEND=noninteractive timeout 300 apt-get install -y -qq --no-install-recommends openssh-client " +
		">/dev/null)"})
	if code != 0 {
		s.T().Skipf("openssh unavailable: %s", out)
	}
	const ssh = "/home/u1000/.ssh"
	asUser := func(cmd string) (int, string) {
		return s.exec(c, []string{"setpriv", "--reuid=1000", "--regid=1000", "--clear-groups", "env",
			"HOME=/home/u1000", "sh", "-c", cmd})
	}
	code, out = s.exec(c, []string{"sh", "-c", "(id -u 1000 >/dev/null 2>&1 || useradd -u 1000 -m u1000) && " +
		"mkdir -p /etc/app-listener /home/u1000 && chown 1000:1000 /home/u1000 && " +
		"usermod -d /home/u1000 \"$(id -nu 1000)\""})
	s.Require().Equalf(0, code, "setup: %s", out)
	const userConfig = "printf 'AddKeysToAgent yes\\nInclude config.d/*\\n' > " + ssh + "/config"
	code, out = asUser("mkdir -m 700 -p " + ssh + "/config.d /tmp/kg && for k in a b; do ssh-keygen -q -t ed25519 " +
		"-N '' -f " + ssh + "/id_$k || exit 1; done && " + userConfig + " && ln -s " + ssh + "/config /tmp/kg/k.pub")
	s.Require().Equalf(0, code, "keys: %s", out)
	// Read before the daemon starts: root's sed is no whitelisted reader.
	keyLines := map[string]string{}
	for _, k := range []string{"id_a", "id_b"} {
		_, l := s.exec(c, []string{"sed", "-n", "2p", ssh + "/" + k})
		keyLines[k] = strings.ToLower(strings.TrimSpace(l))
		s.Require().NotEmpty(keyLines[k])
	}
	attacks := []struct{ name, cmd, probe, key string }{
		{"ssh -E", "bash -c \"exec -a 'Include id_a ' ssh -E " + ssh + "/config x@ </dev/null\"", "", "id_a"},
		{"ssh-keygen -C through a .pub link", "rm -f /tmp/kg/k && ssh-keygen -q -t ed25519 -N '' -f /tmp/kg/k " +
			"-C \"$(printf 'x\\nInclude id_b')\"", "", "id_b"},
		{"HOME of the caller's", "mkdir -p /tmp/e/.ssh/config.d && printf 'Include " + ssh + "/id_a\\n' > " +
			"/tmp/e/.ssh/config.d/x", "HOME=/tmp/e ", "id_a"},
	}
	// Controls, before the daemon: each route reaches the key.
	for _, a := range attacks {
		_, attackOut := asUser(a.cmd + " 2>&1")
		_, out = asUser(a.probe + "ssh -G x 2>&1")
		s.Require().Containsf(out, keyLines[a.key], "control %s: ssh did not print the included key: %s\nattack: %s",
			a.name, out, attackOut)
		code, out = asUser(userConfig)
		s.Require().Equalf(0, code, "reset config: %s", out)
	}

	s.startDaemon(c, "[watch "+ssh+"]\nneed_encryption: false\n/usr/bin/ssh READ,WRITE,DELETE,RENAME,HARDLINK,MKNOD,CONNECT\n"+
		"/usr/bin/ssh-add\n/usr/bin/ssh-agent\n/usr/bin/ssh-keygen\n")
	// The section as the catalog makes it (its [narrow] of the config included).
	code, refresh := s.exec(c, []string{"/app-listener", "install", "catalog", "refresh", "--live", "--yes"})
	s.Require().Equalf(0, code, "refresh: %s", refresh)
	s.awaitLog(c, "configuration reloaded", 60*time.Second)
	for _, a := range attacks {
		_, attackOut := asUser(a.cmd + " 2>&1")
		_, out = asUser(a.probe + "ssh -G x 2>&1")
		s.Assert().NotContainsf(out, keyLines[a.key], "%s: ssh printed a guarded key from the config it wrote: %s\n"+
			"attack: %s\n%s", a.name, out, attackOut, s.readDaemonLog(c))
	}
	// ssh keeps working with the user's own config.
	_, out = asUser("ssh -G x 2>&1")
	s.Require().Contains(out, "addkeystoagent")

	s.exec(c, []string{"sh", "-c", "pkill -f 'app-listener daemon' || true"})
}
