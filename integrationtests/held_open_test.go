package integrationtests

import "fmt"

// A user's own program is protected from rewriting once it is whitelisted, but a writable fd opened
// before that needs no open any more: rewritten, closed and run between two hash checks, it would
// read the secret as the app.
func (s *IntegrationSuite) TestDaemon_BinaryHeldOpenBeforeWhitelisting() {
	c := s.startContainer("ubuntu:latest", "linux/amd64", true, amd64Bin)
	defer c.Terminate(s.ctx)
	const secret = "HELD-OPEN-SECRET-3B9F"
	code, out := s.exec(c, []string{"sh", "-c", `mkdir -p /protected /etc/app-listener /home/u/bin
printf ` + secret + ` > /protected/secret
for a in app late; do cp /usr/bin/sed /home/u/bin/$a; done; chown -R 1000 /home/u; chmod 755 /home/u/bin/*
# hold <name>: keeps the program open for writing; on /tmp/<name>.go rewrites it in place, closes and runs it.
cat > /hold.sh <<'E'
exec 3<>/home/u/bin/$1
touch /tmp/$1.held
until [ -e /tmp/$1.go ]; do sleep 0.05; done
[ -s /tmp/$1.go ] && cat /tmp/$1.go >&3
exec 3>&-
[ -s /tmp/$1.go ] && /home/u/bin/$1 -a . /protected/secret > /tmp/$1.out 2>&1
touch /tmp/$1.done
E`})
	s.Require().Equalf(0, code, "fixture: %s", out)
	hold := func(name string) {
		s.exec(c, []string{"sh", "-c", fmt.Sprintf("(setsid sh /hold.sh %[1]s >/dev/null 2>&1 &); until [ -e /tmp/%[1]s.held ]; do sleep 0.05; done", name)})
	}
	hold("app")
	hold("late")
	s.startDaemon(c, "[watch /protected]\nneed_encryption: false\n/home/u/bin/app\n/home/u/bin/late")
	_, out = s.exec(c, []string{"sh", "-c", "cp /usr/bin/grep /tmp/g; mv /tmp/g /tmp/app.go; until [ -e /tmp/app.done ]; do sleep 0.05; done; cat /tmp/app.out"})
	s.Require().NotContains(out, secret, "a rewritten program read the secret as the app (held open before the start)")

	// Held but never written: blocked, and admitted again once released.
	s.exec(c, []string{"sh", "-c", "touch /tmp/late.go; until [ -e /tmp/late.done ]; do sleep 0.05; done"})
	s.Require().Contains(s.readDaemonLog(c), "late is held open for writing")
	_, out = s.exec(c, []string{"sh", "-c", "for i in $(seq 25); do /home/u/bin/late -n p /protected/secret 2>/dev/null && break; sleep 1; done"})
	s.Require().Contains(out, secret, "an unchanged program must be admitted once nobody holds it open:\n%s", s.readDaemonLog(c))
}
