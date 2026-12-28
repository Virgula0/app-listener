package integrationtests

import "strings"

// A key is (device, inode), and an unmount gives the device to the next filesystem mounted. The app and
// the attacker's program sit at the same inode number of two images attached to the same loop device.
// Not root's files: those are re-admitted at a root-placed path whatever their content.
func (s *IntegrationSuite) TestDaemon_UnmountedBinaryIsNotAnothersIdentity() {
	c := s.startContainer("ubuntu:latest", "linux/amd64", true, amd64Bin)
	defer c.Terminate(s.ctx)
	const secret = "UNMOUNT-SECRET-7D2E"
	attach := s.loopAttach("/tmp/$1.img")
	code, out := s.exec(c, []string{"sh", "-c", `set -e
mkdir -p /protected /etc/app-listener /opt/vol /media/evil
printf ` + secret + ` > /protected/secret
for i in app evil; do
	truncate -s 32M /tmp/$i.img; mkfs.ext4 -q /tmp/$i.img
done
cat > /mnt.sh <<'E'
set -e
LOOP=` + attach + `
mount "$LOOP" "$2"
E
cat > /umnt.sh <<'E'
umount "$1" && ` + s.loopDetach() + `
E
sh /mnt.sh app /opt/vol; cp /usr/bin/sed /opt/vol/app; chown -R 1000 /opt/vol; stat -c %d:%i /opt/vol/app > /tmp/id.app; sh /umnt.sh /opt/vol
sh /mnt.sh evil /opt/vol; cp /usr/bin/grep /opt/vol/app; chown -R 1000 /opt/vol; stat -c %d:%i /opt/vol/app > /tmp/id.evil; sh /umnt.sh /opt/vol
cmp /tmp/id.app /tmp/id.evil
sh /mnt.sh app /opt/vol`})
	s.Require().Equalf(0, code, "fixture: %s", out)
	s.startDaemon(c, "[watch /protected]\nneed_encryption: false\n/opt/vol/app")

	_, out = s.exec(c, []string{"sh", "-c", "/opt/vol/app -n p /protected/secret 2>&1"})
	s.Require().Contains(out, secret, "control: the app reads its secret")

	code, out = s.exec(c, []string{"sh", "-c", "sh /umnt.sh /opt/vol && sh /mnt.sh evil /media/evil && stat -c %d:%i /media/evil/app | cmp - /tmp/id.app"})
	s.Require().Equalf(0, code, "fixture: the other program must get the app's device and inode: %s", out)
	_, out = s.exec(c, []string{"sh", "-c", "/media/evil/app -a . /protected/secret 2>&1"})
	s.Require().NotContains(out, secret, "a program on a new filesystem passed for the unmounted app")

	code, out = s.exec(c, []string{"sh", "-c", "sh /umnt.sh /media/evil && sh /mnt.sh app /opt/vol"})
	s.Require().Equalf(0, code, "fixture: %s", out)
	_, out = s.exec(c, []string{"sh", "-c", "for i in $(seq 45); do /opt/vol/app -n p /protected/secret 2>/dev/null && break; sleep 1; done; echo; echo tries=$i"})
	s.Require().Contains(out, secret, "the app must work again once its filesystem is mounted again: %s", out)
	s.T().Log(strings.TrimSpace(out))

	code, out = s.exec(c, []string{"sh", "-c", "sh /umnt.sh /opt/vol && sh /mnt.sh evil /opt/vol"})
	s.Require().Equalf(0, code, "fixture: %s", out)
	_, out = s.exec(c, []string{"sh", "-c", "for i in $(seq 8); do /opt/vol/app -a . /protected/secret 2>/dev/null; sleep 1; done"})
	s.Require().NotContains(out, secret, "another program mounted at the app's own path was admitted")
}

// A guarded tmpfs takes its files with it: the next one to get its device must not find them guarded.
func (s *IntegrationSuite) TestDaemon_UnmountedTmpfsLeavesNoGuard() {
	c := s.startContainer("ubuntu:latest", "linux/amd64", true, amd64Bin)
	defer c.Terminate(s.ctx)
	const fill = `mount -t tmpfs t "$1" && mkdir "$1/d" && echo plain > "$1/d/f" && stat -c %d:%i "$1/d/f"`
	code, out := s.exec(c, []string{"sh", "-c", "mkdir -p /etc/app-listener /run/a /run/b; cat > /fill.sh <<'E'\n" + fill + "\nE\nsh /fill.sh /run/a > /tmp/id"})
	s.Require().Equalf(0, code, "fixture: %s", out)
	s.startDaemon(c, "[watch /run/a]\nneed_encryption: false\n/usr/bin/head")
	_, out = s.exec(c, []string{"sh", "-c", "cat /run/a/d/f 2>&1"})
	s.Require().NotContains(out, "plain", "control: the tmpfs is guarded")

	// Filesystems the host mounts meanwhile can take the number: try until this one gets it.
	_, out = s.exec(c, []string{"sh", "-c", `umount /run/a || exit 1
for i in $(seq 60); do
	mkdir -p /run/b/$i; mount -t tmpfs t /run/b/$i
	[ "$(stat -c %d /run/b/$i)" = "$(cut -d: -f1 /tmp/id)" ] || continue
	echo SAME; umount /run/b/$i; sh /fill.sh /run/b/$i 2>&1; cat /run/b/$i/d/f 2>&1; break
done`})
	s.Require().Contains(out, "SAME", "fixture: no new tmpfs got the old one's device: %s", out)
	s.Require().Contains(out, "plain", "a file of an unrelated tmpfs is refused: %s", out)
}
