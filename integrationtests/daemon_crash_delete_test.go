package integrationtests

import (
	"strconv"
	"time"

	"github.com/testcontainers/testcontainers-go"
)

// wizardStep is one prompt of a terminal wizard: the keys sent once its text is on screen.
type wizardStep struct{ prompt, keys string }

// driveWizard runs cmd on a terminal, answers steps in order and returns the terminal's output.
func (s *IntegrationSuite) driveWizard(c testcontainers.Container, cmd string, steps ...wizardStep) string {
	// The sleep holds the FIFO's write end: without it the wizard reads EOF after the first keys.
	code, out := s.exec(c, []string{"sh", "-c", "rm -f /tmp/keys /tmp/tty.log /tmp/tty.done; mkfifo /tmp/keys; " +
		"(sleep 300 > /tmp/keys & TERM=xterm script -qefc 'stty cols 200 rows 60; " + cmd + "' /tmp/tty.log < /tmp/keys > /dev/null 2>&1; " +
		"echo rc=$? > /tmp/tty.done; kill $!) > /dev/null 2>&1 &"})
	s.Require().Equalf(0, code, "starting %s: %s", cmd, out)
	for _, st := range steps {
		screen, ok := s.awaitOut(c, "cat /tmp/tty.log", st.prompt, 30*time.Second)
		s.Require().Truef(ok, "%s: no prompt %q in:\n%s", cmd, st.prompt, screen)
		time.Sleep(300 * time.Millisecond) // the form reads keys once drawn
		s.exec(c, []string{"sh", "-c", "printf '" + st.keys + "' > /tmp/keys"})
	}
	_, ok := s.awaitOut(c, "cat /tmp/tty.done", "rc=", 60*time.Second)
	_, screen := s.exec(c, []string{"cat", "/tmp/tty.log"})
	s.Require().Truef(ok, "%s did not end:\n%s", cmd, screen)
	return screen
}

// A SIGKILLed daemon's pinned guards keep refusing the decryption. `install catalog delete` turns the
// section off instead, touching neither guard nor vault; the daemon then starts without it, and after
// a clean stop the same command decrypts it.
func (s *IntegrationSuite) TestDaemon_CatalogDeleteAfterCrash() {
	c := s.startContainer("ubuntu:latest", "linux/amd64", true, amd64Bin)
	defer c.Terminate(s.ctx)
	s.copyFscryptHarness(c)
	const mnt, marker = "/mnt/fscrypt-crash", "CRASH-DELETE-SECRET-7B1C"
	s.setupFscryptDirFilesystem(c, mnt) // skips the test if unsupported here
	defer s.exec(c, []string{"sh", "-c", "umount " + mnt + " 2>/dev/null; losetup -D 2>/dev/null; true"})
	const vault, secret, conf = mnt + "/vault", mnt + "/vault/secret", "/etc/app-listener/daemon.conf"
	code, out := s.exec(c, []string{"sh", "-c", "mkdir -p " + vault + " /other /etc/app-listener && printf '" + marker + "' > " + secret +
		" && head -c 32 /dev/zero > /etc/app-listener/fscrypt.key && chmod 600 /etc/app-listener/fscrypt.key"})
	s.Require().Equalf(0, code, "setup: %s", out)
	s.harnessMigrate(c, vault)
	s.startDaemon(c, "[watch "+vault+"]\nneed_encryption: true\n/usr/bin/perl\n\n[watch /other]\nneed_encryption: false\n/usr/bin/grep\n")
	holder := s.capturePID(c, `perl -e 'open(F, "<", "`+secret+`") or die; sleep 600' > /dev/null 2>&1 &`)
	time.Sleep(time.Second)
	s.sigDaemon(c, "KILL")
	s.Require().True(s.awaitDaemonDead(c, daemonShutdownTimeout), "daemon did not die after SIGKILL")
	s.runLockdown(c)

	// As the desktop window: not the binary those guards know.
	code, out = s.exec(c, []string{"sh", "-c", "cp /app-listener /other-build && /other-build install catalog delete 2>&1"})
	s.Require().NotEqual(0, code)
	s.Require().Containsf(out, "from a terminal", "another build must be told which binary to run: %s", out)

	const cmd = "/app-listener install catalog delete"
	// The holder's open file keeps the secret readable by path although the lockdown removed the key.
	screen := s.driveWizard(c, cmd, wizardStep{"Guarded resources", ` \r`})
	_, text := s.exec(c, []string{"cat", conf})
	s.Require().Containsf(screen, "is still unlocked", "a busy vault must not be turned off")
	s.Require().NotContains(text, "turned-off", "daemon.conf must be unchanged")
	s.exec(c, []string{"kill", strconv.Itoa(holder)})
	s.runLockdown(c)

	screen = s.driveWizard(c, cmd, wizardStep{"Guarded resources", ` \r`}, wizardStep{"Turn off 1 section", "y"},
		wizardStep{"Esc / Enter: continue", "q"}, wizardStep{"Overwrite " + conf, "y"})
	_, text = s.exec(c, []string{"cat", conf})
	s.Require().Containsf(text, "# [watch "+vault+"]", "the section must be commented out:\n%s", screen)
	s.Require().Contains(text, "\n[watch /other]", "the other section must stay")
	code, out = s.exec(c, []string{"sh", "-c", "mv " + vault + " " + vault + ".x 2>&1"})
	s.Require().NotEqualf(0, code, "the killed daemon's guard must still hold the vault: %s", out)

	s.launchDaemon(c)
	s.awaitDaemonUp(c, "[watch /other]")
	s.sigDaemon(c, "TERM")
	s.Require().True(s.awaitDaemonDead(c, daemonShutdownTimeout), "daemon did not exit after SIGTERM")
	s.Require().True(s.harnessIsEncrypted(c, vault), "the turned-off vault must still be encrypted")

	screen = s.driveWizard(c, cmd, wizardStep{"turned off, still encrypted", `j \r`}, wizardStep{"Stop protecting 1 section", "y"},
		wizardStep{"Esc / Enter: continue", "q"}, wizardStep{"Overwrite " + conf, "y"})
	_, out = s.exec(c, []string{"cat", secret})
	s.Require().Equalf(marker, out, "the vault must be decrypted:\n%s", screen)
	_, text = s.exec(c, []string{"cat", conf})
	s.Require().NotContains(text, vault, "the turned-off section must be gone")
}
