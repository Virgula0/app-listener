package install

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// fakeProc is a /proc with one app-listener daemon whose exe links to exe.
func fakeProc(t *testing.T, exe string) string {
	t.Helper()
	root := t.TempDir()
	pid := filepath.Join(root, "4242")
	if err := os.Mkdir(pid, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pid, "cmdline"), []byte("/usr/local/sbin/app-listener\x00daemon\x00--headless\x00"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(exe, filepath.Join(pid, "exe")); err != nil {
		t.Fatal(err)
	}
	return root
}

func TestRequireDaemonExe(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if err := requireDaemonExe(fakeProc(t, self)); err != nil {
		t.Errorf("same exe refused: %v", err)
	}
	other := filepath.Join(t.TempDir(), "app-listener")
	if err := os.WriteFile(other, []byte("another build"), 0o700); err != nil {
		t.Fatal(err)
	}
	err = requireDaemonExe(fakeProc(t, other))
	if err == nil || !strings.Contains(err.Error(), "running daemon's binary") {
		t.Errorf("another exe: got %v", err)
	}
	if err := requireDaemonExe(t.TempDir()); err != nil {
		t.Errorf("no daemon process: %v", err)
	}
}
