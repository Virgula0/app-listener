package systemd

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestOOMDropIn_WrittenOnceAndRemoved(t *testing.T) {
	old := OOMDropInFile
	t.Cleanup(func() { OOMDropInFile = old })
	if want := filepath.Join(SystemdDir, DaemonServiceName+".service.d"); filepath.Dir(old) != want {
		t.Errorf("drop-in in %s, want %s", filepath.Dir(old), want)
	}
	OOMDropInFile = filepath.Join(t.TempDir(), "x.service.d", "app-listener.conf")
	for range 2 {
		if err := WriteOOMDropIn(); err != nil {
			t.Fatal(err)
		}
	}
	b, err := os.ReadFile(OOMDropInFile)
	if err != nil || !strings.Contains(string(b), "\n[Service]\nOOMPolicy=continue\n") {
		t.Fatalf("%q, %v", b, err)
	}
	for _, want := range []bool{true, false} {
		if removed, err := RemoveOOMDropIn(); err != nil || removed != want {
			t.Errorf("removed = %v, %v; want %v", removed, err, want)
		}
	}
	if _, err := os.Lstat(filepath.Dir(OOMDropInFile)); !os.IsNotExist(err) {
		t.Errorf("the empty drop-in directory was left: %v", err)
	}
}
