package guard

import (
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"

	ebpf "github.com/Virgula0/app-listener/internal/infrastructure"
)

func TestOpenForWriting(t *testing.T) {
	p := filepath.Join(t.TempDir(), "bin")
	if err := os.WriteFile(p, make([]byte, 4096), 0o755); err != nil {
		t.Fatal(err)
	}
	f, err := ebpf.OpenConfined(p)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	check := func(when string, want bool) {
		t.Helper()
		if got, err := openForWriting(f); err != nil || got != want {
			t.Fatalf("%s: got %v, %v", when, got, err)
		}
	}
	check("closed", false)
	w, err := os.OpenFile(p, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	check("writable fd", true)
	m, err := unix.Mmap(int(w.Fd()), 0, 4096, unix.PROT_WRITE, unix.MAP_SHARED)
	if err != nil {
		t.Fatal(err)
	}
	w.Close()
	check("writable mapping", true)
	if err := unix.Munmap(m); err != nil {
		t.Fatal(err)
	}
	check("released", false)
	r, err := os.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	check("reader", false)
}
