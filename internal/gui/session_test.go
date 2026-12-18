//go:build gui

package gui

import (
	"os"
	"path/filepath"
	"testing"
)

func TestReadOwnedFileRefusesSymlink(t *testing.T) {
	dir := t.TempDir()
	real := filepath.Join(dir, "cookie")
	if err := os.WriteFile(real, []byte("MIT-MAGIC"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, ".Xauthority")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	uid := uint32(os.Getuid())
	if _, ok := readOwnedFile(link, uid); ok {
		t.Error("a symlinked cookie file must be refused")
	}
	if data, ok := readOwnedFile(real, uid); !ok || string(data) != "MIT-MAGIC" {
		t.Errorf("the user's own cookie file must be read, got %q ok=%v", data, ok)
	}
	if _, ok := readOwnedFile(real, uid+1); ok {
		t.Error("a cookie file owned by another user must be refused")
	}
}
