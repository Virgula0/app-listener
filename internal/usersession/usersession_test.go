package usersession

import (
	"net"
	"os"
	"os/user"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestOwnedByChecksTypeAndOwner(t *testing.T) {
	dir := t.TempDir()
	uid := uint32(os.Getuid())
	if !OwnedBy(dir, uid, os.ModeDir) {
		t.Error("own directory must pass")
	}
	if OwnedBy(dir, uid+1, os.ModeDir) {
		t.Error("another user's directory must fail")
	}
	if OwnedBy(dir, uid, os.ModeSocket) {
		t.Error("a directory is not a socket")
	}
}

func TestWaylandSocketNameMustNotTraverse(t *testing.T) {
	if WaylandSocketOK(t.TempDir(), "../wayland-1", uint32(os.Getuid())) {
		t.Error("a relative name with a slash must be refused")
	}
}

func TestStatusField(t *testing.T) {
	status := []byte("Name:\tzsh\nPPid:\t42\nUid:\t1000\t1000\t1000\t1000\n")
	if got := statusField(status, "Uid:"); got != "1000" {
		t.Errorf("Uid = %q", got)
	}
	if got := statusField(status, "PPid:"); got != "42" {
		t.Errorf("PPid = %q", got)
	}
}

func TestDisplayValue(t *testing.T) {
	for v, want := range map[string]bool{":1": true, ":0.0": true, "localhost:10.0": true, "": false, ":1;rm": false} {
		if got := DisplayRe.MatchString(v); got != want {
			t.Errorf("DisplayRe(%q) = %v, want %v", v, got, want)
		}
	}
}

func TestSessionEnvKeepsOnlyOwnedDisplays(t *testing.T) {
	// A unix socket path must stay under 108 bytes: t.TempDir() can be longer.
	runtime, err := os.MkdirTemp("", "us")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(runtime) })
	ln, err := net.Listen("unix", filepath.Join(runtime, "wayland-9"))
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	u, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	uid := uint32(os.Getuid())
	vars := map[string]string{
		"XDG_RUNTIME_DIR": runtime, "WAYLAND_DISPLAY": "wayland-9", "DISPLAY": ":1",
		"XAUTHORITY": "/home/x/.Xauthority",
	}
	s := sessionEnv(uid, u, func(k string) string { return vars[k] })
	if !s.wayland || !s.x11 || !slices.Contains(s.env, "WAYLAND_DISPLAY=wayland-9") {
		t.Fatalf("own session refused: %+v", s)
	}
	vars["WAYLAND_DISPLAY"], vars["DISPLAY"] = "wayland-1", ":1;rm"
	s = sessionEnv(uid, u, func(k string) string { return vars[k] })
	if s.wayland || s.x11 || slices.ContainsFunc(s.env, func(e string) bool { return strings.HasPrefix(e, "DISPLAY=") }) {
		t.Fatalf("a missing socket or a malformed DISPLAY was kept: %+v", s)
	}
	if s = sessionEnv(uid+1, u, func(k string) string { return vars[k] }); slices.ContainsFunc(s.env,
		func(e string) bool { return strings.HasPrefix(e, "XDG_RUNTIME_DIR=") }) {
		t.Fatalf("another user's runtime dir was kept: %+v", s)
	}
}
