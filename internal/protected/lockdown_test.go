package protected

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"
)

// fakeProc builds a /proc with one process per spec: its comm, exe and the links and maps given.
func fakeProc(t *testing.T, procs map[string]map[string]string) string {
	t.Helper()
	root := t.TempDir()
	for pid, files := range procs {
		dir := filepath.Join(root, pid)
		if err := os.MkdirAll(filepath.Join(dir, "fd"), 0o755); err != nil {
			t.Fatal(err)
		}
		for name, val := range files {
			var err error
			switch name {
			case "comm", "maps":
				err = os.WriteFile(filepath.Join(dir, name), []byte(val), 0o644)
			default: // exe, cwd, root, fd/<n>: symlinks
				err = os.Symlink(val, filepath.Join(dir, name))
			}
			if err != nil {
				t.Fatal(err)
			}
		}
	}
	return root
}

// A process holds a vault through an open fd (a deleted file too), its cwd or root, or a mapping;
// one whose files only share the vault's name prefix, or sit outside it, doesn't.
func TestFindHolders(t *testing.T) {
	const vault = "/home/u/.config/discord"
	proc := fakeProc(t, map[string]map[string]string{
		"100": {"comm": "Discord\n", "exe": "/home/u/.config/discord/app-1/Discord", "fd/3": vault + "/Cookies"},
		"101": {"comm": "sh\n", "exe": "/usr/bin/bash", "cwd": vault + "/Local Storage"},
		"102": {"comm": "chroot\n", "exe": "/usr/bin/x", "root": vault},
		"103": {"comm": "mapper\n", "exe": "/usr/bin/m",
			"maps": "7f00-7f01 r--p 00000000 fd:00 12 /usr/lib/libc.so.6\n" +
				"7f01-7f02 r--p 00000000 fd:00 13 " + vault + "/blob_storage/x (deleted)\n"},
		"104": {"comm": "deleted\n", "exe": "/usr/bin/d", "fd/7": vault + "/IndexedDB/y (deleted)"},
		"105": {"comm": "sibling\n", "exe": "/usr/bin/s", "fd/3": vault + "-canary/Cookies", "cwd": "/tmp"},
		"106": {"comm": "idle\n", "exe": "/usr/bin/i", "fd/0": "/dev/null"},
	})
	if err := os.WriteFile(filepath.Join(proc, "self"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	got := FindHolders(proc, vault)
	want := []Holder{
		{PID: 100, Comm: "Discord", Exe: "/home/u/.config/discord/app-1/Discord"},
		{PID: 101, Comm: "sh", Exe: "/usr/bin/bash"},
		{PID: 102, Comm: "chroot", Exe: "/usr/bin/x"},
		{PID: 103, Comm: "mapper", Exe: "/usr/bin/m"},
		{PID: 104, Comm: "deleted", Exe: "/usr/bin/d"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("FindHolders = %+v\nwant %+v", got, want)
	}
	if s := want[0].String(); s != "Discord (pid 100, /home/u/.config/discord/app-1/Discord)" {
		t.Errorf("String() = %q", s)
	}
}

// The status file round-trips, is root-only, and goes when the lockdown ends.
func TestLockdownStatusRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "lockdown")
	if st, err := ReadLockdownStatus(path); err != nil || st != nil {
		t.Fatalf("no file: %+v, %v; want nil, nil", st, err)
	}
	in := &LockdownStatus{Since: time.Unix(1700000000, 0).UTC(), Vaults: []BlockedVault{{
		Path: "/home/u/.config/discord", Holders: []Holder{{PID: 100, Comm: "Discord", Exe: "/x/Discord"}},
	}}}
	if err := WriteLockdownStatus(path, in); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v, %v; want 0600", fi.Mode(), err)
	}
	out, err := ReadLockdownStatus(path)
	if err != nil || !reflect.DeepEqual(out, in) {
		t.Fatalf("read %+v, %v; want %+v", out, err, in)
	}
	if err := WriteLockdownStatus(path, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Errorf("status left after the lockdown: %v", err)
	}
}
