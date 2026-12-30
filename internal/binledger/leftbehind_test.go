package binledger

import (
	"path/filepath"
	"reflect"
	"testing"

	ebpf "github.com/Virgula0/app-listener/internal/infrastructure"
)

func TestLeftBehindReplacesOnlyNamedPaths(t *testing.T) {
	l, err := Open(filepath.Join(t.TempDir(), "binaries.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	big := ebpf.InodeGen{Ino: 1<<63 | 7, Gen: 1<<31 | 5} // high bits: sqlite integers are signed
	for _, save := range []map[string][]ebpf.InodeGen{
		{"/a": {big, {Ino: 2, Gen: 1}}, "/b": {{Ino: 3, Gen: 1}}},
		{"/a": {big}},
		{"/c": nil},
	} {
		if err := l.SaveLeftBehind(save); err != nil {
			t.Fatal(err)
		}
	}
	got, err := l.LeftBehind()
	want := map[string][]ebpf.InodeGen{"/a": {big}, "/b": {{Ino: 3, Gen: 1}}}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, %v; want %v", got, err, want)
	}
}

func TestAddLeftBehindKeepsRows(t *testing.T) {
	l, err := Open(filepath.Join(t.TempDir(), "binaries.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	if err := l.SaveLeftBehind(map[string][]ebpf.InodeGen{"/v/keys": {{Ino: 1, Gen: 1}}, "/vault2": {{Ino: 9, Gen: 9}}}); err != nil {
		t.Fatal(err)
	}
	if err := l.AddLeftBehind("/v/keys/", []ebpf.InodeGen{{Ino: 2, Gen: 2}}); err != nil {
		t.Fatal(err)
	}
	want := []ebpf.InodeGen{{Ino: 1, Gen: 1}, {Ino: 2, Gen: 2}}
	if got, err := l.LeftBehindAt("/v/", true); err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("below /v: got %v, %v; want %v", got, err, want)
	}
	if got, err := l.LeftBehindAt("/v", false); err != nil || len(got) != 0 {
		t.Errorf("at /v alone: got %v, %v; want none", got, err)
	}
}

func TestVaultFiles(t *testing.T) {
	l, err := Open(filepath.Join(t.TempDir(), "binaries.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	if _, ok, err := l.VaultFiles("/v"); ok || err != nil {
		t.Fatalf("nothing saved: ok=%v, %v", ok, err)
	}
	want := []ebpf.InodeGen{{Ino: 1<<63 | 7, Gen: 1<<31 | 5}, {Ino: 2, Gen: 1}}
	for _, save := range [][]ebpf.InodeGen{{{Ino: 9, Gen: 9}}, want} {
		if err := l.SaveVaultFiles("/v/", save); err != nil {
			t.Fatal(err)
		}
	}
	if got, ok, err := l.VaultFiles("/v"); !ok || err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, %v, %v; want %v", got, ok, err, want)
	}
	// An empty vault's list is not a missing one.
	if err := l.SaveVaultFiles("/v", nil); err != nil {
		t.Fatal(err)
	}
	if got, ok, err := l.VaultFiles("/v"); !ok || err != nil || len(got) != 0 {
		t.Fatalf("an empty list: got %v, %v, %v", got, ok, err)
	}
	if _, err := l.db.Exec(`UPDATE vault_files SET files = x'00' WHERE root = '/v'`); err != nil {
		t.Fatal(err)
	}
	if _, _, err := l.VaultFiles("/v"); err == nil {
		t.Error("a malformed list must be an error, never an empty one")
	}
	if err := l.DropVaultFiles("/v"); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := l.VaultFiles("/v"); ok || err != nil {
		t.Errorf("dropped: ok=%v, %v", ok, err)
	}
}
