package daemon

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/Virgula0/app-listener/internal/binledger"
	"github.com/Virgula0/app-listener/internal/daemonconfig"
	ebpf "github.com/Virgula0/app-listener/internal/infrastructure"
)

// A vault's list is all that tells what was taken out of it: only a run that compared it may replace or drop it.
func TestVaultListLifecycle(t *testing.T) {
	l, err := binledger.Open(filepath.Join(t.TempDir(), "binaries.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	vault := t.TempDir()
	cfg := &daemonconfig.Config{Resources: []daemonconfig.Resource{{Path: vault, NeedEncryption: true}, {Path: "/plain"}}}
	full, short := []ebpf.InodeGen{{Ino: 1, Gen: 1}, {Ino: 2, Gen: 1}}, []ebpf.InodeGen{{Ino: 1, Gen: 1}}
	var listErr error
	run := func(holds []ebpf.InodeGen) *leftStore {
		s := newLeftStore(l)
		s.vaultDir = os.Open
		s.listVault = func(*os.File) ([]ebpf.InodeGen, error) { return holds, listErr }
		s.outlives = func() bool { return true }
		return s
	}
	want := func(when string, files []ebpf.InodeGen) {
		t.Helper()
		got, ok, err := l.VaultFiles(vault)
		if err != nil || ok != (files != nil) || ok && !reflect.DeepEqual(got, files) {
			t.Fatalf("%s: got %v, %v, %v; want %v", when, got, ok, err, files)
		}
	}

	s := run(full)
	s.noteStarted(cfg)
	want("running", nil)
	listErr = errors.New("too deep")
	if err := s.beforeDetach([]string{vault}); err == nil {
		t.Error("a stop that can't list a vault must keep the guards")
	}
	s.outlives = func() bool { return false }
	if err := s.beforeDetach([]string{vault}); err != nil {
		t.Errorf("guards that end with the process anyway: %v", err)
	}
	if err := run(nil).listAfterCrash(cfg); err == nil {
		t.Error("a start that can't list a killed run's vault must be refused")
	}
	want("not listed", nil)
	listErr = nil
	s.beforeDetach([]string{vault})
	want("stopped", full)

	s = run(short) // one was taken out
	s.beforeDetach([]string{vault})
	want("a start that failed", full)
	s.listAfterCrash(cfg)
	want("a start killed before it finished", full)
	s.noteStarted(cfg)
	want("started", nil)

	run(short).listAfterCrash(cfg)
	want("a run that was killed", short)
}

func TestLockedGroupRoots(t *testing.T) {
	enc := func(path, root string, pending bool) daemonconfig.Resource {
		return daemonconfig.Resource{Path: path, EncryptionRoot: root, NeedEncryption: true, PathPending: pending}
	}
	cfg := &daemonconfig.Config{Resources: []daemonconfig.Resource{
		enc("/single", "", false), enc("/pending/a", "/pending", true), enc("/pending/b", "/pending", true),
		enc("/relocked/a", "/relocked", false), enc("/live/a", "/live", false), enc("/broken/a", "/broken", false), {Path: "/plain"},
	}}
	got := lockedGroupRoots(cfg, func(root string) (bool, error) {
		if root == "/broken" {
			return false, errors.New("no policy")
		}
		return root == "/live", nil
	})
	if want := []string{"/pending", "/relocked"}; !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}

func TestTakenOutSectionIsNoneAnyoneMayRead(t *testing.T) {
	cfg := &daemonconfig.Config{Resources: []daemonconfig.Resource{
		{Path: "/other"}, {Path: "/v/lib", EncryptionRoot: "/v", ReadOnly: true}, {Path: "/v/pub", EncryptionRoot: "/v", Readable: true},
		{Path: "/v/crash", EncryptionRoot: "/v", Scope: true}, {Path: "/v/keys", EncryptionRoot: "/v"},
	}}
	if got, err := takenOutSection(cfg, "/v"); err != nil || got != "/v/keys" {
		t.Errorf("got %q, %v; want /v/keys", got, err)
	}
	cfg.Resources = cfg.Resources[:4]
	if got, err := takenOutSection(cfg, "/v"); err == nil {
		t.Errorf("got %q; want an error: the vault must stay locked", got)
	}
}
