package install

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"

	"github.com/Virgula0/app-listener/internal/daemonconfig"
	inst "github.com/Virgula0/app-listener/internal/install"
	"github.com/Virgula0/app-listener/internal/protected"
	"github.com/Virgula0/app-listener/internal/wizard"
)

type fakeDeleteVault struct {
	encrypted map[string]bool
	fail      map[string]bool
	// denied paths fail like a root a stopped daemon still guards.
	denied    map[string]bool
	unlocked  map[string]bool
	decrypted []string
}

func notGuarded(string) (bool, error) { return false, nil }

func (v *fakeDeleteVault) IsEncrypted(path string) (bool, error) {
	if v.denied[path] {
		return false, &os.PathError{Op: "open", Path: path, Err: syscall.EPERM}
	}
	return v.encrypted[path], nil
}
func (v *fakeDeleteVault) VerifyKey(string) error                { return nil }
func (v *fakeDeleteVault) FullyLocked(path string) (bool, error) { return !v.unlocked[path], nil }
func (v *fakeDeleteVault) DecryptWithProgress(path string, _ func(int64, int64)) error {
	if v.fail[path] {
		return errors.New("copy failed")
	}
	v.decrypted = append(v.decrypted, path)
	v.encrypted[path] = false
	return nil
}

type deleteUI struct {
	wizard.UI
	pick []int
}

func (u *deleteUI) MultiSelect(string, string, []wizard.Choice) ([]int, error) { return u.pick, nil }
func (u *deleteUI) Confirm(wizard.Question) (bool, error)                      { return true, nil }
func (u *deleteUI) ShowDiff(string, string) error                              { return nil }
func (u *deleteUI) Stage(string)                                               {}
func (u *deleteUI) Progress(run func(func(string, float64)) error) error {
	return run(func(string, float64) {})
}

// deleteFixture writes a daemon.conf guarding n fresh directories (need_encryption: false, so it
// parses without fscrypt) and returns its path and the directories.
func deleteFixture(t *testing.T, n int) (string, []string) {
	t.Helper()
	base := t.TempDir()
	var b strings.Builder
	dirs := make([]string, n)
	for i := range dirs {
		dirs[i] = filepath.Join(base, fmt.Sprintf("d%d", i))
		if err := os.Mkdir(dirs[i], 0o700); err != nil {
			t.Fatal(err)
		}
		fmt.Fprintf(&b, "[watch %q]\n\n\"/bin/sh\"\n\nneed_encryption: false\n\n", dirs[i])
	}
	conf := filepath.Join(base, "daemon.conf")
	if err := os.WriteFile(conf, []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	return conf, dirs
}

func keysOf(t *testing.T, conf string) []string {
	t.Helper()
	raw, err := os.ReadFile(conf)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, s := range inst.ListSections(string(raw)) {
		out = append(out, s.Key)
	}
	return out
}

func TestDeleteCatalogStopsAtFirstFailedDecryption(t *testing.T) {
	conf, dirs := deleteFixture(t, 4)
	vault := &fakeDeleteVault{encrypted: map[string]bool{dirs[0]: true, dirs[1]: true},
		fail: map[string]bool{dirs[1]: true}}
	defer wizard.Use(&deleteUI{pick: []int{0, 1, 2}})()

	plan, ok, err := collectDeletePlan(vault, conf, notGuarded)
	if err != nil || !ok {
		t.Fatalf("plan: ok=%v err=%v", ok, err)
	}
	if _, err := applyCatalogDelete(vault, plan); err == nil {
		t.Fatal("a failed decryption must be reported")
	}
	// d0 decrypted and d2 plain are removed; d1 failed, so it stays listed (and encrypted); d3 untouched.
	if got := keysOf(t, conf); !slices.Equal(got, []string{dirs[1], dirs[3]}) {
		t.Errorf("sections left = %v, want %v", got, []string{dirs[1], dirs[3]})
	}
	if !slices.Equal(vault.decrypted, []string{dirs[0]}) {
		t.Errorf("decrypted = %v", vault.decrypted)
	}
}

func TestDeleteCatalogRefusesChangedConfig(t *testing.T) {
	conf, dirs := deleteFixture(t, 2)
	vault := &fakeDeleteVault{encrypted: map[string]bool{dirs[0]: true}}
	defer wizard.Use(&deleteUI{pick: []int{0}})()

	plan, ok, err := collectDeletePlan(vault, conf, notGuarded)
	if err != nil || !ok {
		t.Fatalf("plan: ok=%v err=%v", ok, err)
	}
	if err := os.WriteFile(conf, []byte(plan.oldText+"\n# edited\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := applyCatalogDelete(vault, plan); err == nil || !strings.Contains(err.Error(), "changed") {
		t.Fatalf("got %v, want a compare-and-swap refusal", err)
	}
	if len(vault.decrypted) != 0 {
		t.Errorf("decrypted %v despite the refusal", vault.decrypted)
	}
}

func TestDeleteCatalogRefusesEmptyResult(t *testing.T) {
	conf, _ := deleteFixture(t, 2)
	defer wizard.Use(&deleteUI{pick: []int{0, 1}})()

	_, _, err := collectDeletePlan(&fakeDeleteVault{encrypted: map[string]bool{}}, conf, notGuarded)
	if err == nil || !strings.Contains(err.Error(), "uninstall") {
		t.Fatalf("got %v, want a refusal pointing at uninstall", err)
	}
}

func TestDecryptTargetsKeepsVaultsStillInUse(t *testing.T) {
	watch := func(p string) inst.ConfigSection {
		return inst.ConfigSection{Kind: inst.SectionWatch, Key: p, Paths: []string{p}}
	}
	prev := &daemonconfig.Config{Resources: []daemonconfig.Resource{
		{Path: "/v", NeedEncryption: true},
		{Path: "/v/inner", NeedEncryption: true},
		{Path: "/plain"},
		{Path: "/plain/vault", NeedEncryption: true},
		{Path: "/enc"},
		{Path: "/enc/sub", NeedEncryption: true},
		{Path: "/g/a", EncryptionRoot: "/g", NeedEncryption: true},
	}}
	next := &daemonconfig.Config{Resources: []daemonconfig.Resource{
		{Path: "/v/inner", NeedEncryption: true}, // lies in /v's vault
		{Path: "/plain"},                         // contains /plain/vault, but is no vault
	}}
	vault := &fakeDeleteVault{encrypted: map[string]bool{"/v": true, "/plain/vault": true, "/enc": true,
		"/enc/sub": true, "/g": true}}
	picked := []inst.ConfigSection{watch("/v"), watch("/plain/vault"), watch("/enc"), watch("/enc/sub"),
		{Kind: inst.SectionWatch, Key: "/g", Paths: []string{"/g", "/g/a"}}}

	picks, err := decryptTargets(vault, prev, next, picked)
	if err != nil {
		t.Fatal(err)
	}
	got := make([]string, len(picks))
	for i := range picks {
		got[i] = picks[i].root
	}
	// /enc/sub is inside the picked /enc: one decryption covers both.
	want := []string{"", "/plain/vault", "/enc", "", "/g"}
	if !slices.Equal(got, want) {
		t.Errorf("roots = %q, want %q", got, want)
	}
}

func TestDecryptTargetsSkipsRuntimeSections(t *testing.T) {
	const sock = "/run/user/1000/ssh-agent"
	prev := &daemonconfig.Config{Resources: []daemonconfig.Resource{{Path: sock, Runtime: true}}}
	vault := &fakeDeleteVault{denied: map[string]bool{sock: true}}
	picked := []inst.ConfigSection{{Kind: inst.SectionWatch, Key: sock, Paths: []string{sock}}}

	picks, err := decryptTargets(vault, prev, &daemonconfig.Config{}, picked)
	if err != nil {
		t.Fatal(err)
	}
	if len(picks) != 1 || picks[0].root != "" {
		t.Errorf("picks = %+v, want the runtime section with nothing to decrypt", picks)
	}
}

func TestVerifyEncryptionStateSkipsNoVaultRoots(t *testing.T) {
	const sock = "/run/user/1000/ssh-agent"
	anchor := daemonconfig.PortAnchor(22)
	cfg := &daemonconfig.Config{Resources: []daemonconfig.Resource{
		{Path: sock, Runtime: true},
		{Path: anchor, Port: 22},
		{Path: "/home/u/.gnupg"},
	}}
	vault := &fakeDeleteVault{denied: map[string]bool{sock: true, anchor: true}}

	if err := verifyEncryptionState(vault, cfg); err != nil {
		t.Fatalf("a guarded runtime or anchor root must not be probed: %v", err)
	}
	vault.denied["/home/u/.gnupg"] = true
	if err := verifyEncryptionState(vault, cfg); err == nil {
		t.Fatal("an unreadable tree root must still fail the check")
	}
}

// A crashed daemon's pinned guards refuse the decryption, and its section keeps the daemon from
// starting: it is commented out, and a later run (guards gone) decrypts it.
func TestDeleteCatalogTurnsOffWhatACrashedRunGuards(t *testing.T) {
	conf, dirs := deleteFixture(t, 3)
	vault := &fakeDeleteVault{encrypted: map[string]bool{dirs[0]: true, dirs[1]: true}}
	crashed := func(path string) (bool, error) { return path == dirs[0], nil }
	defer wizard.Use(&deleteUI{pick: []int{0}})()

	plan, ok, err := collectDeletePlan(vault, conf, crashed)
	if err != nil || !ok {
		t.Fatalf("plan: ok=%v err=%v", ok, err)
	}
	vault.unlocked = map[string]bool{dirs[0]: true}
	if _, applyErr := applyCatalogDelete(vault, plan); applyErr == nil || !slices.Equal(keysOf(t, conf), dirs) {
		t.Fatalf("got %v, want an unlocked vault kept in daemon.conf: the next start would drop its guard", applyErr)
	}
	vault.unlocked = nil
	next, err := applyCatalogDelete(vault, plan)
	if err != nil {
		t.Fatal(err)
	}
	if got := keysOf(t, conf); !slices.Equal(got, dirs[1:]) || len(vault.decrypted) != 0 {
		t.Fatalf("sections %v, decrypted %v; want only %s turned off and nothing decrypted", got, vault.decrypted, dirs[0])
	}
	if live := protected.LivePolicyPaths(next, nil); !slices.Contains(live, dirs[0]) {
		t.Fatalf("live policies %v miss %s: the orphan cleanup would delete its policy", live, dirs[0])
	}

	// The turned-off section comes after the two live ones.
	defer wizard.Use(&deleteUI{pick: []int{2}})()
	if plan, ok, err = collectDeletePlan(vault, conf, notGuarded); err != nil || !ok {
		t.Fatalf("second plan: ok=%v err=%v", ok, err)
	}
	if _, err := applyCatalogDelete(vault, plan); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(conf)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(vault.decrypted, dirs[:1]) || strings.Contains(string(raw), dirs[0]) {
		t.Errorf("decrypted %v, daemon.conf:\n%s\nwant %s decrypted and gone", vault.decrypted, raw, dirs[0])
	}
}
