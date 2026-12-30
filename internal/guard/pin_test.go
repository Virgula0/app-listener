package guard

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPinPrefixShape(t *testing.T) {
	p := PinPrefix("/sys/fs/bpf/app-listener", "dl956onp5giy", "/home/angelo/.config/discord")
	// Flat: one path segment under base, ending with "-" so the guard appends
	// the hook name. No dots, no underscores, no extra nesting.
	rel := strings.TrimPrefix(p, "/sys/fs/bpf/app-listener/")
	if strings.Contains(rel, "/") {
		t.Errorf("pin prefix nests below base: %q", p)
	}
	if !strings.HasPrefix(rel, "al-") || !strings.HasSuffix(rel, "-") {
		t.Errorf("unexpected pin prefix shape: %q", rel)
	}
	for _, r := range rel {
		ok := (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-'
		if !ok {
			t.Errorf("pin prefix %q contains disallowed rune %q", rel, r)
		}
	}
}

func TestPinPrefixDistinctAndStable(t *testing.T) {
	a := PinPrefix("/b", "g", "/home/angelo/.ssh")
	if a != PinPrefix("/b", "g", "/home/angelo/.ssh") {
		t.Error("PinPrefix is not deterministic")
	}
	if a == PinPrefix("/b", "g", "/home/angelo/.gnupg") {
		t.Error("different resources share a pin prefix")
	}
	if PinPrefix("/b", "g1", "/x") == PinPrefix("/b", "g2", "/x") {
		t.Error("different generations share a pin prefix")
	}
	// Sanitize-collision paths must still differ (hash disambiguates).
	if PinPrefix("/b", "g", "/a/b") == PinPrefix("/b", "g", "/a_b") {
		t.Error("sanitize collision not disambiguated")
	}
}

func TestGenOfPinFile(t *testing.T) {
	cases := map[string]string{
		"al-dl956onp5giy-266d672f9abc-file-open": "dl956onp5giy", // hook underscores are normalised to dashes
		"al-g1-abcdef012345-path-rename":         "g1",
		"al-g2-abcdef012345-inode-removexattr":   "g2",
		"cilium_something":                       "",
		"al-onlytwo":                             "",
		"random":                                 "",
	}
	for name, want := range cases {
		if got := genOfPinFile(name); got != want {
			t.Errorf("genOfPinFile(%q) = %q, want %q", name, got, want)
		}
	}
}

func TestCleanupStalePins(t *testing.T) {
	base := t.TempDir()
	write := func(name string) {
		if err := os.WriteFile(filepath.Join(base, name), []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	// Two stale generations, one live, plus a foreign tool's pin.
	write("al-oldgenaa-111111111111-file_open")
	write("al-oldgenaa-111111111111-file_permission")
	write("al-oldgenbb-222222222222-path_unlink")
	write("al-livegen0-333333333333-file_open")
	write("cilium-tc-globals") // not ours: must survive
	if err := os.Mkdir(filepath.Join(base, "somedir"), 0o755); err != nil {
		t.Fatal(err)
	}

	live := map[string]bool{"livegen0": true}
	if !HasStalePins(base, live) {
		t.Error("HasStalePins: two killed runs left theirs")
	}
	n, err := CleanupStalePins(base, live)
	if err != nil {
		t.Fatalf("CleanupStalePins: %v", err)
	}
	if n != 3 {
		t.Errorf("removed %d, want 3", n)
	}
	if HasStalePins(base, live) {
		t.Error("HasStalePins: a live run's and a foreign pin are not stale")
	}
	for _, gone := range []string{"al-oldgenaa-111111111111-file_open", "al-oldgenbb-222222222222-path_unlink"} {
		if _, err := os.Stat(filepath.Join(base, gone)); !os.IsNotExist(err) {
			t.Errorf("%s should have been removed", gone)
		}
	}
	for _, kept := range []string{"al-livegen0-333333333333-file_open", "cilium-tc-globals"} {
		if _, err := os.Stat(filepath.Join(base, kept)); err != nil {
			t.Errorf("%s must be kept: %v", kept, err)
		}
	}
}

func TestCleanupStalePinsMissingBase(t *testing.T) {
	n, err := CleanupStalePins(filepath.Join(t.TempDir(), "nope"), nil)
	if err != nil || n != 0 {
		t.Errorf("missing base: got (%d, %v), want (0, nil)", n, err)
	}
}

func TestDirIsRootOwnedSafe(t *testing.T) {
	base := t.TempDir()

	// A directory the test process owns with 0700 is "root-owned safe" only
	// when the test runs as root; otherwise the uid check is what rejects it.
	// Either way a world-writable dir and a symlink must always be rejected.
	ok := filepath.Join(base, "ok")
	if err := os.Mkdir(ok, 0o700); err != nil {
		t.Fatal(err)
	}
	if os.Geteuid() == 0 {
		if err := dirIsRootOwnedSafe(ok); err != nil {
			t.Errorf("root-owned 0700 dir rejected: %v", err)
		}
	}

	ww := filepath.Join(base, "ww")
	if err := os.Mkdir(ww, 0o777); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(ww, 0o777); err != nil {
		t.Fatal(err)
	}
	if err := dirIsRootOwnedSafe(ww); err == nil {
		t.Error("world-writable dir must be rejected")
	}

	if err := os.Symlink(ok, filepath.Join(base, "lnk")); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	if err := dirIsRootOwnedSafe(filepath.Join(base, "lnk")); err == nil {
		t.Error("a symlink must be rejected as the pin base")
	}

	if err := dirIsRootOwnedSafe(filepath.Join(base, "missing")); err == nil {
		t.Error("a missing path must be rejected")
	}
}
