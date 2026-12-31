// Package fscrypt file-vault tests. One test file per production source file (see migrate_test.go):
// EVERY filevault.go test lives here (crypto primitives, in-place unlock/lock cycle, Vault-method
// dispatch). No variant files like *_inplace_test.go; append new cases below.
package fscrypt

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

////////////////////////////////////////////////////////////////////////////
// Shared helpers
////////////////////////////////////////////////////////////////////////////

// withMasterKey overrides the readMasterKey seam (MasterKeyFile is a real
// const pointing at /etc/app-listener/fscrypt.key — not writable/readable in
// a test) for the duration of the test and restores it after.
func withMasterKey(t *testing.T) []byte {
	t.Helper()
	key := bytes.Repeat([]byte{0x5A}, FscryptKeySize)
	withMasterKeyBytes(t, key)
	return key
}

// withMasterKeyBytes is withMasterKey but with a caller-chosen key.
func withMasterKeyBytes(t *testing.T, key []byte) {
	t.Helper()
	orig := readMasterKey
	readMasterKey = func() ([]byte, error) {
		return append([]byte(nil), key...), nil
	}
	t.Cleanup(func() { readMasterKey = orig })
}

// inode returns path's inode number — the load-bearing observable for the
// in-place tests below.
func inode(t *testing.T, path string) uint64 {
	t.Helper()
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatalf("lstat %s: %v", path, err)
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		t.Fatal("Stat_t unavailable on this platform")
	}
	return st.Ino
}

func mustSubkey(t *testing.T, master []byte) []byte {
	t.Helper()
	k, err := deriveFileVaultSubkey(master)
	if err != nil {
		t.Fatalf("deriveFileVaultSubkey: %v", err)
	}
	if len(k) != 32 {
		t.Fatalf("subkey length = %d, want 32", len(k))
	}
	return k
}

////////////////////////////////////////////////////////////////////////////
// Crypto primitives: subkey derivation, seal/open, tamper rejection
////////////////////////////////////////////////////////////////////////////

func TestDeriveFileVaultSubkeyDeterministicAndSeparated(t *testing.T) {
	masterA := bytes.Repeat([]byte{0xAA}, FscryptKeySize)
	masterB := bytes.Repeat([]byte{0xBB}, FscryptKeySize)

	k1 := mustSubkey(t, masterA)
	k2 := mustSubkey(t, masterA)
	if !bytes.Equal(k1, k2) {
		t.Error("subkey derivation is not deterministic for the same master key")
	}

	k3 := mustSubkey(t, masterB)
	if bytes.Equal(k1, k3) {
		t.Error("different master keys produced the same subkey")
	}

	// Domain separation: the subkey must never equal the raw master key
	// bytes it was derived from (the whole point of not reusing the fscrypt
	// key directly for a second, unrelated cipher construction).
	if bytes.Equal(k1, masterA) {
		t.Error("subkey must not equal the raw master key")
	}
}

func TestSealOpenFileVaultRoundTrip(t *testing.T) {
	subkey := mustSubkey(t, bytes.Repeat([]byte{0x42}, FscryptKeySize))
	plaintext := []byte("AutoLoginUser=someone\nRememberPassword=1\n")

	record, err := sealFileVault(subkey, plaintext)
	if err != nil {
		t.Fatalf("sealFileVault: %v", err)
	}
	if len(record) <= len(plaintext) {
		t.Fatalf("record (%d bytes) should carry header+tag overhead over plaintext (%d bytes)", len(record), len(plaintext))
	}

	got, err := openFileVault(subkey, record)
	if err != nil {
		t.Fatalf("openFileVault: %v", err)
	}
	if !bytes.Equal(got, plaintext) {
		t.Errorf("round trip mismatch: got %q, want %q", got, plaintext)
	}
}

func TestSealFileVaultNoncesNeverRepeat(t *testing.T) {
	subkey := mustSubkey(t, bytes.Repeat([]byte{0x07}, FscryptKeySize))
	plaintext := []byte("same plaintext every time")

	seen := map[string]bool{}
	for i := range 200 {
		record, err := sealFileVault(subkey, plaintext)
		if err != nil {
			t.Fatalf("sealFileVault: %v", err)
		}
		nonce := string(record[len(fileVaultMagic)+1 : len(fileVaultMagic)+1+fileVaultNonceSize])
		if seen[nonce] {
			t.Fatalf("nonce reuse detected on iteration %d — catastrophic for GCM", i)
		}
		seen[nonce] = true
	}
}

func TestOpenFileVaultRejectsTampering(t *testing.T) {
	subkey := mustSubkey(t, bytes.Repeat([]byte{0x11}, FscryptKeySize))
	otherSubkey := mustSubkey(t, bytes.Repeat([]byte{0x99}, FscryptKeySize))
	record, err := sealFileVault(subkey, []byte("top secret"))
	if err != nil {
		t.Fatalf("sealFileVault: %v", err)
	}

	cases := map[string][]byte{
		"flipped ciphertext byte": func() []byte {
			r := append([]byte(nil), record...)
			r[len(r)-1] ^= 0xFF
			return r
		}(),
		"wrong subkey": record, // opened below with otherSubkey
		"truncated":    record[:len(record)-1],
		"empty":        nil,
		"too short":    record[:3],
		"bad magic":    append([]byte("XXXX"), record[4:]...),
		"bad version":  append(append([]byte(fileVaultMagic), 0xFF), record[5:]...),
	}
	for name, r := range cases {
		key := subkey
		if name == "wrong subkey" {
			key = otherSubkey
		}
		if _, err := openFileVault(key, r); err == nil {
			t.Errorf("%s: openFileVault should have failed", name)
		}
	}
}

func TestIsFileVaultRecordShape(t *testing.T) {
	subkey := mustSubkey(t, bytes.Repeat([]byte{0x22}, FscryptKeySize))
	record, err := sealFileVault(subkey, []byte("x"))
	if err != nil {
		t.Fatalf("sealFileVault: %v", err)
	}
	if !looksLikeFileVaultRecord(record) {
		t.Error("a genuine sealed record must look like one")
	}
	if looksLikeFileVaultRecord([]byte("plain old file content")) {
		t.Error("ordinary plaintext must not look like a vault record")
	}
	if looksLikeFileVaultRecord(nil) {
		t.Error("empty content must not look like a vault record")
	}
}

////////////////////////////////////////////////////////////////////////////
// Recurring in-place unlock/lock (unlockFileInPlace/lockFileInPlace)
////////////////////////////////////////////////////////////////////////////

// TestUnlockLockFileInPlaceRoundTrip: lock then unlock restores the original
// bytes, and the plaintext is never visible in the locked content — this
// one just proves the crypto+I/O round trip is correct (the inode-preserving
// property is the next test's job).
func TestUnlockLockFileInPlaceRoundTrip(t *testing.T) {
	withMasterKey(t)
	v := New()
	path := filepath.Join(t.TempDir(), "registry.vdf")
	original := []byte("AutoLoginUser=steamuser\n")
	if err := os.WriteFile(path, original, 0o600); err != nil {
		t.Fatal(err)
	}

	if err := v.Lock(path, false); err != nil {
		t.Fatalf("lockFileInPlace: %v", err)
	}
	locked, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !looksLikeFileVaultRecord(locked) {
		t.Fatalf("file does not look encrypted after lock: %q", locked)
	}
	if bytes.Contains(locked, original) {
		t.Error("plaintext is still visible in the locked file")
	}

	if err := v.Unlock(path); err != nil {
		t.Fatalf("unlockFileInPlace: %v", err)
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, original) {
		t.Errorf("unlock did not restore the original content: got %q, want %q", got, original)
	}
}

// The load-bearing regression test for the whole design: guard_inodes is keyed by (dev,ino) and
// populated once, before this runs. If a change swaps in-place transform for a rename-based one the
// inode WILL change and this catches it: that would reopen the TOCTOU window (a renamed-in inode is
// unrecognized by the guard until the next populate/sweep, and the LSM hooks default to allow what
// they don't recognize).
func TestUnlockLockFileInPlacePreservesInode(t *testing.T) {
	withMasterKey(t)
	v := New()
	path := filepath.Join(t.TempDir(), "localconfig.vdf")
	if err := os.WriteFile(path, []byte("token=abc123"), 0o600); err != nil {
		t.Fatal(err)
	}

	before := inode(t, path)

	if err := v.Lock(path, false); err != nil {
		t.Fatalf("lockFileInPlace: %v", err)
	}
	if got := inode(t, path); got != before {
		t.Fatalf("inode changed across lockFileInPlace: %d -> %d", before, got)
	}

	if err := v.Unlock(path); err != nil {
		t.Fatalf("unlockFileInPlace: %v", err)
	}
	if got := inode(t, path); got != before {
		t.Fatalf("inode changed across unlockFileInPlace: %d -> %d", before, got)
	}
}

// TestLockUnlockFileInPlaceIdempotent: locking an already-locked file (and
// unlocking an already-plaintext one) is a no-op, matching the directory
// Vault.Unlock/Lock "already provisioned"/"already locked" contract.
func TestLockUnlockFileInPlaceIdempotent(t *testing.T) {
	withMasterKey(t)
	v := New()
	path := filepath.Join(t.TempDir(), "config.vdf")
	if err := os.WriteFile(path, []byte("plain"), 0o600); err != nil {
		t.Fatal(err)
	}

	if err := v.Unlock(path); err != nil {
		t.Fatalf("unlock on already-plaintext file should no-op, got: %v", err)
	}
	if got, _ := os.ReadFile(path); string(got) != "plain" {
		t.Errorf("no-op unlock must not touch content: %q", got)
	}

	if err := v.Lock(path, false); err != nil {
		t.Fatalf("lockFileInPlace: %v", err)
	}
	locked, _ := os.ReadFile(path)
	if err := v.Lock(path, false); err != nil {
		t.Fatalf("lock on already-locked file should no-op, got: %v", err)
	}
	again, _ := os.ReadFile(path)
	if !bytes.Equal(locked, again) {
		t.Error("no-op lock must not re-encrypt (would rotate the nonce for nothing)")
	}
}

// TestUnlockFileInPlaceWrongKeyFails: a different master key must not be
// able to unlock the file — fail closed, never fall back to treating it as
// plaintext.
func TestUnlockFileInPlaceWrongKeyFails(t *testing.T) {
	withMasterKey(t)
	v := New()
	path := filepath.Join(t.TempDir(), "id.json")
	original := []byte(`{"secret":"key"}`)
	if err := os.WriteFile(path, original, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := v.Lock(path, false); err != nil {
		t.Fatal(err)
	}

	// Swap in a different master key.
	withMasterKeyBytes(t, bytes.Repeat([]byte{0x01}, FscryptKeySize))

	if err := v.Unlock(path); err == nil {
		t.Fatal("unlock with the wrong master key must fail")
	}
	// The file must be left exactly as it was (still valid ciphertext) — a
	// failed unlock is not license to touch the content.
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !looksLikeFileVaultRecord(got) {
		t.Error("file must remain valid ciphertext after a failed unlock attempt")
	}
}

// TestUnlockFileInPlaceRecoversFromInterruptedTransform simulates a crash
// between staging the recovery sidecar and completing the in-place write:
// the next call must restore the pre-crash content and clean up, rather
// than leaving the file (or the sidecar) behind.
func TestUnlockFileInPlaceRecoversFromInterruptedTransform(t *testing.T) {
	withMasterKey(t)
	v := New()
	path := filepath.Join(t.TempDir(), "localconfig.vdf")
	original := []byte("pre-crash content")
	if err := os.WriteFile(path, original, 0o600); err != nil {
		t.Fatal(err)
	}
	before := inode(t, path)

	// Simulate the crash: a recovery sidecar exists (staged before the
	// interrupted write) and the live file was left half-written (garbage).
	if err := stageRecovery(path, original); err != nil {
		t.Fatalf("stageRecovery: %v", err)
	}
	if err := transformFileInPlace(path, []byte("garbage-mid-write")); err != nil {
		t.Fatalf("transformFileInPlace: %v", err)
	}

	// The next unlock call (whatever the caller intended) must self-heal
	// before doing anything else.
	if err := v.Unlock(path); err != nil {
		t.Fatalf("unlockFileInPlace after simulated crash: %v", err)
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, original) {
		t.Errorf("recovery did not restore the pre-crash content: got %q, want %q", got, original)
	}
	sidecarInfo, err := os.Lstat(fileVaultRecoverPath(path))
	if err != nil {
		t.Fatalf("recovery sidecar must still exist (emptied in place, never removed): %v", err)
	}
	if sidecarInfo.Size() != 0 {
		t.Error("recovery sidecar must be emptied once healed")
	}
	if got := inode(t, path); got != before {
		t.Errorf("recovery must not change the live path's inode: %d -> %d", before, got)
	}
}

// An interrupted lock left the plaintext in the sidecar only: the next lock seals that, not what was half written.
func TestLockRecoversFromInterruptedLock(t *testing.T) {
	for _, original := range []string{"pre-crash content", ""} {
		withMasterKey(t)
		v := New()
		path := filepath.Join(t.TempDir(), "token")
		if err := os.WriteFile(path, []byte("garbage-mid-write"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := stageRecovery(path, []byte(original)); err != nil {
			t.Fatal(err)
		}
		if err := v.Lock(path, false); err != nil {
			t.Fatal(err)
		}
		if sealed, err := isFileVaultCiphertext(path); err != nil || !sealed {
			t.Fatalf("after the lock: sealed %v, %v", sealed, err)
		}
		if err := v.Unlock(path); err != nil {
			t.Fatal(err)
		}
		if got, err := os.ReadFile(path); err != nil || string(got) != original {
			t.Errorf("got %q, %v; want %q", got, err, original)
		}
	}
}

// `daemon lockdown` locks with no guard on: a copy of the vault planted as its sidecar must not be decrypted into it.
func TestLockNeverWritesRecoveredPlaintext(t *testing.T) {
	key := withMasterKey(t)
	v := New()
	path := filepath.Join(t.TempDir(), "token")
	const secret = "the vault's secret"
	if err := os.WriteFile(path, []byte(secret), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := v.Lock(path, false); err != nil {
		t.Fatal(err)
	}
	record, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(fileVaultRecoverPath(path), record, 0o600); err != nil {
		t.Fatal(err)
	}
	readMasterKey = func() ([]byte, error) { // every seal comes after the recovery: what is on disk by then?
		if now, err := os.ReadFile(path); err != nil || bytes.Contains(now, []byte(secret)) {
			t.Errorf("the file held %q, %v while it was locked", now, err)
		}
		return bytes.Clone(key), nil
	}
	if err := v.Lock(path, false); err != nil {
		t.Fatal(err)
	}
	if sealed, err := isFileVaultCiphertext(path); err != nil || !sealed {
		t.Errorf("after the lock: sealed %v, %v", sealed, err)
	}
}

// Whoever owns a directory above a file vault can put a copy at its path: only the file held approved is unsealed.
func TestUnlockHeldUnsealsOnlyTheJudgedFile(t *testing.T) {
	withMasterKey(t)
	v := New()
	dir := t.TempDir()
	path, moved, spare := filepath.Join(dir, "app", "token"), filepath.Join(dir, "moved"), filepath.Join(dir, "spare")
	const secret = "the vault's secret"
	if err := os.Mkdir(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(secret), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := v.Lock(path, false); err != nil {
		t.Fatal(err)
	}
	record, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	refused := errors.New("not the guarded file")
	if err := v.UnlockHeld(path, fakeRootGuard{holds: func(*os.File) error { return refused }}); !errors.Is(err, refused) {
		t.Fatalf("UnlockHeld = %v, want the check's error", err)
	}
	if got, err := os.ReadFile(path); err != nil || !bytes.Equal(got, record) {
		t.Errorf("a refused file was changed (%v)", err)
	}
	if v.unlockedAt(path) != nil {
		t.Error("a refused file must not be recorded as this vault")
	}

	if err := os.WriteFile(spare, record, 0o600); err != nil {
		t.Fatal(err)
	}
	judged := false
	err = v.UnlockHeld(path, fakeRootGuard{holds: func(*os.File) error {
		if judged {
			return nil
		}
		judged = true
		return errors.Join(os.Rename(path, moved), os.Rename(spare, path)) // right after it was judged
	}})
	if err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(path); err != nil || !bytes.Equal(got, record) {
		t.Errorf("the copy put at the path was unsealed: %q, %v", got, err)
	}
	if got, err := os.ReadFile(moved); err != nil || string(got) != secret {
		t.Errorf("the judged file: %q, %v; want it unsealed", got, err)
	}
}

// fakeRootGuard stands in for the guard on a file vault: holds judges the file, nil takes any.
type fakeRootGuard struct{ holds func(*os.File) error }

func (g fakeRootGuard) HoldsRoot(f *os.File) error {
	if g.holds == nil {
		return nil
	}
	return g.holds(f)
}

func (fakeRootGuard) WithSelfVaultAccess(fn func() error) error { return fn() }

func (fakeRootGuard) ReplaceRoot(replace func() error) error { return replace() }

// A page fault runs no LSM hook: a mapping of the sealed file older than its guard must not show what is unsealed.
func TestUnlockHeldNeverUnsealsAMappedInode(t *testing.T) {
	withMasterKey(t)
	const secret = "the vault's secret"
	for _, interrupted := range []bool{false, true} {
		v := New()
		dir := t.TempDir()
		path := filepath.Join(dir, "token")
		if err := os.WriteFile(path, []byte(secret), 0o640); err != nil {
			t.Fatal(err)
		}
		hasXattr := unix.Setxattr(path, "user.kept", []byte("yes"), 0) == nil
		if err := v.Lock(path, false); err != nil {
			t.Fatal(err)
		}
		if interrupted { // an unlock that got as far as this left the plaintext in the sidecar only
			if err := stageRecovery(path, []byte(secret)); err != nil {
				t.Fatal(err)
			}
		}
		f, err := os.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		mapped, err := unix.Mmap(int(f.Fd()), 0, len(secret), unix.PROT_READ, unix.MAP_SHARED)
		f.Close()
		if err != nil {
			t.Fatal(err)
		}
		before := inode(t, path)

		if err := v.UnlockHeld(path, fakeRootGuard{}); err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(mapped, []byte(secret)) {
			t.Error("the plaintext shows in the mapping")
		}
		if got, err := os.ReadFile(path); err != nil || string(got) != secret {
			t.Errorf("the vault holds %q, %v; want it unsealed", got, err)
		}
		if inode(t, path) == before {
			t.Error("the mapped inode is still the vault's")
		}
		if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0o640 {
			t.Errorf("mode %v, %v; want it kept", info.Mode(), err)
		}
		kept := make([]byte, 3)
		if _, err := unix.Getxattr(path, "user.kept", kept); hasXattr && (err != nil || string(kept) != "yes") {
			t.Errorf("xattr %q, %v; want it kept", kept, err)
		}
		if left, err := filepath.Glob(filepath.Join(dir, ".token*")); err != nil || len(left) != 0 {
			t.Errorf("left beside the vault: %v, %v", left, err)
		}
		if err := unix.Munmap(mapped); err != nil {
			t.Fatal(err)
		}

		if err := v.Lock(path, false); err != nil {
			t.Fatal(err)
		}
		var fs unix.Statfs_t
		if err := unix.Statfs(path, &fs); err != nil || !slices.Contains(leaseFilesystems, fs.Type) {
			continue
		}
		before = inode(t, path)
		if err := v.UnlockHeld(path, fakeRootGuard{}); err != nil {
			t.Fatal(err)
		}
		if inode(t, path) != before {
			t.Error("a file nobody has open must be unsealed in place")
		}
	}
}

// Regression: the recovery sidecar must never be created via temp-file + rename once it exists (a
// single-file watch root's guard denies create/rename/delete beside it; fileVaultRecoverSuffix),
// and must hold a sealed record, never raw plaintext, so a leftover sidecar is never a second
// unguarded plaintext copy.
func TestStageRecoverySealsContentAndStaysInPlace(t *testing.T) {
	withMasterKey(t)
	path := filepath.Join(t.TempDir(), "registry.vdf")
	plaintext := []byte("plaintext that must never hit disk raw")
	if err := os.WriteFile(path, plaintext, 0o600); err != nil {
		t.Fatal(err)
	}

	if err := EnsureRecoverySidecarPlaceholder(path); err != nil {
		t.Fatalf("EnsureRecoverySidecarPlaceholder: %v", err)
	}
	sidecar := fileVaultRecoverPath(path)
	before := inode(t, sidecar)

	if err := stageRecovery(path, plaintext); err != nil {
		t.Fatalf("stageRecovery: %v", err)
	}
	if got := inode(t, sidecar); got != before {
		t.Errorf("stageRecovery changed the sidecar's inode (must rewrite in place): %d -> %d", before, got)
	}
	raw, err := os.ReadFile(sidecar)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, plaintext) {
		t.Error("recovery sidecar must never contain the raw plaintext")
	}
	if !looksLikeFileVaultRecord(raw) {
		t.Error("recovery sidecar must hold a sealed file-vault record")
	}

	if err := clearRecovery(path); err != nil {
		t.Fatalf("clearRecovery: %v", err)
	}
	if got := inode(t, sidecar); got != before {
		t.Errorf("clearRecovery changed the sidecar's inode (must empty in place, never unlink): %d -> %d", before, got)
	}
	cleared, err := os.ReadFile(sidecar)
	if err != nil {
		t.Fatal(err)
	}
	if len(cleared) != 0 {
		t.Errorf("clearRecovery must leave the sidecar empty, got %d bytes", len(cleared))
	}
}

// Whoever owns the vault's directory can exchange the sidecar for a link between any two calls: what a link leads to
// must never be written, whatever the lock or unlock answers.
func TestSidecarSwappedForALinkIsNeverFollowed(t *testing.T) {
	withMasterKey(t)
	v := New()
	dir := t.TempDir()
	path, victim, link := filepath.Join(dir, "token"), filepath.Join(dir, "victim"), filepath.Join(dir, "link")
	const content = "root's own file"
	for _, f := range []string{path, victim} {
		if err := os.WriteFile(f, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(victim, link); err != nil {
		t.Fatal(err)
	}
	if err := EnsureRecoverySidecarPlaceholder(path); err != nil {
		t.Fatal(err)
	}

	stop, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		for {
			select {
			case <-stop:
				return
			default:
				_ = unix.Renameat2(unix.AT_FDCWD, link, unix.AT_FDCWD, fileVaultRecoverPath(path), unix.RENAME_EXCHANGE)
			}
		}
	}()
	defer func() { close(stop); <-done }()
	for i := range 300 {
		_ = v.Lock(path, false)
		_ = v.Unlock(path)
		if got, err := os.ReadFile(victim); err != nil || string(got) != content {
			t.Fatalf("round %d: the link's target was written: %q, %v", i, got, err)
		}
	}
}

// Nor any other file its name was given to: a second name of one, or a fifo, which an open would wait on.
func TestSidecarOfAnotherKindIsRefused(t *testing.T) {
	withMasterKey(t)
	for name, plant := range map[string]func(victim, sidecar string) error{
		"symlink":   os.Symlink,
		"hard link": os.Link,
		"fifo":      func(_, sidecar string) error { return unix.Mkfifo(sidecar, 0o600) },
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			path, victim := filepath.Join(dir, "token"), filepath.Join(dir, "victim")
			for _, f := range []string{path, victim} {
				if err := os.WriteFile(f, nil, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if err := plant(victim, fileVaultRecoverPath(path)); err != nil {
				t.Fatal(err)
			}
			refused := make(chan error, 1)
			go func() { refused <- New().Lock(path, false) }()
			select {
			case err := <-refused:
				if err == nil {
					t.Error("the lock used it as its sidecar")
				}
			case <-time.After(30 * time.Second):
				t.Fatal("the lock waits on it")
			}
			if got, err := os.ReadFile(victim); err != nil || len(got) != 0 {
				t.Errorf("the other file was written: %q, %v", got, err)
			}
		})
	}
}

// TestEnsureRecoverySidecarPlaceholder covers its three outcomes: created
// for a regular file, left untouched if it already exists, and skipped
// entirely for a directory (which never takes the file-vault path).
func TestEnsureRecoverySidecarPlaceholder(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "registry.vdf")
	if err := os.WriteFile(path, []byte("content"), 0o600); err != nil {
		t.Fatal(err)
	}

	if err := EnsureRecoverySidecarPlaceholder(path); err != nil {
		t.Fatalf("create: %v", err)
	}
	sidecar := fileVaultRecoverPath(path)
	info, err := os.Stat(sidecar)
	if err != nil {
		t.Fatalf("sidecar was not created: %v", err)
	}
	if info.Size() != 0 {
		t.Errorf("freshly created sidecar must be empty, got %d bytes", info.Size())
	}
	before := inode(t, sidecar)

	if err := EnsureRecoverySidecarPlaceholder(path); err != nil {
		t.Fatalf("second call: %v", err)
	}
	if got := inode(t, sidecar); got != before {
		t.Errorf("an existing sidecar must be left untouched: inode %d -> %d", before, got)
	}

	if err := EnsureRecoverySidecarPlaceholder(dir); err != nil {
		t.Fatalf("directory target must be a no-op, got: %v", err)
	}
	if _, err := os.Stat(fileVaultRecoverPath(dir)); !os.IsNotExist(err) {
		t.Error("a directory target must never get a recovery sidecar")
	}
}

// Vault method dispatch: IsEncrypted/IsProvisioned/VerifyKey/Unlock/Lock route a regular-file
// target to the file vault instead of the kernel-fscrypt directory path (which errors on a file
// with no kernel policy).

func TestIsEncryptedDispatchesToFileVaultForRegularFiles(t *testing.T) {
	withMasterKey(t)
	v := New()
	path := filepath.Join(t.TempDir(), "config.vdf")
	if err := os.WriteFile(path, []byte("plain content"), 0o600); err != nil {
		t.Fatal(err)
	}

	encrypted, err := v.IsEncrypted(path)
	if err != nil {
		t.Fatalf("IsEncrypted on plaintext file: %v", err)
	}
	if encrypted {
		t.Error("a plain file must not report as encrypted")
	}

	if err := v.Lock(path, false); err != nil {
		t.Fatal(err)
	}
	encrypted, err = v.IsEncrypted(path)
	if err != nil {
		t.Fatalf("IsEncrypted on locked file: %v", err)
	}
	if !encrypted {
		t.Error("a file-vault-locked file must report as encrypted")
	}
}

func TestIsProvisionedForFile(t *testing.T) {
	withMasterKey(t)
	v := New()
	path := filepath.Join(t.TempDir(), "registry.vdf")
	if err := os.WriteFile(path, []byte("plain"), 0o600); err != nil {
		t.Fatal(err)
	}

	provisioned, err := v.IsProvisioned(path)
	if err != nil {
		t.Fatalf("IsProvisioned on plaintext file: %v", err)
	}
	if !provisioned {
		t.Error("a plaintext file is, by definition, currently readable/provisioned")
	}

	if err := v.Lock(path, false); err != nil {
		t.Fatal(err)
	}
	provisioned, err = v.IsProvisioned(path)
	if err != nil {
		t.Fatalf("IsProvisioned on locked file: %v", err)
	}
	if provisioned {
		t.Error("a locked (ciphertext) file must report as not provisioned")
	}
}

func TestVerifyKeyForFile(t *testing.T) {
	withMasterKey(t)
	v := New()
	path := filepath.Join(t.TempDir(), "localconfig.vdf")
	if err := os.WriteFile(path, []byte("plain"), 0o600); err != nil {
		t.Fatal(err)
	}

	if err := v.VerifyKey(path); err != nil {
		t.Errorf("VerifyKey on an unencrypted file should be a no-op, got: %v", err)
	}

	if err := v.Lock(path, false); err != nil {
		t.Fatal(err)
	}
	if err := v.VerifyKey(path); err != nil {
		t.Errorf("VerifyKey with the correct master key should succeed, got: %v", err)
	}

	withMasterKeyBytes(t, make([]byte, FscryptKeySize)) // wrong key
	if err := v.VerifyKey(path); err == nil {
		t.Error("VerifyKey with the wrong master key must fail")
	}
}

func TestVaultUnlockLockDispatchForRegularFile(t *testing.T) {
	withMasterKey(t)
	v := New()
	path := filepath.Join(t.TempDir(), "id.json")
	original := []byte(`{"secret":"key"}`)
	if err := os.WriteFile(path, original, 0o600); err != nil {
		t.Fatal(err)
	}
	before := inode(t, path)

	if err := v.Lock(path, false); err != nil {
		t.Fatalf("Vault.Lock on a regular file: %v", err)
	}
	locked, _ := os.ReadFile(path)
	if !looksLikeFileVaultRecord(locked) {
		t.Fatal("Vault.Lock did not route to the file vault")
	}

	if err := v.Unlock(path); err != nil {
		t.Fatalf("Vault.Unlock on a regular file: %v", err)
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(original) {
		t.Errorf("round trip via Vault.Unlock/Lock mismatch: got %q, want %q", got, original)
	}
	if after := inode(t, path); after != before {
		t.Errorf("Vault.Unlock/Lock changed the inode: %d -> %d", before, after)
	}
}
