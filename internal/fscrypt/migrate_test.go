// Package fscrypt migration tests. One test file per production source file: EVERY migrate.go test
// lives here (directory, single-file, rollback). No variant files like *_file_test.go; append new
// cases below.
package fscrypt

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// ------------------------------------------------------------------
// Directory migration
// ------------------------------------------------------------------

// TestEncryptRefusesExistingBackup is the safety-critical contract: when a
// previous migration left a backup behind, Encrypt must fail fatally
// BEFORE touching anything, so an older backup is never overwritten.
func TestEncryptRefusesExistingBackup(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "vault")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	backup := dir + BackupSuffix
	if err := os.MkdirAll(backup, 0o700); err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(backup, "precious")
	if err := os.WriteFile(marker, []byte("do not touch"), 0o600); err != nil {
		t.Fatal(err)
	}

	vault := &Vault{}
	err := vault.Encrypt(dir)
	if err == nil {
		t.Fatal("expected fatal error for existing backup")
	}
	if !strings.Contains(err.Error(), "already exists") {
		t.Errorf("error does not explain the conflict: %v", err)
	}

	// The directory must be untouched.
	if _, err := os.Stat(dir); err != nil {
		t.Errorf("original directory was modified: %v", err)
	}
	if data, err := os.ReadFile(marker); err != nil || string(data) != "do not touch" {
		t.Errorf("older backup was modified: %v %q", err, data)
	}
}

// TestVerifyKeyOnPlainDirectory fails without side effects: the path is not
// encrypted, so there is no policy to verify against.
func TestVerifyKeyOnPlainDirectory(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "plain")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := (&Vault{}).VerifyKey(dir); err == nil {
		t.Fatal("expected error verifying a non-encrypted directory")
	}
}

// TestStripImmutableFlagsSkipsDanglingSymlink is the firefox regression:
// profiles contain a `lock` symlink pointing to a remote-debugging address
// that does not exist when the browser is closed. Opening it with
// O_RDONLY used to fail with ENOENT and abort the migration; the walk must
// skip symlinks and still reach the regular files.
func TestStripImmutableFlagsSkipsDanglingSymlink(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "profile")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "prefs.js"), []byte("// nothing"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("192.168.1.91:+15894", filepath.Join(dir, "lock")); err != nil {
		t.Fatal(err)
	}

	if err := stripImmutableFlags(dir); err != nil {
		t.Fatalf("stripImmutableFlags must tolerate a dangling symlink, got: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "prefs.js")); err != nil {
		t.Errorf("regular file was lost during the walk: %v", err)
	}
}

// TestStripImmutableFlagsDoesNotHangOnFIFO is the "orphaned installer process"
// regression: ~/.gnupg and some browser profiles contain named pipes. The walk
// used to open every entry O_RDONLY, and open(FIFO, O_RDONLY) blocks forever
// when there is no writer — wedging `app-listener install`. The walk must skip
// non-regular, non-directory entries (and open the rest O_NONBLOCK).
func TestStripImmutableFlagsDoesNotHangOnFIFO(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "regular"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(filepath.Join(dir, "S.gpg-agent"), 0o600); err != nil {
		t.Skipf("mkfifo unavailable here: %v", err)
	}

	done := make(chan error, 1)
	go func() { done <- stripImmutableFlags(dir) }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("stripImmutableFlags must tolerate a FIFO, got: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("stripImmutableFlags hung on a writerless FIFO (open O_RDONLY blocked)")
	}
}

// TestRestoreBackupMovesBackup covers the interrupted-migration case: the
// encrypted directory never existed (or was already removed), so restoring
// only moves the backup back into place.
func TestRestoreBackupMovesBackup(t *testing.T) {
	base := t.TempDir()
	path := filepath.Join(base, "vault")
	backup := path + BackupSuffix
	if err := os.MkdirAll(backup, 0o700); err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(backup, "precious")
	if err := os.WriteFile(marker, []byte("original content"), 0o600); err != nil {
		t.Fatal(err)
	}

	if err := (&Vault{}).RestoreBackup(path); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(backup); !os.IsNotExist(err) {
		t.Errorf("backup still exists after restore: %v", err)
	}
	data, err := os.ReadFile(filepath.Join(path, "precious"))
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != "original content" {
		t.Errorf("restored content = %q", data)
	}
}

// TestRestoreBackupRefusesNonEncrypted is the safety contract: when the
// target exists but is NOT encrypted, RestoreBackup must refuse instead of
// deleting whatever the user has there now.
func TestRestoreBackupRefusesNonEncrypted(t *testing.T) {
	base := t.TempDir()
	path := filepath.Join(base, "vault")
	if err := os.MkdirAll(path, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(path, "new-data"), []byte("created later"), 0o600); err != nil {
		t.Fatal(err)
	}
	backup := path + BackupSuffix
	if err := os.MkdirAll(backup, 0o700); err != nil {
		t.Fatal(err)
	}

	err := (&Vault{}).RestoreBackup(path)
	if err == nil {
		t.Fatal("expected refusal for a non-encrypted target")
	}
	if !strings.Contains(err.Error(), "not encrypted") {
		t.Errorf("error does not explain the refusal: %v", err)
	}
	if _, err := os.Stat(filepath.Join(path, "new-data")); err != nil {
		t.Errorf("non-encrypted directory was touched: %v", err)
	}
	if _, err := os.Lstat(backup); err != nil {
		t.Errorf("backup was touched: %v", err)
	}
}

// TestRestoreBackupMissingBackup fails without side effects when no backup
// exists.
func TestRestoreBackupMissingBackup(t *testing.T) {
	path := filepath.Join(t.TempDir(), "vault")
	if err := (&Vault{}).RestoreBackup(path); err == nil {
		t.Fatal("expected error for missing backup")
	}
}

// TestDecryptRefusesExistingTempDir is the safety-critical contract of the
// permanent decryption: when a previous decryption left its temporary
// plaintext directory behind, Decrypt must fail fatally BEFORE touching
// anything, so a half-finished copy is never overwritten or silently
// discarded.
func TestDecryptRefusesExistingTempDir(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "vault")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	tmp := dir + DecryptSuffix
	if err := os.MkdirAll(tmp, 0o700); err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(tmp, "partial")
	if err := os.WriteFile(marker, []byte("do not touch"), 0o600); err != nil {
		t.Fatal(err)
	}

	err := (&Vault{}).Decrypt(dir)
	if err == nil {
		t.Fatal("expected fatal error for existing temporary directory")
	}
	if !strings.Contains(err.Error(), "already exists") {
		t.Errorf("error does not explain the conflict: %v", err)
	}

	// The encrypted directory must be untouched.
	if _, err := os.Stat(dir); err != nil {
		t.Errorf("original directory was modified: %v", err)
	}
	if data, err := os.ReadFile(marker); err != nil || string(data) != "do not touch" {
		t.Errorf("older temporary copy was modified: %v %q", err, data)
	}
}

// TestDecryptRefusesPlainDirectory fails without side effects: the path
// carries no fscrypt policy, so there is nothing to decrypt.
func TestDecryptRefusesPlainDirectory(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "plain")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(dir, "data")
	if err := os.WriteFile(marker, []byte("content"), 0o600); err != nil {
		t.Fatal(err)
	}

	err := (&Vault{}).Decrypt(dir)
	if err == nil {
		t.Fatal("expected error decrypting a non-encrypted directory")
	}
	if !strings.Contains(err.Error(), "not encrypted") {
		t.Errorf("error does not explain the refusal: %v", err)
	}
	if _, err := os.Stat(marker); err != nil {
		t.Errorf("plain directory was touched: %v", err)
	}
	if _, err := os.Lstat(dir + DecryptSuffix); !os.IsNotExist(err) {
		t.Errorf("no temporary directory may be created: %v", err)
	}
}

// TestDecryptMissingPath fails fast with a stat error and leaves nothing
// behind.
func TestDecryptMissingPath(t *testing.T) {
	path := filepath.Join(t.TempDir(), "missing")
	if err := (&Vault{}).Decrypt(path); err == nil {
		t.Fatal("expected error for missing path")
	}
	if _, err := os.Lstat(path + DecryptSuffix); !os.IsNotExist(err) {
		t.Errorf("no temporary directory may be created: %v", err)
	}
}

// Migration on a filesystem without fscrypt support (t.TempDir is usually tmpfs): the policy
// application is expected to fail and the original directory must be restored with all contents (no
// backup-only staging state). If the filesystem does support fscrypt (and privileges allow) the
// migration may succeed and the test skips.
func TestEncryptRollbackOnUnsupportedFilesystem(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "vault")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	inner := filepath.Join(dir, "nested")
	if err := os.MkdirAll(inner, 0o750); err != nil {
		t.Fatal(err)
	}
	secret := filepath.Join(inner, "secret.key")
	if err := os.WriteFile(secret, []byte("rollback-me"), 0o600); err != nil {
		t.Fatal(err)
	}

	err := (&Vault{}).Encrypt(dir)
	if err == nil {
		t.Skip("filesystem supports fscrypt: migration succeeded, rollback not exercised")
	}

	backup := dir + BackupSuffix
	if _, statErr := os.Stat(backup); statErr == nil {
		t.Fatalf("backup %s left behind after failed migration (error: %v)", backup, err)
	}
	data, readErr := os.ReadFile(secret)
	if readErr != nil {
		t.Fatalf("original content lost after failed migration: %v (error: %v)", readErr, err)
	}
	if string(data) != "rollback-me" {
		t.Errorf("original content corrupted: %q", data)
	}
}

// ------------------------------------------------------------------
// Single-file migration
// ------------------------------------------------------------------

// TestEncryptFileRefusesExistingBackup is the same safety-critical contract
// as the directory variant: an older backup must never be overwritten.
func TestEncryptFileRefusesExistingBackup(t *testing.T) {
	base := t.TempDir()
	path := filepath.Join(base, "secret.env")
	if err := os.WriteFile(path, []byte("KEY=value"), 0o600); err != nil {
		t.Fatal(err)
	}
	backup := path + BackupSuffix
	if err := os.WriteFile(backup, []byte("older backup"), 0o600); err != nil {
		t.Fatal(err)
	}

	err := (&Vault{}).Encrypt(path)
	if err == nil {
		t.Fatal("expected fatal error for existing backup")
	}
	if !strings.Contains(err.Error(), "already exists") {
		t.Errorf("error does not explain the conflict: %v", err)
	}
	data, readErr := os.ReadFile(path)
	if readErr != nil || string(data) != "KEY=value" {
		t.Errorf("original was modified: %v %q", readErr, data)
	}
}

// TestEncryptFileRefusesSymlink: following a link could silently migrate an
// unrelated target and breaks the rename-based swap.
func TestEncryptFileRefusesSymlink(t *testing.T) {
	base := t.TempDir()
	target := filepath.Join(base, "real")
	if err := os.WriteFile(target, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(base, "link")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}

	err := (&Vault{}).Encrypt(link)
	if err == nil || !strings.Contains(err.Error(), "symbolic link") {
		t.Fatalf("err = %v, want symbolic-link refusal", err)
	}
}

// TestEncryptFileRefusesHardlink: migrating one alias must never implicitly
// affect another path to the same inode.
func TestEncryptFileRefusesHardlink(t *testing.T) {
	base := t.TempDir()
	a := filepath.Join(base, "a")
	if err := os.WriteFile(a, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	b := filepath.Join(base, "b")
	if err := os.Link(a, b); err != nil {
		t.Skipf("hardlinks unavailable here: %v", err)
	}

	for _, p := range []string{a, b} {
		err := (&Vault{}).Encrypt(p)
		if err == nil || !strings.Contains(err.Error(), "hard links") {
			t.Fatalf("Encrypt(%s) err = %v, want hard-link refusal", p, err)
		}
	}
}

// TestEncryptFileRefusesSpecialFile covers FIFOs; sockets and devices are
// refused by the same classification.
func TestEncryptFileRefusesSpecialFile(t *testing.T) {
	fifo := filepath.Join(t.TempDir(), "pipe")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Skipf("mkfifo unavailable here: %v", err)
	}

	err := (&Vault{}).Encrypt(fifo)
	if err == nil || !strings.Contains(err.Error(), "regular files") {
		t.Fatalf("err = %v, want special-file refusal", err)
	}
}

// Single-file counterpart of the directory rollback test. Single-file encryption no longer uses the
// kernel ioctl (the kernel never supported it for a standalone file; filevault.go), so there's no
// "unsupported filesystem" escape hatch: with a valid master key Encrypt must succeed on any
// filesystem, tmpfs included. The backup-first, temp-cleanup rollback contract is covered by
// TestFileMigrationRoundTrip and TestRestoreBackupWorksOnFileVaultCiphertext below.
func TestEncryptFileRollbackOnUnsupportedFilesystem(t *testing.T) {
	withMasterKey(t)
	path := filepath.Join(t.TempDir(), "secret.env")
	content := "rollback-me"
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	if err := (&Vault{}).Encrypt(path); err != nil {
		t.Fatalf("Encrypt must succeed regardless of filesystem fscrypt support: %v", err)
	}
	if _, statErr := os.Lstat(path + encryptTmpSuffix); statErr == nil {
		t.Fatal("temp file left behind after a successful migration")
	}
	data, err := os.ReadFile(path + BackupSuffix)
	if err != nil {
		t.Fatalf("backup missing after migration: %v", err)
	}
	if string(data) != content {
		t.Errorf("backup content = %q, want %q", data, content)
	}
}

// TestFileMigrationRoundTrip covers the full Encrypt/Decrypt cycle, as
// distinct from the recurring unlockFileInPlace/lockFileInPlace daemon
// cycle (filevault_test.go): this one still uses backup+rename (safe here —
// it runs before any guard watches the path), and Decrypt is a PERMANENT
// removal of encryption, not a toggle.
func TestFileMigrationRoundTrip(t *testing.T) {
	withMasterKey(t)
	v := New()
	path := filepath.Join(t.TempDir(), "secret.env")
	original := "SUPER_SECRET=1"
	if err := os.WriteFile(path, []byte(original), 0o600); err != nil {
		t.Fatal(err)
	}

	if err := v.Encrypt(path); err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	locked, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !looksLikeFileVaultRecord(locked) {
		t.Fatal("Encrypt did not produce file-vault ciphertext")
	}
	backup, err := os.ReadFile(path + BackupSuffix)
	if err != nil {
		t.Fatalf("migration must leave a plaintext backup: %v", err)
	}
	if string(backup) != original {
		t.Errorf("backup content = %q, want %q", backup, original)
	}
	if _, err := os.Lstat(path + encryptTmpSuffix); !os.IsNotExist(err) {
		t.Error("temp file left behind after a successful Encrypt")
	}

	if err := v.Decrypt(path); err != nil {
		t.Fatalf("Decrypt: %v", err)
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != original {
		t.Errorf("Decrypt did not restore the original content: got %q, want %q", got, original)
	}
	if _, err := os.Lstat(path + DecryptSuffix); !os.IsNotExist(err) {
		t.Error("temp file left behind after a successful Decrypt")
	}
}

// TestRestoreBackupWorksOnFileVaultCiphertext: RestoreBackup must delete a
// file-vault-encrypted target WITHOUT trying to unlock it via the kernel
// keyring (there is none for these files) and move the backup into place.
func TestRestoreBackupWorksOnFileVaultCiphertext(t *testing.T) {
	withMasterKey(t)
	v := New()
	base := t.TempDir()
	path := filepath.Join(base, "secret.env")
	backup := path + BackupSuffix
	if err := os.WriteFile(backup, []byte("original content"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Simulate an interrupted-but-mostly-done migration: the live path
	// already holds file-vault ciphertext (as Encrypt would leave it).
	if err := os.WriteFile(path, []byte("original content"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := v.Lock(path, false); err != nil {
		t.Fatal(err)
	}

	if err := v.RestoreBackup(path); err != nil {
		t.Fatalf("RestoreBackup: %v", err)
	}
	if _, err := os.Lstat(backup); !os.IsNotExist(err) {
		t.Error("backup still exists after restore")
	}
	data, err := os.ReadFile(path)
	if err != nil || string(data) != "original content" {
		t.Errorf("restored file = %q (err %v), want original content", data, err)
	}
}

// TestDecryptFileRefusesNonEncrypted: a plain file has no policy to remove.
func TestDecryptFileRefusesNonEncrypted(t *testing.T) {
	path := filepath.Join(t.TempDir(), "plain.env")
	if err := os.WriteFile(path, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}

	err := (&Vault{}).Decrypt(path)
	if err == nil || !strings.Contains(err.Error(), "not encrypted") {
		t.Fatalf("err = %v, want not-encrypted refusal", err)
	}
}

// TestRestoreBackupMovesFileBackup covers the interrupted single-file
// migration case: the encrypted file never existed (or was already
// removed), so restoring only moves the backup back into place.
func TestRestoreBackupMovesFileBackup(t *testing.T) {
	base := t.TempDir()
	path := filepath.Join(base, "secret.env")
	backup := path + BackupSuffix
	if err := os.WriteFile(backup, []byte("original content"), 0o600); err != nil {
		t.Fatal(err)
	}

	if err := (&Vault{}).RestoreBackup(path); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(backup); !os.IsNotExist(err) {
		t.Errorf("backup still exists after restore: %v", err)
	}
	data, err := os.ReadFile(path)
	if err != nil || string(data) != "original content" {
		t.Errorf("restored file = %q (err %v), want original content", data, err)
	}
}

// TestCopyXattrsPreservesUserAttributes verifies that a user.* xattr set on
// the source reappears on the destination. Filesystems without user-namespace
// xattr support skip the test.
func TestCopyXattrsPreservesUserAttributes(t *testing.T) {
	base := t.TempDir()
	src := filepath.Join(base, "src")
	dst := filepath.Join(base, "dst")
	for _, p := range []string{src, dst} {
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	const name = "user.app_listener.test"
	if err := unix.Lsetxattr(src, name, []byte("hello"), 0); err != nil {
		t.Skipf("user xattrs unsupported here: %v", err)
	}

	if err := entryXattrs.copy(src, dst); err != nil {
		t.Fatalf("copyXattrs: %v", err)
	}
	size, err := unix.Lgetxattr(dst, name, nil)
	if err != nil {
		t.Fatalf("xattr missing on dst: %v", err)
	}
	value := make([]byte, size)
	n, err := unix.Lgetxattr(dst, name, value)
	if err != nil {
		t.Fatal(err)
	}
	if string(value[:n]) != "hello" {
		t.Errorf("xattr value = %q, want hello", value[:n])
	}
}

// The single-file migration runs as root on a file the user owns. If the file is replaced by a
// symlink after it was classified, the sealed record must not hold content from the link target.
func TestEncryptFileSwappedAfterClassification(t *testing.T) {
	withMasterKey(t)
	const marker = "OUTSIDE-THE-MIGRATED-FILE"
	base := t.TempDir()
	outside := filepath.Join(t.TempDir(), "f")
	if err := os.WriteFile(outside, []byte(marker), 0o600); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(base, "secret.env")
	if err := os.WriteFile(path, []byte("KEY=value"), 0o600); err != nil {
		t.Fatal(err)
	}

	defer func(prev func(string)) { testHookBeforeFileRead = prev }(testHookBeforeFileRead)
	testHookBeforeFileRead = func(p string) {
		if err := os.Remove(p); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outside, p); err != nil {
			t.Fatal(err)
		}
	}

	_ = (&Vault{}).Encrypt(path)

	record, err := os.ReadFile(path)
	if err != nil {
		return
	}
	if plain, oerr := openFileVaultWithMasterKey(record); oerr == nil && strings.Contains(string(plain), marker) {
		t.Fatal("the migration sealed content read through a symlink swapped in after classification")
	}
}

// Every file vault is sealed under the same master key, so if a user's vault file is swapped for a
// symlink to another vault after classification, decrypting must not write that vault's plaintext
// back to the user's path.
func TestDecryptFileSwappedAfterClassification(t *testing.T) {
	withMasterKey(t)
	const marker = "ANOTHER-VAULTS-PLAINTEXT"
	seal := func(p, content string) {
		t.Helper()
		record, err := sealFileVaultWithMasterKey([]byte(content))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, record, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	other := filepath.Join(t.TempDir(), "other.env")
	seal(other, marker)
	path := filepath.Join(t.TempDir(), "secret.env")
	seal(path, "KEY=value")

	defer func(prev func(string)) { testHookBeforeFileRead = prev }(testHookBeforeFileRead)
	testHookBeforeFileRead = func(p string) {
		if err := os.Remove(p); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(other, p); err != nil {
			t.Fatal(err)
		}
	}

	_ = (&Vault{}).Decrypt(path)

	for _, p := range []string{path, path + DecryptSuffix} {
		if data, err := os.ReadFile(p); err == nil && strings.Contains(string(data), marker) {
			t.Fatalf("%s holds another vault's plaintext", p)
		}
	}
}

func writeTree(t *testing.T, root string, files map[string]string) {
	t.Helper()
	for name, content := range files {
		p := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// A ciphertext entry root can't unlink (a live agent socket) must not cost the plaintext: the swap
// runs before any delete, and a partial delete only leaves ciphertext behind.
func TestSwapInPlaintextSurvivesPartialCiphertextDelete(t *testing.T) {
	base := t.TempDir()
	path := filepath.Join(base, ".ssh")
	tmp := path + DecryptSuffix
	writeTree(t, path, map[string]string{"id_test": "CIPHERTEXT", "agent/s.sock": "CIPHERTEXT"})
	plain := map[string]string{"id_test": "PLAINTEXT-KEY", "config": "Host *"}
	writeTree(t, tmp, plain)

	defer func(prev func(string) error) { removeTree = prev }(removeTree)
	var removed []string
	removeTree = func(root string) error {
		removed = append(removed, root)
		_ = os.Remove(filepath.Join(root, "id_test"))
		return &os.PathError{Op: "unlinkat", Path: filepath.Join(root, "agent/s.sock"), Err: syscall.EPERM}
	}

	if err := swapInPlaintext(tmp, path); err != nil {
		t.Fatalf("swapInPlaintext: %v", err)
	}
	for name, want := range plain {
		if got, err := os.ReadFile(filepath.Join(path, name)); err != nil || string(got) != want {
			t.Errorf("%s = %q (err %v), want the plaintext %q", name, got, err, want)
		}
	}
	old := path + CiphertextSuffix
	if len(removed) != 1 || removed[0] != old {
		t.Fatalf("deleted %v, want only the swapped-out ciphertext %s", removed, old)
	}
	if _, err := os.Lstat(filepath.Join(old, "agent/s.sock")); err != nil {
		t.Errorf("the undeletable ciphertext entry should be left at %s: %v", old, err)
	}
	if _, err := os.Lstat(tmp); !os.IsNotExist(err) {
		t.Errorf("%s must be gone after the swap: %v", tmp, err)
	}
}

func TestSwapInPlaintextFailedExchangeLeavesTarget(t *testing.T) {
	base := t.TempDir()
	path := filepath.Join(base, ".ssh")
	writeTree(t, path, map[string]string{"id_test": "CIPHERTEXT"})

	if err := swapInPlaintext(path+DecryptSuffix, path); err == nil {
		t.Fatal("expected an error swapping in a missing copy")
	}
	if got, err := os.ReadFile(filepath.Join(path, "id_test")); err != nil || string(got) != "CIPHERTEXT" {
		t.Errorf("target modified: %q (err %v)", got, err)
	}
}

func TestSwapInPlaintextDeletesCiphertext(t *testing.T) {
	base := t.TempDir()
	path := filepath.Join(base, "vault")
	writeTree(t, path, map[string]string{"a": "CIPHERTEXT"})
	writeTree(t, path+DecryptSuffix, map[string]string{"a": "PLAINTEXT"})

	if err := swapInPlaintext(path+DecryptSuffix, path); err != nil {
		t.Fatalf("swapInPlaintext: %v", err)
	}
	if got, _ := os.ReadFile(filepath.Join(path, "a")); string(got) != "PLAINTEXT" {
		t.Errorf("a = %q, want PLAINTEXT", got)
	}
	for _, p := range []string{path + DecryptSuffix, path + CiphertextSuffix} {
		if _, err := os.Lstat(p); !os.IsNotExist(err) {
			t.Errorf("%s left behind: %v", p, err)
		}
	}
}

func TestMigratingCountsOnlyInFlightCalls(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "vault")
	if err := os.MkdirAll(dir+BackupSuffix, 0o700); err != nil {
		t.Fatal(err)
	}
	if Migrating() {
		t.Fatal("migrating before any call")
	}
	_ = (&Vault{}).Encrypt(dir)
	_ = (&Vault{}).Decrypt(dir)
	if Migrating() {
		t.Error("a returned Encrypt or Decrypt still counts as migrating")
	}
	migrating.Add(1)
	defer migrating.Add(-1)
	if !Migrating() {
		t.Error("an in-flight migration is not reported")
	}
}
