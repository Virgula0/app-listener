// filevault.go is a userspace fallback for encrypting a single regular file, which kernel fscrypt
// can't do: FS_IOC_SET_ENCRYPTION_POLICY is directory-scoped (a file only inherits its directory's
// policy; see the classifySetupError/classifySupportError text in fscrypt.go).
//
// Deliberately NOT fscrypt's on-disk format (AES-XTS, kernel-only per-file nonce): nothing else
// will read this ciphertext, and XTS has no integrity. Instead a subkey is derived from the master
// key (HKDF, domain-separated, never the raw key) and content is sealed with AES-256-GCM, which
// authenticates for free.
//
// The per-boot unlock/lock cycle (unlockFileInPlace/lockFileInPlace) transforms content on the SAME
// inode, never via rename: that is what prevents a TOCTOU regression on the guard (see their docs).
// The same rule covers the crash-recovery sidecar (fileVaultRecoverSuffix): only ever rewritten in
// place on its existing inode, never created/renamed/removed once a guard could be watching, and it
// holds a sealed record, not plaintext.
package fscrypt

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	"io"
	"os"

	"golang.org/x/sys/unix"
)

// readMasterKey is the seam for reading the master key; a package var only so tests can supply a
// throwaway key instead of /etc/app-listener/fscrypt.key.
var readMasterKey = readKey

// fileVaultRecoverSuffix names the crash-recovery sidecar written before every in-place transform.
//
// It is inside the guard's scope: a single-file watch root's guard also denies create/rename/delete
// of anything beside it in the PARENT directory (the rename-over-watchroot defense;
// guard_path_rename's destination-parent check in guard.bpf.c), so a create-temp-then-rename for
// the sidecar is denied once the guard is live. So this package only rewrites the sidecar's
// EXISTING inode in place (EnsureRecoverySidecarPlaceholder, stageRecovery, clearRecovery). Empty
// sidecar = nothing to recover.
//
// The staged content is sealed under the master key, never raw plaintext: a sidecar left by a crash
// survives a reboot (which drops every BPF-LSM pin), so it must be useless on its own.
const fileVaultRecoverSuffix = ".app_listener.recover"

func fileVaultRecoverPath(path string) string { return path + fileVaultRecoverSuffix }

// rejectSidecarSymlink Lstats sidecar and errors if it is a symlink. The sidecar is only ever a
// plain file this package created, and every entry point (EnsureRecoverySidecarPlaceholder,
// writeSidecarInPlace, recoverFileInPlace) calls this FIRST: a symlink swapped in by whoever
// controls the parent directory while no guard is attached (e.g. between install and first daemon
// start) must not be followed into an arbitrary root-writable file. Missing is not an error
// (callers handle it).
func rejectSidecarSymlink(sidecar string) error {
	info, err := os.Lstat(sidecar)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("checking %s: %w", sidecar, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("refusing recovery sidecar %s: it is a symbolic link", sidecar)
	}
	return nil
}

// EnsureRecoverySidecarPlaceholder creates path's (empty) recovery sidecar if missing. Must run
// BEFORE path's guard attaches (see fileVaultRecoverSuffix); same reason and timing as
// selfguards.go's ensureHashFilePlaceholder. No-op for anything not currently a regular file.
func EnsureRecoverySidecarPlaceholder(path string) error {
	if !isRegularFileTarget(path) {
		return nil
	}
	sidecar := fileVaultRecoverPath(path)
	if err := rejectSidecarSymlink(sidecar); err != nil {
		return err
	}
	if _, err := os.Lstat(sidecar); err == nil {
		return nil
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("checking %s: %w", sidecar, err)
	}
	f, err := os.OpenFile(sidecar, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		if os.IsExist(err) {
			return nil
		}
		return fmt.Errorf("creating %s: %w", sidecar, err)
	}
	return f.Close()
}

// classifyRegularFileTarget is the safety gate every file-vault entry point runs first: only a
// plain, non-symlink, single-hard-link regular file (same refusals as classifyMigrationTarget).
func classifyRegularFileTarget(path string) error {
	target, err := classifyMigrationTarget(path)
	if err != nil {
		return err
	}
	if target != targetRegularFile {
		return fmt.Errorf("%s is not a regular file", path)
	}
	return nil
}

// isRegularFileTarget is the cheap, lenient ROUTING check
// (IsEncrypted/IsProvisioned/VerifyKey/Unlock/Lock) choosing file-vault over the kernel-fscrypt
// directory path. Not the safety gate (classifyRegularFileTarget, used by every mutating function,
// is): on any doubt (symlink, stat error, special file) it returns false and the directory code
// runs unchanged.
func isRegularFileTarget(path string) bool {
	info, err := os.Lstat(path)
	if err != nil {
		return false
	}
	return info.Mode().IsRegular()
}

// sealFileVaultWithMasterKey seals plaintext under the current master key's subkey (NOT wiping the
// caller's plaintext; callers wipe that). Shared by every mutating entry point.
func sealFileVaultWithMasterKey(plaintext []byte) ([]byte, error) {
	return withFileVaultSubkey(func(subkey []byte) ([]byte, error) { return sealFileVault(subkey, plaintext) })
}

func openFileVaultWithMasterKey(record []byte) ([]byte, error) {
	return withFileVaultSubkey(func(subkey []byte) ([]byte, error) { return openFileVault(subkey, record) })
}

// withFileVaultSubkey runs fn with the subkey derived from the current master key, wiping both
// keys afterwards.
func withFileVaultSubkey(fn func(subkey []byte) ([]byte, error)) ([]byte, error) {
	masterKey, err := readMasterKey()
	if err != nil {
		return nil, err
	}
	defer wipe(masterKey)
	subkey, err := deriveFileVaultSubkey(masterKey)
	if err != nil {
		return nil, err
	}
	defer wipe(subkey)
	return fn(subkey)
}

// writeTempWithMetadata creates tmp (O_CREATE|O_EXCL, refusing to clobber an interrupted run's
// leftover), writes content, fsyncs, stamps src's mode/owner/xattrs onto it (src must still exist
// at its path; call before renaming src away), and closes it. Any failure removes tmp itself.
func writeTempWithMetadata(tmp, src string, content []byte, srcInfo os.FileInfo) error {
	out, err := os.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, srcInfo.Mode().Perm())
	if err != nil {
		return fmt.Errorf("create %s: %w", tmp, err)
	}
	if werr := func() error {
		if _, err := out.Write(content); err != nil {
			return fmt.Errorf("write %s: %w", tmp, err)
		}
		if err := out.Sync(); err != nil {
			return fmt.Errorf("sync %s: %w", tmp, err)
		}
		return stampCopyMetadata(out, src, tmp, srcInfo)
	}(); werr != nil {
		_ = out.Close()
		_ = os.Remove(tmp)
		return werr
	}
	if err := out.Close(); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("close %s: %w", tmp, err)
	}
	return nil
}

// isFileVaultCiphertext reports whether path holds a valid file-vault header (magic + supported
// version): a cheap, key-free probe reading only the header. Used by IsEncrypted, deriving state
// from on-disk content rather than a side registry (as the kernel-fscrypt path does).
func isFileVaultCiphertext(path string) (bool, error) {
	f, err := os.Open(path)
	if err != nil {
		return false, fmt.Errorf("open %s: %w", path, err)
	}
	defer f.Close()
	buf := make([]byte, fileVaultHeaderSize)
	n, err := io.ReadFull(f, buf)
	if err != nil && err != io.ErrUnexpectedEOF && err != io.EOF {
		return false, fmt.Errorf("read %s: %w", path, err)
	}
	return looksLikeFileVaultRecord(buf[:n]), nil
}

// transformFileInPlace rewrites path with newContent on its EXISTING inode (open the existing fd,
// truncate, write, fsync; never unlink or rename the live path). The whole single-file design rests
// on this: guard_inodes' entry for path is keyed by (dev, ino) and stays valid, so new content is
// never reachable under an inode the guard doesn't know. A rename swap would present a new inode,
// and an unknown inode is default-ALLOW to the LSM hooks (they only enforce on known inodes).
func transformFileInPlace(path string, newContent []byte) error {
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		return fmt.Errorf("open %s: %w", path, err)
	}
	defer f.Close()
	if err := f.Truncate(0); err != nil {
		return fmt.Errorf("truncate %s: %w", path, err)
	}
	if _, err := f.WriteAt(newContent, 0); err != nil {
		return fmt.Errorf("write %s: %w", path, err)
	}
	if err := f.Sync(); err != nil {
		return fmt.Errorf("fsync %s: %w", path, err)
	}
	return nil
}

// writeSidecarInPlace rewrites sidecar with content (may be empty) on its EXISTING inode (open,
// truncate, write, fsync; never rename). The O_CREATE branch is a bootstrap fallback for when
// EnsureRecoverySidecarPlaceholder hasn't run (the install-time pass runs before any guard exists);
// once a guard watches path the sidecar always exists, so the open-existing branch is taken.
func writeSidecarInPlace(sidecar string, content []byte) error {
	if err := rejectSidecarSymlink(sidecar); err != nil {
		return err
	}
	f, err := os.OpenFile(sidecar, os.O_RDWR, 0o600)
	if err != nil {
		if !os.IsNotExist(err) {
			return fmt.Errorf("opening %s: %w", sidecar, err)
		}
		f, err = os.OpenFile(sidecar, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err != nil {
			return fmt.Errorf("creating %s: %w", sidecar, err)
		}
	}
	defer f.Close()
	if err := f.Truncate(0); err != nil {
		return fmt.Errorf("truncate %s: %w", sidecar, err)
	}
	if len(content) > 0 {
		if _, err := f.WriteAt(content, 0); err != nil {
			return fmt.Errorf("write %s: %w", sidecar, err)
		}
	}
	return f.Sync()
}

// stageRecovery seals path's CURRENT bytes under the master key (same AEAD format as the vault
// record, never raw plaintext) and writes them to the sidecar in place (writeSidecarInPlace). A
// sidecar left by a crash, even across a reboot dropping every BPF-LSM pin, is a ciphertext blob
// useless without the master key.
func stageRecovery(path string, current []byte) error {
	sealed, err := sealFileVaultWithMasterKey(current)
	if err != nil {
		return fmt.Errorf("sealing recovery sidecar for %s: %w", path, err)
	}
	if err := writeSidecarInPlace(fileVaultRecoverPath(path), sealed); err != nil {
		return fmt.Errorf("staging recovery sidecar for %s: %w", path, err)
	}
	return nil
}

// clearRecovery empties the sidecar in place (truncate to zero on the same inode, never unlink)
// after a successful transform. Zero length = "nothing to recover" (recoverFileInPlace).
func clearRecovery(path string) error {
	if err := writeSidecarInPlace(fileVaultRecoverPath(path), nil); err != nil {
		return fmt.Errorf("clearing recovery sidecar for %s: %w", path, err)
	}
	return nil
}

// openVaultFile opens the file vault at path for a transform: everything then goes through the returned file
// (procFD), so one put at path meanwhile is never the one unsealed or written. held, unless nil, judges it first.
func openVaultFile(path string, held func(*os.File) error) (*os.File, error) {
	if err := classifyRegularFileTarget(path); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err == nil && !info.Mode().IsRegular() {
		err = fmt.Errorf("%s is not a regular file", path)
	}
	if err == nil && held != nil {
		err = held(f)
	}
	if err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

// readRecovery returns what path held before an unlock/lock that was interrupted mid-transform, from its sidecar;
// pending false: nothing to recover (empty, or missing, which shouldn't happen once a guard exists). Needs the master
// key like a normal unlock: the sidecar is sealed. The caller wipes it.
func readRecovery(path string) (backup []byte, pending bool, err error) {
	sidecar := fileVaultRecoverPath(path)
	if linkErr := rejectSidecarSymlink(sidecar); linkErr != nil {
		return nil, false, linkErr
	}
	sealed, err := os.ReadFile(sidecar)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, false, nil
		}
		return nil, false, fmt.Errorf("reading recovery sidecar for %s: %w", path, err)
	}
	if len(sealed) == 0 {
		return nil, false, nil
	}
	if backup, err = openFileVaultWithMasterKey(sealed); err != nil {
		return nil, false, fmt.Errorf("opening recovery sidecar for %s: %w", path, err)
	}
	return backup, true, nil
}

// currentContent is what the vault f at path holds, or held before an interrupted transform (recovered).
func currentContent(f *os.File, path string) (content []byte, recovered bool, err error) {
	if content, recovered, err = readRecovery(path); err != nil || recovered {
		return content, recovered, err
	}
	if content, err = os.ReadFile(procFD(f)); err != nil {
		return nil, false, fmt.Errorf("read %s: %w", path, err)
	}
	return content, false, nil
}

// unlockFileInPlace decrypts the ciphertext of f, the file vault at path, back to plaintext in place
// (transformFileInPlace). No-op if already plaintext (like the directory Unlock's "already
// provisioned"). A failed decrypt (wrong key, tampering) leaves the file untouched, never treats it
// as plaintext.
func unlockFileInPlace(f *os.File, path string) error {
	current, recovered, err := currentContent(f, path)
	if err != nil {
		return err
	}
	defer wipe(current)
	plaintext := current
	if looksLikeFileVaultRecord(current) {
		if plaintext, err = openFileVaultWithMasterKey(current); err != nil {
			return fmt.Errorf("unlock %s: %w", path, err)
		}
		defer wipe(plaintext)
	} else if !recovered {
		return nil
	}
	return replaceContent(f, path, current, plaintext, recovered)
}

// lockFileInPlace encrypts the plaintext of f, the file vault at path, in place with a fresh random nonce. No-op if
// already ciphertext (re-sealing would rotate the nonce for nothing; same idempotence as the
// directory Lock). What it recovers is never written back as plaintext: `daemon lockdown` runs this with no guard
// on, and whoever owns the directory can have put a copy of any file vault there as the sidecar.
func lockFileInPlace(f *os.File, path string) error {
	current, recovered, err := currentContent(f, path)
	if err != nil {
		return err
	}
	defer wipe(current)
	record := current
	if !looksLikeFileVaultRecord(current) {
		if record, err = sealFileVaultWithMasterKey(current); err != nil {
			return fmt.Errorf("lock %s: %w", path, err)
		}
	} else if !recovered {
		return nil
	}
	return replaceContent(f, path, current, record, recovered)
}

// replaceContent writes content over current in f, the vault at path; staged: the sidecar holds current already.
func replaceContent(f *os.File, path string, current, content []byte, staged bool) error {
	if !staged {
		if err := stageRecovery(path, current); err != nil {
			return err
		}
	}
	if err := transformFileInPlace(procFD(f), content); err != nil {
		return fmt.Errorf("file vault %s: %w", path, err)
	}
	return clearRecovery(path)
}

// verifyFileVaultKey confirms the master key decrypts path's ciphertext without mutating anything.
// nil if path isn't vault ciphertext.
func (v *Vault) verifyFileVaultKey(path string) error {
	current, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("read %s: %w", path, err)
	}
	if !looksLikeFileVaultRecord(current) {
		return nil
	}
	plaintext, err := openFileVaultWithMasterKey(current)
	if err != nil {
		return fmt.Errorf("verify key for %s: %w", path, err)
	}
	wipe(plaintext)
	return nil
}

const (
	// fileVaultMagic identifies this package's own format, distinct from anything kernel fscrypt
	// writes (it never touches file content), so an unrelated file can't look like ours and
	// IsEncrypted is a pure content check.
	fileVaultMagic = "ALFV" // "App-Listener File Vault"
	// fileVaultVersion is the on-disk record format version.
	fileVaultVersion = 1
	// fileVaultNonceSize is the standard AES-GCM nonce size.
	fileVaultNonceSize = 12
	// fileVaultSubkeySize is the AES-256 key size.
	fileVaultSubkeySize = 32
	// fileVaultHeaderSize is magic + version + nonce, before ciphertext+tag.
	fileVaultHeaderSize = len(fileVaultMagic) + 1 + fileVaultNonceSize
	// fileVaultKeyInfo is the HKDF "info": fixed and versioned so this subkey can't collide with
	// any other derivation from the master key.
	fileVaultKeyInfo = "app-listener/file-vault/v1"
)

// deriveFileVaultSubkey derives the AES-256-GCM key from the fscrypt master key via HKDF-SHA256.
// The raw master key is never used as a cipher key for anything but the fscrypt policies it was
// generated for (domain separation rules out cross-protocol reuse).
func deriveFileVaultSubkey(masterKey []byte) ([]byte, error) {
	subkey, err := hkdf.Key(sha256.New, masterKey, nil, fileVaultKeyInfo, fileVaultSubkeySize)
	if err != nil {
		return nil, fmt.Errorf("derive file-vault subkey: %w", err)
	}
	return subkey, nil
}

// newFileVaultAEAD builds the AES-256-GCM instance for subkey.
func newFileVaultAEAD(subkey []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(subkey)
	if err != nil {
		return nil, fmt.Errorf("file-vault cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("file-vault AEAD: %w", err)
	}
	if gcm.NonceSize() != fileVaultNonceSize {
		// Guards against a stdlib behavior change silently breaking the on-disk format instead of
		// corrupting data.
		return nil, fmt.Errorf("file-vault AEAD: unexpected nonce size %d", gcm.NonceSize())
	}
	return gcm, nil
}

// sealFileVault encrypts plaintext under subkey with a fresh random nonce (crypto/rand, never
// reused) and returns the on-disk record: magic + version + nonce + ciphertext+tag.
func sealFileVault(subkey, plaintext []byte) ([]byte, error) {
	gcm, err := newFileVaultAEAD(subkey)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, fileVaultNonceSize)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, fmt.Errorf("file-vault nonce: %w", err)
	}
	record := make([]byte, 0, fileVaultHeaderSize+len(plaintext)+gcm.Overhead())
	record = append(record, fileVaultMagic...)
	record = append(record, fileVaultVersion)
	record = append(record, nonce...)
	record = gcm.Seal(record, nonce, plaintext, nil)
	return record, nil
}

// openFileVault authenticates and decrypts a sealFileVault record. Tampering, wrong key, truncation
// or a malformed header is rejected outright (no partial-trust fallback).
func openFileVault(subkey, record []byte) ([]byte, error) {
	if len(record) < fileVaultHeaderSize {
		return nil, fmt.Errorf("file-vault record too short (%d bytes)", len(record))
	}
	if !bytes.Equal(record[:len(fileVaultMagic)], []byte(fileVaultMagic)) {
		return nil, fmt.Errorf("file-vault record has the wrong magic")
	}
	if record[len(fileVaultMagic)] != fileVaultVersion {
		return nil, fmt.Errorf("file-vault record has unsupported version %d", record[len(fileVaultMagic)])
	}
	gcm, err := newFileVaultAEAD(subkey)
	if err != nil {
		return nil, err
	}
	nonce := record[len(fileVaultMagic)+1 : fileVaultHeaderSize]
	ciphertext := record[fileVaultHeaderSize:]
	plaintext, err := gcm.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return nil, fmt.Errorf("file-vault: decryption failed (wrong key, or the file was tampered with)")
	}
	return plaintext, nil
}

// looksLikeFileVaultRecord reports whether content has this format's magic and a supported version:
// a cheap, key-free structural check used by IsEncrypted/IsProvisioned.
func looksLikeFileVaultRecord(content []byte) bool {
	return len(content) >= fileVaultHeaderSize &&
		bytes.Equal(content[:len(fileVaultMagic)], []byte(fileVaultMagic)) &&
		content[len(fileVaultMagic)] == fileVaultVersion
}
