// Package fscrypt ports the ssh-guard daemon's fscrypt subsystem: 32-byte raw master key, policy
// detection, and the unlock/lock lifecycle for encrypted directories, keeping its tested
// EBUSY-retry/ENOKEY teardown semantics.
package fscrypt

import (
	"bytes"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unsafe"

	"github.com/google/fscrypt/actions"
	"github.com/google/fscrypt/crypto"
	"github.com/google/fscrypt/filesystem"
	"github.com/google/fscrypt/keyring"
	"github.com/google/fscrypt/metadata"
	log "github.com/sirupsen/logrus"
	"golang.org/x/sys/unix"

	ebpf "github.com/Virgula0/app-listener/internal/infrastructure"
	"github.com/Virgula0/app-listener/internal/repository"
)

const (
	// MasterKeyFile is the default location of the 32-byte raw master key.
	MasterKeyFile = "/etc/app-listener/fscrypt.key"
	// FscryptKeySize is the AES-256-CTS master key length in bytes.
	FscryptKeySize = 32
)

// FS_IOC_GET_ENCRYPTION_POLICY_EX detects any fscrypt policy (v1 or v2).
const linux_FS_IOC_GET_ENCRYPTION_POLICY_EX = 0xc0096616

// Vault implements repository.Vault on top of the google/fscrypt actions API.
type Vault struct {
	mu sync.Mutex
	// collateral holds policies this Vault provisioned speculatively (single-file unlock shotgun,
	// provisionLockedFile) whose cleanup deprovision hit a pin (EBUSY): their directories stay
	// readable until the key is removed and aren't daemon resources, so nobody else locks them
	// back. LockCollateral drains it on force flushes.
	collateral map[string]*actions.Policy
	// unlocked is what Unlock unlocked for each path (unlocked.go); record: RecordUnlocks.
	unlocked map[string]*unlockedVault
	record   func(path string, ref ebpf.DirRef) error
}

// New returns a Vault rooted at the default master key file.
func New() *Vault {
	return &Vault{}
}

// hasEncryptionPolicy reports whether the file or directory at path has an fscrypt policy (v1 or
// v2). A LOCKED encrypted regular file can't be opened; ENOKEY there proves a policy exists.
// Anything else never has one.
func hasEncryptionPolicy(path string) (bool, error) {
	info, statErr := os.Stat(path)
	if statErr != nil {
		return false, fmt.Errorf("stat %s: %w", path, statErr)
	}

	openFlags := unix.O_RDONLY
	if info.IsDir() {
		openFlags |= unix.O_DIRECTORY
	} else if !info.Mode().IsRegular() {
		return false, nil
	}

	fd, err := unix.Open(path, openFlags, 0)
	if err != nil {
		if errors.Is(err, unix.ENOKEY) {
			// Locked encrypted regular file: policy exists, key absent.
			return true, nil
		}
		if errors.Is(err, unix.ENOTDIR) {
			return false, nil
		}
		return false, fmt.Errorf("open %s: %w", path, err)
	}
	defer unix.Close(fd)

	var arg unix.FscryptGetPolicyExArg
	arg.Size = 24
	_, _, errno := unix.Syscall(
		unix.SYS_IOCTL,
		uintptr(fd),
		uintptr(linux_FS_IOC_GET_ENCRYPTION_POLICY_EX),
		uintptr(unsafe.Pointer(&arg)),
	)
	if errno == 0 {
		return true, nil
	}
	// ENODATA: no policy. EOPNOTSUPP/ENOTTY: the filesystem can't carry policies.
	if errors.Is(errno, unix.ENODATA) ||
		errors.Is(errno, unix.EOPNOTSUPP) ||
		errors.Is(errno, unix.ENOTTY) {
		return false, nil
	}
	return false, fmt.Errorf("ioctl GET_ENCRYPTION_POLICY_EX on %s: %w", path, errno)
}

// IsEncrypted reports whether path has an fscrypt policy (directories) or a file-vault header
// (regular files; see filevault.go).
func (v *Vault) IsEncrypted(path string) (bool, error) {
	if isRegularFileTarget(path) {
		return isFileVaultCiphertext(path)
	}
	return hasEncryptionPolicy(path)
}

// isLockedRegularFileErr: err means an encrypted regular file whose key isn't provisioned
// (metadata.ErrLockedRegularFile); the kernel refuses to open it.
func isLockedRegularFileErr(err error) bool {
	var locked *metadata.ErrLockedRegularFile
	return errors.As(err, &locked)
}

// isNotEncryptedErr: err means path has no fscrypt policy at all (metadata.ErrNotEncrypted), e.g. a
// directory replaced by a plaintext backup restore or stripped outside the daemon. Unlike a
// locked-but-provisioned resource, there is no key to deprovision.
func isNotEncryptedErr(err error) bool {
	var notEncrypted *metadata.ErrNotEncrypted
	return errors.As(err, &notEncrypted)
}

// acceptFirstProtectorOption is the protector-picker for every policy unlock (exactly one protector
// per policy).
var acceptFirstProtectorOption = func(_ string, _ []*actions.ProtectorOption) (int, error) {
	return 0, nil
}

// checkKeyLen validates the master key length against FscryptKeySize.
func checkKeyLen(keyFile string, data []byte) error {
	if len(data) != FscryptKeySize {
		return fmt.Errorf("master key %s must be exactly %d bytes, got %d",
			keyFile, FscryptKeySize, len(data))
	}
	return nil
}

// deprovisionKind classifies a failed forced deprovision for the retry loops shared with
// internal/usecase and internal/protected.
type deprovisionKind int

const (
	depOther   deprovisionKind = iota
	depBusy                    // inodes still pinned: retry after a delay
	depMissing                 // key already gone: counts as fully locked
)

// classifyDeprovision maps the fscrypt library's deprovision error strings onto a deprovisionKind
// (substrings from the keyring/sysfs errors it surfaces).
func classifyDeprovision(err error) deprovisionKind {
	errStr := err.Error()
	switch {
	case strings.Contains(errStr, "some files using the key are still open"),
		strings.Contains(errStr, "in use"):
		return depBusy
	case strings.Contains(errStr, "Required key not available"),
		strings.Contains(errStr, "key not present"):
		return depMissing
	default:
		return depOther
	}
}

// provisionLockedFile unlocks a locked encrypted REGULAR file. It can't be opened before its key is
// provisioned, so its policy is unaddressable by path: every policy on the filesystem is tried
// against the master key, tentatively provisioned until the file opens; wrong candidates are
// deprovisioned immediately.
func (v *Vault) provisionLockedFile(fsctx *actions.Context, path string) error {
	keyBytes, err := readKey()
	if err != nil {
		return err
	}
	defer wipe(keyBytes)

	descriptors, listErr := fsctx.Mount.ListPolicies(nil)
	if listErr != nil {
		return fmt.Errorf("listing policies on %s: %w", fsctx.Mount.Path, listErr)
	}

	optionFn := acceptFirstProtectorOption
	for _, descriptor := range descriptors {
		candidate, getErr := actions.GetPolicy(fsctx, descriptor)
		if getErr != nil {
			continue // unreadable metadata entry: skip
		}
		if candidate.IsProvisionedByTargetUser() {
			continue // already provisioned: cannot be what blocks the file
		}
		if unlockErr := candidate.Unlock(optionFn, newBoundedKeyFn(keyBytes)); unlockErr != nil {
			continue // wrapped by a different protector: not ours
		}
		if provErr := candidate.Provision(); provErr != nil {
			continue
		}
		fd, openErr := unix.Open(path, unix.O_RDONLY, 0)
		if openErr == nil {
			unix.Close(fd)
			return nil // this was the file's own policy: it opens now
		}
		// Wrong policy: undo the collateral provisioning now. A pin inside the candidate directory
		// (EBUSY) would leave the key provisioned and the directory readable to anyone with DAC
		// rights, and nobody else would lock it back.
		v.deprovisionCollateral(descriptor, candidate)
	}
	return fmt.Errorf("no policy on %s could be unlocked with %s to open the locked file %s",
		fsctx.Mount.Path, MasterKeyFile, path)
}

const (
	collateralDeprovisionRetries = 3
	collateralRetryDelay         = 100 * time.Millisecond
)

// deprovisionCollateral removes a speculatively provisioned policy, retrying briefly on EBUSY. A
// pin outliving the retries registers the policy for LockCollateral, which retries on every force
// flush rather than leave the directory readable.
func (v *Vault) deprovisionCollateral(descriptor string, candidate *actions.Policy) {
	for attempt := 1; ; attempt++ {
		err := candidate.Deprovision(true)
		if err == nil {
			return
		}
		if attempt < collateralDeprovisionRetries && classifyDeprovision(err) == depBusy {
			time.Sleep(collateralRetryDelay)
			continue
		}
		log.Errorf("fscrypt: collateral policy %s could not be deprovisioned (%v) — "+
			"its directory stays READABLE; registered for cleanup on the next force flush", descriptor, err)
		v.mu.Lock()
		if v.collateral == nil {
			v.collateral = make(map[string]*actions.Policy)
		}
		v.collateral[descriptor] = candidate
		v.mu.Unlock()
		return
	}
}

// LockCollateral deprovisions every speculatively provisioned policy whose earlier cleanup failed
// (provisionLockedFile). Runs on force flushes (notably the daemon's two-pass lockdown) so a leaked
// collateral key doesn't outlive the process; persistent failures stay registered.
func (v *Vault) LockCollateral() {
	v.mu.Lock()
	defer v.mu.Unlock()
	for descriptor, policy := range v.collateral {
		if err := policy.Deprovision(true); err != nil {
			log.Errorf("fscrypt: collateral policy %s is still provisioned (%v) — its directory remains readable", descriptor, err)
			continue
		}
		log.Infof("fscrypt: deprovisioned collateral policy %s", descriptor)
		delete(v.collateral, descriptor)
	}
}

// verifyLockedFileKey validates the master key against a locked encrypted regular file,
// provisioning nothing: its policy is unaddressable while locked, so success means some policy on
// this filesystem unwraps with the master key (single-key model).
func (v *Vault) verifyLockedFileKey(fsctx *actions.Context, path string) error {
	keyBytes, err := readKey()
	if err != nil {
		return fmt.Errorf("verify key for %s: %w", path, err)
	}
	defer wipe(keyBytes)

	descriptors, listErr := fsctx.Mount.ListPolicies(nil)
	if listErr != nil {
		return fmt.Errorf("verify key for %s: listing policies on %s: %w", path, fsctx.Mount.Path, listErr)
	}
	optionFn := acceptFirstProtectorOption
	for _, descriptor := range descriptors {
		candidate, getErr := actions.GetPolicy(fsctx, descriptor)
		if getErr != nil {
			continue
		}
		if candidate.IsProvisionedByTargetUser() {
			return nil // provisioned policies belong to this setup
		}
		if unlockErr := candidate.Unlock(optionFn, newBoundedKeyFn(keyBytes)); unlockErr == nil {
			_ = candidate.Lock()
			return nil
		}
	}
	return fmt.Errorf("no policy on %s unlocks with %s: the locked file %s would stay unreadable",
		fsctx.Mount.Path, MasterKeyFile, path)
}

// IsProvisioned reports whether path's policy key is provisioned/unlocked (directories) or, for a
// regular file, whether its content is plaintext (file-vault "unlocked"; no keyring, state is read
// from the file's bytes like IsEncrypted).
func (v *Vault) IsProvisioned(path string) (bool, error) {
	if isRegularFileTarget(path) {
		ciphertext, err := isFileVaultCiphertext(path)
		if err != nil {
			return false, err
		}
		return !ciphertext, nil
	}
	fsctx, err := actions.NewContextFromPath(path, nil)
	if err != nil {
		return false, fmt.Errorf("fscrypt context for %s: %w", path, err)
	}
	policy, err := actions.GetPolicyFromPath(fsctx, path)
	if err != nil {
		if isLockedRegularFileErr(err) {
			return false, nil // locked by definition: not provisioned
		}
		return false, fmt.Errorf("get policy for %s: %w", path, err)
	}
	return policy.IsProvisionedByTargetUser(), nil
}

// FullyLocked reports whether nothing in path can be read without its key. Unlike !IsProvisioned, a key
// removed while files were still open (they stay readable by path) and an unknown status are not locked.
func (v *Vault) FullyLocked(path string) (bool, error) {
	if isRegularFileTarget(path) {
		return isFileVaultCiphertext(path)
	}
	fsctx, err := actions.NewContextFromPath(path, nil)
	if err != nil {
		return false, fmt.Errorf("fscrypt context for %s: %w", path, err)
	}
	policy, err := actions.GetPolicyFromPath(fsctx, path)
	if err != nil {
		return false, fmt.Errorf("get policy for %s: %w", path, err)
	}
	return policy.GetProvisioningStatus() == keyring.KeyAbsent, nil
}

// CheckFilesystemReady is a non-destructive pre-check that path's filesystem is initialized for
// fscrypt (`fscrypt setup`) and has encryption enabled (ext4 `encrypt` feature flag), so failures
// surface here rather than deep in policy creation. Returns the first unmet prerequisite naming the
// fixing command; the installer instead offers to run it (FilesystemPrereqs).
func (v *Vault) CheckFilesystemReady(path string) error {
	prereqs, err := v.FilesystemPrereqs(path)
	if err != nil {
		return err
	}
	if len(prereqs) > 0 {
		p := prereqs[0]
		return fmt.Errorf("%s Run `%s` as root, then re-run the installer", p.Reason, p.Command())
	}
	return nil
}

// classifySetupError translates fscrypt setup failures into actionable errors naming the remediation.
func classifySetupError(path string, err error) error {
	var notSetup *filesystem.ErrNotSetup
	var notSupported *filesystem.ErrSetupNotSupported
	switch {
	case errors.As(err, &notSetup):
		return fmt.Errorf(
			"filesystem containing %s is not initialized for fscrypt (%v). "+
				"Run once as root: 'fscrypt setup --all-users' (or 'fscrypt setup /'), then re-run the installer",
			path, err)
	case errors.As(err, &notSupported):
		return fmt.Errorf(
			"filesystem containing %s does not support fscrypt encryption (%v). "+
				"Only ext4/f2fs with encryption enabled can be protected",
			path, err)
	default:
		return fmt.Errorf("fscrypt setup check for %s: %w", path, err)
	}
}

// classifySupportError turns encryption-support probe failures into actionable errors, catching
// filesystems that are "set up" but can't encrypt (typically ext4 without the `encrypt` feature).
func classifySupportError(path string, err error) error {
	var notEnabled *filesystem.ErrEncryptionNotEnabled
	var notSupported *filesystem.ErrEncryptionNotSupported
	switch {
	case errors.As(err, &notEnabled):
		enable := "sudo tune2fs -O encrypt " + notEnabled.Mount.Device
		if notEnabled.Mount.FilesystemType == "f2fs" {
			enable = "sudo fsck.f2fs -O encrypt " + notEnabled.Mount.Device
		}
		return fmt.Errorf(
			"filesystem %s (%s) containing %s is not marked for fscrypt encryption. "+
				"Run %q as root, then re-run the installer",
			notEnabled.Mount.Device, notEnabled.Mount.FilesystemType, path, enable)
	case errors.As(err, &notSupported):
		return fmt.Errorf(
			"filesystem containing %s does not support fscrypt encryption (%v). "+
				"This kernel lacks support for encryption on %s filesystems",
			path, err, notSupported.Mount.FilesystemType)
	default:
		return fmt.Errorf("fscrypt support check for %s: %w", path, err)
	}
}

// readKey returns the master key, failing if the file is missing: a freshly generated key can never
// unlock an existing policy, so absence is misconfiguration to surface, not paper over.
func readKey() ([]byte, error) {
	return readKeyFrom(MasterKeyFile)
}

func readKeyFrom(keyFile string) ([]byte, error) {
	data, err := os.ReadFile(keyFile)
	if err != nil {
		return nil, fmt.Errorf("read master key %s: %w", keyFile, err)
	}
	// Defense in depth: a key readable by group/other (legacy file, manual copy, restored backup)
	// is tightened on sight; it unlocks every protected tree.
	if info, statErr := os.Stat(keyFile); statErr == nil {
		if perm := info.Mode().Perm(); perm != 0o400 {
			log.Warnf("master key %s has mode %04o (expected 0400): tightening", keyFile, perm)
			if chmodErr := os.Chmod(keyFile, 0o400); chmodErr != nil {
				return nil, fmt.Errorf("tightening master key %s permissions: %w", keyFile, chmodErr)
			}
		}
	}
	if err := checkKeyLen(keyFile, data); err != nil {
		return nil, err
	}
	return data, nil
}

// readOrCreateKey returns the master key, generating it on first use. Generation is atomic
// (O_EXCL); a lost race re-reads the winner's key.
func readOrCreateKey() ([]byte, error) {
	if data, err := os.ReadFile(MasterKeyFile); err == nil {
		if err := checkKeyLen(MasterKeyFile, data); err != nil {
			return nil, err
		}
		return data, nil
	}

	key := make([]byte, FscryptKeySize)
	if _, err := io.ReadFull(rand.Reader, key); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(MasterKeyFile), 0o700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(MasterKeyFile, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o400)
	if err != nil {
		if os.IsExist(err) {
			data, readErr := os.ReadFile(MasterKeyFile)
			if readErr != nil {
				return nil, readErr
			}
			if lenErr := checkKeyLen(MasterKeyFile, data); lenErr != nil {
				return nil, lenErr
			}
			return data, nil
		}
		return nil, err
	}
	defer f.Close()
	if _, err := f.Write(key); err != nil {
		os.Remove(MasterKeyFile)
		return nil, err
	}
	return key, nil
}

// MasterKeyExists reports whether the master key file is present.
func MasterKeyExists() (bool, error) {
	_, err := os.Stat(MasterKeyFile)
	if err == nil {
		return true, nil
	}
	if os.IsNotExist(err) {
		return false, nil
	}
	return false, err
}

// GenerateMasterKey creates the master key file: no-op if it exists and force is false, else an
// atomic replacement (temp + rename). Replacing invalidates every directory provisioned with the
// old key, so callers must confirm first.
func GenerateMasterKey(force bool) error {
	if !force {
		if _, err := os.Stat(MasterKeyFile); err == nil {
			return nil
		}
		_, err := readOrCreateKey()
		return err
	}

	key := make([]byte, FscryptKeySize)
	if _, err := io.ReadFull(rand.Reader, key); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(MasterKeyFile), 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(MasterKeyFile), ".fscrypt.key.*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)
	if err := tmp.Chmod(0o400); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(key); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpPath, MasterKeyFile)
}

// newBoundedKeyFn bounds the library's unwrap loop: the callback is re-invoked with retry=true on
// each failed unwrap and only an error aborts, so a constant wrong key would spin forever. With one
// master key retries never succeed; failure ends the loop with an error naming the key file.
func newBoundedKeyFn(masterKey []byte) actions.KeyFunc {
	return func(info actions.ProtectorInfo, retry bool) (*crypto.Key, error) {
		if retry {
			return nil, fmt.Errorf("invalid wrapping key for protector %s: master key %s does not match the policy",
				info.Descriptor(), MasterKeyFile)
		}
		return crypto.NewFixedLengthKeyFromReader(bytes.NewReader(masterKey), FscryptKeySize)
	}
}

// Unlock provisions path's policy key so contents become readable (directories), or decrypts the
// file-vault ciphertext in place (regular files; filevault.go). No-op if already
// unlocked/plaintext. For a vault no guard is on; else UnlockHeld.
func (v *Vault) Unlock(path string) error { return v.unlock(path, nil) }

// UnlockHeld is Unlock for a guarded vault: held (guard.Guard.HoldsRoot) gets what path names now, opened, and an
// error leaves it locked. The guard is on an inode, and until the unlock its owner may put another there: a copy
// of a file vault would be unsealed with no guard on it.
func (v *Vault) UnlockHeld(path string, held func(*os.File) error) error { return v.unlock(path, held) }

func (v *Vault) unlock(path string, held func(*os.File) error) error {
	if isRegularFileTarget(path) {
		return v.unlockFile(path, held)
	}
	fsctx, err := actions.NewContextFromPath(path, nil)
	if err != nil {
		return fmt.Errorf("fscrypt context for %s: %w", path, err)
	}
	policy, err := actions.GetPolicyFromPath(fsctx, path)
	if err != nil {
		if !isLockedRegularFileErr(err) {
			return fmt.Errorf("get policy for %s: %w", path, err)
		}
		if held != nil {
			return fmt.Errorf("unlock %s: a locked file was put there", path) // it can't be opened to judge it
		}
		// Locked file: unopenable, so fall back to provisionLockedFile.
		if linkErr := refuseOutsideHardlinks(path); linkErr != nil {
			return fmt.Errorf("unlock %s: %w", path, linkErr)
		}
		if provErr := v.provisionLockedFile(fsctx, path); provErr != nil {
			return fmt.Errorf("unlock %s: %w", path, provErr)
		}
		return nil
	}
	if err = v.rememberDir(path, policy, held); err != nil {
		return fmt.Errorf("unlock %s: %w", path, err)
	}
	if policy.IsProvisionedByTargetUser() {
		return nil
	}
	if err = refuseOutsideHardlinks(path); err != nil {
		return fmt.Errorf("unlock %s: %w", path, err)
	}

	keyBytes, err := readKey()
	if err != nil {
		return fmt.Errorf("unlock %s: %w", path, err)
	}
	defer wipe(keyBytes)

	optionFn := acceptFirstProtectorOption
	if err := policy.Unlock(optionFn, newBoundedKeyFn(keyBytes)); err != nil {
		return fmt.Errorf("unlock policy for %s: %w", path, err)
	}
	defer func() { _ = policy.Lock() }()
	if err := policy.Provision(); err != nil {
		return fmt.Errorf("provision policy for %s: %w", path, err)
	}
	return nil
}

// Lock locks the vault Unlock(path) unlocked, whatever path names by now (unlocked.go), else it deprovisions the one
// path has; skipped there when not provisioned by the target user and forceFlush is false (already locked). Errors
// map to repository.ErrKeyBusy (retry), ErrKeyMissing (fully locked) or ErrNotEncrypted (path has no policy:
// permanent, never retryable, and no key of ours is left). A regular file is re-encrypted in place instead
// (filevault.go); forceFlush is ignored there (no keyring; the operation is idempotent on its own).
func (v *Vault) Lock(path string, forceFlush bool) error {
	if u := v.unlockedAt(path); u != nil {
		if done, err := v.lockUnlocked(path, u); done || err != nil {
			if forceFlush {
				v.LockCollateral()
			}
			return err
		}
	}
	if isRegularFileTarget(path) {
		return lockFile(path)
	}
	policy, err := policyAt(path)
	if err != nil {
		if isLockedRegularFileErr(err) {
			// The file cannot even be opened: its key is already gone.
			return fmt.Errorf("%w: %s is a locked encrypted regular file", repository.ErrKeyMissing, path)
		}
		return err
	}

	if !forceFlush && !policy.IsProvisionedByTargetUser() {
		return nil
	}

	if err := policy.Deprovision(true); err != nil {
		return classifyDeprovisionErr(path, err)
	}
	// Force flushes are the cleanup point for collateral keys leaked by single-file unlocks
	// (deprovisionCollateral): daemon lockdown and installer re-lock both pass forceFlush.
	if forceFlush {
		v.LockCollateral()
	}
	return nil
}

// classifyDeprovisionErr maps deprovision errors to repository sentinels: EBUSY-style (inodes still
// pinned) -> ErrKeyBusy, ENOKEY (already gone) -> ErrKeyMissing, else wrapped with the path.
func classifyDeprovisionErr(path string, err error) error {
	switch classifyDeprovision(err) {
	case depBusy:
		return fmt.Errorf("%w: %v", repository.ErrKeyBusy, err)
	case depMissing:
		return fmt.Errorf("%w: %v", repository.ErrKeyMissing, err)
	default:
		return fmt.Errorf("deprovision policy for %s: %w", path, err)
	}
}
