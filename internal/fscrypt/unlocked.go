package fscrypt

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/google/fscrypt/actions"
	"github.com/google/fscrypt/keyring"
	"github.com/google/fscrypt/metadata"
	log "github.com/sirupsen/logrus"
	"golang.org/x/sys/unix"

	ebpf "github.com/Virgula0/app-listener/internal/infrastructure"
	"github.com/Virgula0/app-listener/internal/repository"
)

// A path doesn't have to name its vault for long: a user may rename a directory above it, or a grouped vault's own
// root, and put another one there. So what was unlocked is locked and listed as what it is, whatever its path names.

// unlockedVault is a vault Unlock unlocked: a directory by its policy, a single file by its directory and name.
type unlockedVault struct {
	policy *actions.Policy
	ref    ebpf.DirRef // zero: its filesystem names no inode generation
	parent *os.File    // file vault only: O_PATH, held for good, as a lock may be repeated
	name   string
}

func (u *unlockedVault) file() string { return filepath.Join(procFD(u.parent), u.name) }

func procFD(f *os.File) string { return fmt.Sprintf("/proc/self/fd/%d", f.Fd()) }

// RecordUnlocks has Unlock call record with where a vault really is, before it unlocks it: an error keeps it locked.
// A later process gives it to Recall. Set before the first Unlock.
func (v *Vault) RecordUnlocks(record func(path string, ref ebpf.DirRef) error) { v.record = record }

func (v *Vault) unlockedAt(path string) *unlockedVault {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.unlocked[filepath.Clean(path)]
}

func (v *Vault) noteUnlocked(path string, u *unlockedVault) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.unlocked == nil {
		v.unlocked = map[string]*unlockedVault{}
	}
	path = filepath.Clean(path)
	if old := v.unlocked[path]; old != nil && old.parent != nil {
		old.parent.Close()
	}
	v.unlocked[path] = u
}

// remember has Lock lock the vault that is at path now. Before anything is unlocked.
func (v *Vault) remember(path string, u *unlockedVault) error {
	if v.record != nil && u.ref != (ebpf.DirRef{}) {
		if err := v.record(filepath.Clean(path), u.ref); err != nil {
			return fmt.Errorf("recording the vault %s: %w", path, err)
		}
	}
	v.noteUnlocked(path, u)
	return nil
}

func (v *Vault) rememberDir(path string, policy *actions.Policy, g repository.VaultGuard) error {
	d, err := os.Open(path)
	if err != nil {
		return err
	}
	defer d.Close()
	if g != nil {
		if refusal := g.HoldsRoot(d); refusal != nil {
			return refusal
		}
	}
	now, err := metadata.GetPolicy(procFD(d))
	if err != nil {
		return err
	}
	if now.GetKeyDescriptor() != policy.Descriptor() {
		return fmt.Errorf("another directory was put at %s", path)
	}
	ref, err := ebpf.RefDir(d)
	if err != nil && !errors.Is(err, ebpf.ErrNoInodeGen) {
		return err
	}
	return v.remember(path, &unlockedVault{policy: policy, ref: ref})
}

// unlockFile unlocks the file vault at path. A file needs no policy, so its directory is what stays the same.
func (v *Vault) unlockFile(path string, g repository.VaultGuard) error {
	parent, err := os.OpenFile(filepath.Dir(path), unix.O_PATH|unix.O_DIRECTORY, 0)
	if err != nil {
		return err
	}
	u := &unlockedVault{parent: parent, name: filepath.Base(path)}
	f, err := openVaultFile(u.file(), g)
	if err != nil {
		parent.Close()
		return fmt.Errorf("file vault %s: %w", path, err)
	}
	defer f.Close()
	if u.ref, err = ebpf.RefDir(parent); err == nil {
		u.ref.Name = u.name
	} else if !errors.Is(err, ebpf.ErrNoInodeGen) {
		parent.Close()
		return err
	}
	if err = v.remember(path, u); err != nil {
		parent.Close()
		return err
	}
	if g == nil {
		err = unlockFileInPlace(f, u.file())
	} else {
		err = unlockFileUnderGuard(f, u, g)
	}
	if err != nil {
		return fmt.Errorf("file vault %s: %w", path, err)
	}
	return nil
}

func lockFile(path string) error {
	f, err := openVaultFile(path, nil)
	if err != nil {
		return err
	}
	defer f.Close()
	return lockFileInPlace(f, path)
}

// Recall has Lock, Unlocked and VaultDir act on the vault a killed process recorded for path. ebpf.ErrDirGone: it no
// longer exists.
func (v *Vault) Recall(path string, ref ebpf.DirRef) error {
	d, err := ref.Open()
	if err != nil {
		return fmt.Errorf("vault %s: %w", path, err)
	}
	if ref.Name != "" {
		v.noteUnlocked(path, &unlockedVault{ref: ref, parent: d, name: ref.Name})
		return nil
	}
	defer d.Close()
	data, err := metadata.GetPolicy(procFD(d))
	if isNotEncryptedErr(err) {
		return nil // decrypted since
	}
	if err != nil {
		return fmt.Errorf("vault %s: %w", path, err)
	}
	now, err := os.Readlink(procFD(d)) // the library finds a filesystem by path only
	if err != nil {
		return err
	}
	fsctx, err := actions.NewContextFromPath(now, nil)
	if err != nil {
		return fmt.Errorf("fscrypt context for %s: %w", now, err)
	}
	policy, err := actions.GetPolicy(fsctx, data.GetKeyDescriptor())
	if err != nil {
		return fmt.Errorf("vault %s: %w", path, err)
	}
	v.noteUnlocked(path, &unlockedVault{policy: policy, ref: ref})
	return nil
}

// Unlocked reports whether the vault unlocked for path can still be read, wherever it is now; with none on record,
// the one at path. A key removed while files were open counts as unlocked.
func (v *Vault) Unlocked(path string) (bool, error) {
	u := v.unlockedAt(path)
	switch {
	case u == nil:
		return v.IsProvisioned(path)
	case u.policy != nil:
		return u.policy.GetProvisioningStatus() != keyring.KeyAbsent, nil
	}
	sealed, err := isFileVaultCiphertext(u.file())
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	return !sealed, err
}

// FilePath is where the file vault of path is now, ok false when it is none.
func (v *Vault) FilePath(path string) (file string, ok bool) {
	if u := v.unlockedAt(path); u != nil {
		return u.fileIfAny(), u.parent != nil
	}
	return path, isRegularFileTarget(path)
}

func (u *unlockedVault) fileIfAny() string {
	if u.parent == nil {
		return ""
	}
	return u.file()
}

// lockUnlocked locks the vault unlocked for path. The record stays: a repeated Lock must not fall back to what the
// path names by then. done is false when that is another vault, which may be unlocked too.
func (v *Vault) lockUnlocked(path string, u *unlockedVault) (done bool, err error) {
	if u.policy == nil {
		if _, err = os.Lstat(u.file()); errors.Is(err, os.ErrNotExist) {
			return true, nil // its app deleted it: nobody else may
		}
		if err = lockFile(u.file()); err != nil {
			return true, fmt.Errorf("file vault %s: %w", path, err)
		}
		return true, nil
	}
	if err = u.policy.Deprovision(true); err != nil && classifyDeprovision(err) != depMissing {
		return true, classifyDeprovisionErr(path, err)
	}
	now, err := policyAt(path)
	if errors.Is(err, repository.ErrNotEncrypted) {
		return true, err // the config's word for it is wrong: the caller tells
	}
	if err == nil && now.Descriptor() == u.policy.Descriptor() {
		return true, nil
	}
	log.Warnf("fscrypt: SECURITY: the vault unlocked at %s is locked, but it was moved away from there", path)
	return err != nil, nil
}

// policyAt is the policy of the directory path names now. repository.ErrNotEncrypted: it has none.
func policyAt(path string) (*actions.Policy, error) {
	fsctx, err := actions.NewContextFromPath(path, nil)
	if err != nil {
		return nil, fmt.Errorf("fscrypt context for %s: %w", path, err)
	}
	policy, err := actions.GetPolicyFromPath(fsctx, path)
	if isNotEncryptedErr(err) {
		return nil, fmt.Errorf("%w: %s: %v", repository.ErrNotEncrypted, path, err)
	}
	if err != nil {
		return nil, fmt.Errorf("get policy for %s: %w", path, err)
	}
	return policy, nil
}

// VaultDir opens the directory of the vault unlocked for path, wherever it is now; with none on record, the vault at
// path. nil for a file vault, which must be sealed. ebpf.ErrDirGone: it no longer exists.
func (v *Vault) VaultDir(path string) (*os.File, error) {
	u := v.unlockedAt(path)
	if u != nil && u.policy != nil {
		if u.ref == (ebpf.DirRef{}) {
			return nil, fmt.Errorf("vault %s: %w", path, ebpf.ErrNoInodeGen)
		}
		return u.ref.Open()
	}
	if _, isFile := v.FilePath(path); isFile {
		if open, err := v.Unlocked(path); err != nil || open {
			return nil, errors.Join(fmt.Errorf("the file vault %s is not sealed", path), err)
		}
		return nil, nil
	}
	d, err := os.OpenFile(path, os.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		return nil, fmt.Errorf("opening the vault: %w", err)
	}
	if _, err := metadata.GetPolicy(procFD(d)); err != nil {
		d.Close()
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return d, nil
}
