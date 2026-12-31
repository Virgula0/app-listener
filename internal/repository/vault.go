package repository

import (
	"errors"
	"os"
)

// Sentinel errors returned by a Vault implementation, used by callers to
// drive the fscrypt teardown retry loop (see the daemon usecase).
var (
	// ErrKeyBusy reports that some inodes using the key are still open;
	// the caller should retry shortly.
	ErrKeyBusy = errors.New("key still in use")

	// ErrKeyMissing reports that the kernel confirms the key is gone
	// (ENOKEY): the directory is fully locked.
	ErrKeyMissing = errors.New("key not present")

	// ErrNotEncrypted: path has no fscrypt policy at all, distinct from ErrKeyBusy/ErrKeyMissing
	// (which presuppose one). Permanent: retrying Lock can't make a policy-less path locked, so
	// callers must not retry it like ErrKeyBusy.
	ErrNotEncrypted = errors.New("path is not encrypted")
)

// VaultGuard is what unlocking a vault needs of the guard on it.
type VaultGuard interface {
	// HoldsRoot refuses a file or directory other than the root this guard was attached to.
	HoldsRoot(f *os.File) error
	// WithSelfVaultAccess widens this guard's self-access for the fscrypt file-vault's in-place
	// unlock/lock (internal/fscrypt/filevault.go) for the duration of fn, then always restores the
	// baseline. Only single-file resources need it (directory unlock/lock is pure keyring work).
	// Distinct from GrantSelfEditAccess, the broader session-scoped grant for interactive edits.
	WithSelfVaultAccess(fn func() error) error
	// ReplaceRoot moves a single-file guard to the file that replace renames over its root. That file is
	// guarded from the rename on.
	ReplaceRoot(replace func() error) error
}

// Vault abstracts the fscrypt lifecycle of an encrypted directory.
type Vault interface {
	// IsEncrypted reports whether path carries an fscrypt policy (v1 or v2).
	IsEncrypted(path string) (bool, error)
	// IsProvisioned reports whether the policy key for path is currently
	// provisioned (i.e. Unlock would be a no-op).
	IsProvisioned(path string) (bool, error)
	// UnlockHeld provisions the policy key for path so its contents are readable (a no-op when it already
	// is), or decrypts a file vault, under g: what path names now stays locked unless g holds it.
	UnlockHeld(path string, g VaultGuard) error
	// Lock deprovisions the policy key for path. With forceFlush it is attempted even if the policy
	// doesn't look provisioned; errors map to ErrKeyBusy/ErrKeyMissing.
	Lock(path string, forceFlush bool) error
}
