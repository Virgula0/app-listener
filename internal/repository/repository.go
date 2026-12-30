package repository

import (
	"os"

	"github.com/Virgula0/app-listener/internal/guard"
	ebpf "github.com/Virgula0/app-listener/internal/infrastructure"
	"github.com/Virgula0/app-listener/internal/networkguard"
)

// MonitorRepository is the port implemented by the file system monitor
// engine. It exposes the full lifecycle of the eBPF event pipeline.
type MonitorRepository interface {
	Start() error
	Stop()
	Events() <-chan ebpf.FileEvent
	SetEventTypes(types []ebpf.EventType)
}

// GuardRepository is the port implemented by the file system guard engine.
type GuardRepository interface {
	// PopulateInodes fills the inode map with the guarded tree. Hooks are already attached
	// (protection live); runs after the resource is unlocked. Tolerant: vanished entries are
	// skipped, a full map degrades coverage but isn't fatal.
	PopulateInodes() error
	// ClaimLockedTree gives every file of a still locked vault its row, so a descriptor on a name it no
	// longer has can't read it once unlocked, and marks those taken out of it since the last stop. Call it
	// right before the unlock; on an error, don't unlock.
	ClaimLockedTree() error
	// ResolvePendingBinaries retries whitelist entries deferred because their tree was locked at
	// guard build. Call only after the resource is accessible (post-unlock, post-PopulateInodes).
	// Resolved binaries join the running whitelist; still-unreadable ones stay deferred and logged
	// (fail-closed).
	ResolvePendingBinaries() error
	// ReSyncBinaries re-stats every whitelisted binary and rewrites its inode-keyed entry after an
	// in-place replacement (app update). A replaced key keeps admitting processes started before
	// the replacement until its inode is gone. Safe to repeat; also retries still-deferred
	// binaries. Returns how many entries changed.
	ReSyncBinaries() (int, error)
	// SweepReSyncBinaries is ReSyncBinaries for the periodic sweep only: it may skip a binary
	// another guard resolved moments ago to the key this one deploys. Never admits from that;
	// denial-triggered and reload re-syncs use ReSyncBinaries.
	SweepReSyncBinaries() (int, error)
	// SweepInodes is the cheap periodic guard_inodes refresh: re-scans only when the watch root's
	// fingerprint moved (recreated single-file root, or a directory that gained/lost a top-level
	// entry). Deeper changes are covered by BPF runtime discovery and the ancestor walk.
	SweepInodes() error
	// ReconcileInodes is the coarse-cadence counterpart of SweepInodes: deletes guard_inodes
	// entries whose (dev, ino) no longer exists on disk. Everything else only adds, and a stale
	// entry can collide with an unrelated file via inode reuse (false denial). Deletes only when
	// backed by a fresh, complete tree walk, and never the watch root's key.
	ReconcileInodes() error
	// GrantSelfEditAccess widens the root-gated self binary mask for an authenticated live
	// edit-protected session; RevokeSelfEditAccess restores the read-only baseline. Both touch only
	// the uid-0-gated self inode, never the whitelist, and live only in the BPF map (gone on
	// restart).
	GrantSelfEditAccess() error
	RevokeSelfEditAccess() error
	// HoldsRoot refuses a file or directory other than the root this guard was attached to: for
	// Vault.UnlockHeld.
	HoldsRoot(f *os.File) error
	// WithSelfVaultAccess widens this guard's self-access for the fscrypt file-vault's in-place
	// unlock/lock (internal/fscrypt/filevault.go) for the duration of fn, then always restores the
	// baseline. Only single-file resources need it (directory unlock/lock is pure keyring work).
	// Distinct from GrantSelfEditAccess, the broader session-scoped grant for interactive edits.
	WithSelfVaultAccess(fn func() error) error
	// WithSelfRuntimeAccess widens this read-only lib_dir guard's self-access for the daemon to
	// commit a maintainer run there (internal/maintainer), for fn only. Refused while
	// a live edit grant holds the self mask.
	WithSelfRuntimeAccess(fn func() error) error
	// WithSelfOwnerAccess lets the daemon chown this runtime resource's root to its user, or move
	// it aside, for fn only. Refused while a live edit grant holds the self mask.
	WithSelfOwnerAccess(fn func() error) error
	// PlanTemporaryGrant validates an `edit-protected forward` rule against this resource's
	// rows without writing; the caller journals the grant's allow rows, then Applies it.
	PlanTemporaryGrant(bins []*guard.TempBinary, rule guard.TempRule) (guard.TemporaryGrant, error)
	// SetEventTap streams every event this guard reads to fn (nil removes it); fn must not block.
	SetEventTap(fn func(guard.GuardEvent))
	// AdoptTaint moves the memory-read taint of the guard this one replaces on a reload (its
	// TaintSlot) to this guard: otherwise a SIGHUP would drop process_vm_readv/ptrace protection for
	// processes that already read a guarded file.
	TaintSlot() uint32
	AdoptTaint(from uint32) error
	// RootAnchor returns the watch root the guard is confined to and whether that inode still
	// exists. Reload compares a kept resource's old and new anchors with it: a new root while the
	// old one still exists means the path was re-pointed through an unguarded ancestor.
	RootAnchor() (key guard.GuardInodeKey, alive bool, err error)
	// HandOver makes the next Stop keep a runtime section enforced by its pinned links until the
	// next daemon start's guards hold it. The final shutdown's only: see guard.Guard.HandOver.
	HandOver()
	Start() error
	Stop()
	Events() <-chan guard.GuardEvent
}

// NetworkMonitorRepository is the port implemented by the network monitor
// engine.
type NetworkMonitorRepository interface {
	Start() error
	Stop()
	Events() <-chan ebpf.NetEvent
	SetEventTypes(types []ebpf.NetEventType)
}

// NetworkGuardRepository is the port implemented by the network guard engine.
type NetworkGuardRepository interface {
	Start() error
	Stop()
	Events() <-chan networkguard.NetGuardEvent
}
