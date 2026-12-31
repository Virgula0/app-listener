package usecase

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	logtest "github.com/sirupsen/logrus/hooks/test"

	"github.com/Virgula0/app-listener/internal/constants"
	"github.com/Virgula0/app-listener/internal/daemonconfig"
	"github.com/Virgula0/app-listener/internal/guard"
	"github.com/Virgula0/app-listener/internal/repository"
)

// TestPartitionEncryptionRootsSplitsDirsAndFiles verifies dirs and regular
// files land in separate buckets, and a root that cannot be stat'd (a fake
// test path, or one not yet materialized) defaults to the dirs bucket —
// matching the pre-partition behavior of just calling Unlock and letting it
// report the real error.
func TestPartitionEncryptionRootsSplitsDirsAndFiles(t *testing.T) {
	base := t.TempDir()
	dir := filepath.Join(base, "ssh")
	file := filepath.Join(base, "registry.vdf")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	missing := filepath.Join(base, "does-not-exist")

	dirs, files := partitionEncryptionRoots([]string{dir, file, missing})

	if len(dirs) != 2 || dirs[0] != dir || dirs[1] != missing {
		t.Errorf("dirs = %v, want [%s %s]", dirs, dir, missing)
	}
	if len(files) != 1 || files[0] != file {
		t.Errorf("files = %v, want [%s]", files, file)
	}
}

// Regression: the daemon's own process was denied by its own guard when unlocking/locking a
// single-file vault in place: the baseline self mask (open/read/stat) forbids the write the
// in-place transform needs, so it must run under guard.WithSelfVaultAccess. Verified by counting
// calls into the fake guard's WithSelfVaultAccess, not the (unrelated) crypto outcome. A sibling
// directory resource must NOT get it (its fscrypt lifecycle never touches file content).
func TestDaemonUseCaseWidensGuardSelfAccessForFileVaultResource(t *testing.T) {
	base := t.TempDir()
	dir := filepath.Join(base, "ssh")
	file := filepath.Join(base, "registry.vdf")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}

	vault := newFakeVault(dir, file)
	dirRepo, fileRepo := newFakeGuardRepo(), newFakeGuardRepo()
	resources := []daemonconfig.Resource{resource(dir), resource(file)}
	guards := []repository.GuardRepository{dirRepo, fileRepo}

	d, err := NewDaemonUseCase(resources, vault, guards)
	if err != nil {
		t.Fatalf("NewDaemonUseCase: %v", err)
	}
	if err := d.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	if got := fileRepo.vaultAccessCallCount(); got != 1 {
		t.Errorf("file resource: WithSelfVaultAccess called %d times on unlock, want 1", got)
	}
	if got := dirRepo.vaultAccessCallCount(); got != 0 {
		t.Errorf("directory resource: WithSelfVaultAccess called %d times on unlock, want 0", got)
	}

	// Stop locks every root twice by design (a best-effort first pass, then
	// the force-flush retry pass runs over the same full root list
	// regardless of the first pass's outcome — see lockUntilAllKeyless) —
	// so the file resource sees one more WithSelfVaultAccess call, both
	// harmless no-ops on an already-locked file.
	d.Stop()
	if got := fileRepo.vaultAccessCallCount(); got != 3 {
		t.Errorf("file resource: WithSelfVaultAccess called %d times total after Stop, want 3 (1 unlock + 2 lock passes)", got)
	}
	if got := dirRepo.vaultAccessCallCount(); got != 0 {
		t.Errorf("directory resource: WithSelfVaultAccess called %d times total after Stop, want 0", got)
	}
}

// Between a guard's attach and the unlock a path can be given another file or directory: it stays locked.
func TestDaemonUseCaseUnlocksOnlyWhatItsGuardHolds(t *testing.T) {
	base := t.TempDir()
	dir, file := filepath.Join(base, "ssh"), filepath.Join(base, "token")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, root := range []string{dir, file} {
		vault, repo := newFakeVault(root), newFakeGuardRepo()
		repo.holdsErr = errBoom
		d, err := NewDaemonUseCase([]daemonconfig.Resource{resource(root)}, vault, []repository.GuardRepository{repo})
		if err != nil {
			t.Fatal(err)
		}
		if err := d.Start(); !errors.Is(err, errBoom) || !errors.Is(err, constants.ErrCriticalStartup) {
			t.Errorf("%s: Start = %v, want the guard's refusal", root, err)
		}
		if len(vault.unlockCalls) != 0 {
			t.Errorf("%s was unlocked", root)
		}
		d.Stop()
	}

	// No guard is on the root of a group: a file there is another vault.
	group := resource(filepath.Join(file, "keys"))
	group.EncryptionRoot = file
	vault := newFakeVault(file)
	uc := &daemonUseCase{vault: vault, resources: []daemonconfig.Resource{group}, guards: []repository.GuardRepository{newFakeGuardRepo()}}
	if err := uc.unlockDir(file); err == nil || len(vault.unlockCalls) != 0 {
		t.Errorf("a file at a group's root: %v, unlocked %v", err, vault.unlockCalls)
	}
}

type fakeVault struct {
	mu sync.Mutex

	encrypted map[string]bool
	// strictPlain mirrors the real vault: IsProvisioned on a path with no
	// fscrypt policy is an error, not "not provisioned".
	strictPlain bool
	// unlocked is the fscrypt lock state: Unlock provisions, Lock
	// deprovisions.
	unlocked map[string]bool
	// unlockCalls records every Unlock invocation, for assertions.
	unlockCalls []string

	// lockErrs maps path -> queue of errors returned by successive Lock
	// calls; the queue is consumed from the front.
	lockErrs map[string][]error

	// busyForever: Lock on these paths always returns ErrKeyBusy (no
	// queue consumption) until cleared — simulates a process that keeps
	// holding files open for an unbounded time.
	busyForever map[string]bool

	// notEncryptedForever: Lock on these paths always returns
	// repository.ErrNotEncrypted (no queue consumption, never clears on its
	// own) — simulates a path whose fscrypt policy is permanently gone (e.g.
	// a backup restore replaced the encrypted tree with plaintext), unlike
	// busyForever's transient condition.
	notEncryptedForever map[string]bool

	unlockErr error
	checkErr  error

	// lockCalls counts every Lock invocation, for tests that must observe
	// the lockdown starting.
	lockCalls int
}

func newFakeVault(paths ...string) *fakeVault {
	v := &fakeVault{
		encrypted:           make(map[string]bool),
		unlocked:            make(map[string]bool),
		lockErrs:            make(map[string][]error),
		busyForever:         make(map[string]bool),
		notEncryptedForever: make(map[string]bool),
	}
	for _, p := range paths {
		v.encrypted[p] = true
	}
	return v
}

func (f *fakeVault) IsEncrypted(path string) (bool, error) {
	if f.checkErr != nil {
		return false, f.checkErr
	}
	return f.encrypted[path], nil
}

func (f *fakeVault) IsProvisioned(path string) (bool, error) {
	if f.checkErr != nil {
		return false, f.checkErr
	}
	if f.strictPlain && !f.encrypted[path] {
		return false, fmt.Errorf("get policy for %s: file or directory %q is not encrypted", path, path)
	}
	return f.unlocked[path], nil
}

func (f *fakeVault) UnlockHeld(path string, g repository.VaultGuard) error {
	if file, err := os.Open(path); err == nil { // most tests' paths don't exist
		defer file.Close()
		if err := g.HoldsRoot(file); err != nil {
			return err
		}
		if info, err := file.Stat(); err == nil && info.Mode().IsRegular() { // as Vault does for its rewrite
			if err := g.WithSelfVaultAccess(func() error { return nil }); err != nil {
				return err
			}
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()

	if f.unlockErr != nil {
		return f.unlockErr
	}
	f.unlockCalls = append(f.unlockCalls, path)
	f.unlocked[path] = true
	return nil
}

func (f *fakeVault) Lock(path string, forceFlush bool) error {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.lockCalls++

	if f.busyForever[path] {
		return repository.ErrKeyBusy
	}
	if f.notEncryptedForever[path] {
		return repository.ErrNotEncrypted
	}
	queue := f.lockErrs[path]
	if len(queue) > 0 {
		err := queue[0]
		f.lockErrs[path] = queue[1:]
		if err != nil {
			return err
		}
	}
	delete(f.unlocked, path)
	return nil
}

// clearLockErrs makes subsequent Lock calls for path succeed, unblocking a
// lockdown that is stuck on a busy key.
func (f *fakeVault) clearLockErrs(path string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.lockErrs, path)
	delete(f.busyForever, path)
}

// isUnlocked is the mutex-safe lock-state accessor for concurrent tests.
func (f *fakeVault) isUnlocked(path string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.unlocked[path]
}

// lockCallCount returns the number of Lock invocations observed, for
// tests that must wait until the lockdown has started.
func (f *fakeVault) lockCallCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.lockCalls
}

func resource(path string) daemonconfig.Resource {
	return daemonconfig.Resource{Path: path, NeedEncryption: true}
}

func TestDaemonUseCaseConstructorMismatch(t *testing.T) {
	_, err := NewDaemonUseCase([]daemonconfig.Resource{resource("/a")}, newFakeVault(), []repository.GuardRepository{})
	if err == nil {
		t.Fatal("expected error on resource/guard count mismatch")
	}
}

// A need_encryption: true resource whose disk state disagrees (issue #53: backup restore or any
// out-of-band change) makes Start fail with an error wrapping constants.ErrCriticalStartup: it
// reproduces on every restart, so main.go must exit non-retryable rather than crash-loop under
// Restart=on-failure.
func TestDaemonUseCaseStartEncryptionMismatchIsCriticalStartup(t *testing.T) {
	vault := newFakeVault() // /vault reports as NOT encrypted
	d, err := NewDaemonUseCase(
		[]daemonconfig.Resource{resource("/vault")},
		vault,
		[]repository.GuardRepository{newFakeGuardRepo()},
	)
	if err != nil {
		t.Fatalf("NewDaemonUseCase: %v", err)
	}

	startErr := d.Start()
	if startErr == nil {
		t.Fatal("expected an error for a resource whose disk state disagrees with need_encryption")
	}
	if !errors.Is(startErr, constants.ErrCriticalStartup) {
		t.Errorf("Start error %q must wrap constants.ErrCriticalStartup", startErr)
	}
}

func TestDaemonUseCaseStartLifecycle(t *testing.T) {
	vault := newFakeVault("/vault", "/plain")
	repo := newFakeGuardRepo()
	d, err := NewDaemonUseCase(
		[]daemonconfig.Resource{resource("/vault"), {Path: "/plain", NeedEncryption: false}},
		vault,
		[]repository.GuardRepository{repo, newFakeGuardRepo()},
	)
	if err != nil {
		t.Fatalf("NewDaemonUseCase: %v", err)
	}

	if err := d.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	if !vault.unlocked["/vault"] {
		t.Error("encrypted resource should be unlocked")
	}
	if vault.unlocked["/plain"] {
		t.Error("need_encryption:false resource must not be unlocked")
	}
	if !repo.started {
		t.Error("guard repo should be started")
	}
	if !repo.populated {
		t.Error("guard inode map should be populated after unlock and before start")
	}
	if !repo.resolved {
		t.Error("deferred binaries should be resolved after populate and before start")
	}
}

func TestDaemonUseCaseGrantEditAccess(t *testing.T) {
	vault := newFakeVault("/vault", "/other")
	g0, g1 := newFakeGuardRepo(), newFakeGuardRepo()
	d, err := NewDaemonUseCase(
		[]daemonconfig.Resource{resource("/vault"), resource("/other")},
		vault,
		[]repository.GuardRepository{g0, g1},
	)
	if err != nil {
		t.Fatalf("NewDaemonUseCase: %v", err)
	}
	if err := d.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}

	if _, err := d.GrantEditAccess("/nope"); err == nil {
		t.Fatal("expected an error for an unknown resource")
	}

	revoke, err := d.GrantEditAccess("/vault")
	if err != nil {
		t.Fatalf("GrantEditAccess: %v", err)
	}
	if !g0.editGranted {
		t.Error("target guard should have the grant")
	}
	if g1.editGranted {
		t.Error("other guard must be untouched")
	}

	if _, err := d.GrantEditAccess("/other"); err == nil {
		t.Fatal("a second concurrent grant should be refused")
	}

	if err := revoke(); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	if g0.editGranted {
		t.Error("grant should be cleared after revoke")
	}
	_ = revoke() // idempotent

	// A fresh grant works once the first is released.
	if _, err := d.GrantEditAccess("/other"); err != nil {
		t.Fatalf("grant after revoke: %v", err)
	}
}

func TestDaemonUseCaseGrantEditAccessWidensNarrows(t *testing.T) {
	vault := newFakeVault("/vault")
	keys := resource("/vault/keys")
	keys.NarrowOf, keys.EncryptionRoot = "/vault", "/vault"
	g0, g1, g2 := newFakeGuardRepo(), newFakeGuardRepo(), newFakeGuardRepo()
	d, err := NewDaemonUseCase(
		[]daemonconfig.Resource{resource("/vault"), keys, resource("/vault2")},
		vault,
		[]repository.GuardRepository{g0, g1, g2},
	)
	if err != nil {
		t.Fatalf("NewDaemonUseCase: %v", err)
	}
	revoke, err := d.GrantEditAccess("/vault")
	if err != nil {
		t.Fatalf("GrantEditAccess: %v", err)
	}
	if !g0.editGranted || !g1.editGranted || g2.editGranted {
		t.Fatalf("grants = %v %v %v, want the resource and its narrow only", g0.editGranted, g1.editGranted,
			g2.editGranted)
	}
	if err := revoke(); err != nil || g0.editGranted || g1.editGranted {
		t.Fatalf("revoke: %v, grants %v %v", err, g0.editGranted, g1.editGranted)
	}

	// A narrow that refuses the grant undoes the parent's.
	g1.editGrantErr = errBoom
	if _, err := d.GrantEditAccess("/vault"); err == nil || g0.editGranted {
		t.Fatalf("err %v, parent granted %v", err, g0.editGranted)
	}
	g1.editGrantErr = nil
	if _, err := d.GrantEditAccess("/vault"); err != nil {
		t.Fatalf("a failed grant must not hold the session: %v", err)
	}
}

func TestDaemonUseCaseResolveFailureFailsStart(t *testing.T) {
	// Set after unlock+populate, so a failed resolution must leave the
	// resource in the pre-unlock state once the caller runs Stop().
	vault := newFakeVault("/vault")
	repo := newFakeGuardRepo()
	repo.resolveErr = errBoom
	d, err := NewDaemonUseCase(
		[]daemonconfig.Resource{resource("/vault")},
		vault,
		[]repository.GuardRepository{repo},
	)
	if err != nil {
		t.Fatalf("NewDaemonUseCase: %v", err)
	}

	if err := d.Start(); !errors.Is(err, errBoom) {
		t.Fatalf("Start should propagate resolution error, got %v", err)
	}
	if !vault.unlocked["/vault"] {
		t.Error("resource should have been unlocked before the resolution attempt")
	}
	if !repo.populated {
		t.Error("inode population should precede deferred-binary resolution")
	}
	if repo.started {
		t.Error("guard must not be started after resolution failure")
	}

	d.Stop()
	if vault.unlocked["/vault"] {
		t.Error("resource must be locked back after a failed start")
	}
	if !repo.stopped {
		t.Error("guard must be stopped after a failed start")
	}
}

func TestDaemonUseCaseStartNotEncryptedFails(t *testing.T) {
	vault := newFakeVault() // nothing encrypted
	repo := newFakeGuardRepo()
	d, err := NewDaemonUseCase(
		[]daemonconfig.Resource{resource("/vault")},
		vault,
		[]repository.GuardRepository{repo},
	)
	if err != nil {
		t.Fatalf("NewDaemonUseCase: %v", err)
	}

	err = d.Start()
	if err == nil {
		t.Fatal("expected error for non-encrypted resource")
	}
	if vault.unlocked["/vault"] {
		t.Error("must not unlock before verifying every resource")
	}
	if repo.started {
		t.Error("must not start guards when verification fails")
	}
}

func TestDaemonUseCaseStartFailsBeforeAnyUnlock(t *testing.T) {
	vault := newFakeVault("/vault")
	d, err := NewDaemonUseCase(
		[]daemonconfig.Resource{resource("/vault"), resource("/missing")},
		vault,
		[]repository.GuardRepository{newFakeGuardRepo(), newFakeGuardRepo()},
	)
	if err != nil {
		t.Fatalf("NewDaemonUseCase: %v", err)
	}

	err = d.Start()
	if err == nil {
		t.Fatal("expected error for non-encrypted second resource")
	}
	if vault.unlocked["/vault"] {
		t.Error("unlock must not start until every resource is verified")
	}
}

// A vault whose files can't all be claimed stays locked: at start, and when a reload adds it.
func TestDaemonUseCaseUnclaimedVaultStaysLocked(t *testing.T) {
	vault := newFakeVault("/a", "/b")
	refusing := newFakeGuardRepo()
	refusing.claimErr = errBoom
	d, err := NewDaemonUseCase([]daemonconfig.Resource{resource("/a")}, vault, []repository.GuardRepository{refusing})
	if err != nil {
		t.Fatalf("NewDaemonUseCase: %v", err)
	}
	if err := d.Start(); !errors.Is(err, errBoom) || vault.unlocked["/a"] {
		t.Fatalf("Start = %v, unlocked %v: want the claim's error and a locked vault", err, vault.unlocked["/a"])
	}

	old := newFakeGuardRepo()
	d = startDaemon(t, vault, []daemonconfig.Resource{resource("/a")}, []repository.GuardRepository{old})
	if old.claims != 1 {
		t.Fatalf("the start claimed the vault's files %d times, want once", old.claims)
	}
	err = d.Reload([]daemonconfig.Resource{resource("/a"), resource("/b")}, []repository.GuardRepository{newFakeGuardRepo(), refusing})
	if !errors.Is(err, errBoom) || vault.unlocked["/b"] {
		t.Fatalf("Reload = %v, unlocked %v: want the claim's error and a locked vault", err, vault.unlocked["/b"])
	}
}

func TestDaemonUseCaseStartGuardFailure(t *testing.T) {
	vault := newFakeVault("/vault")
	repo := newFakeGuardRepo()
	repo.startErr = errBoom
	d, err := NewDaemonUseCase(
		[]daemonconfig.Resource{resource("/vault")},
		vault,
		[]repository.GuardRepository{repo},
	)
	if err != nil {
		t.Fatalf("NewDaemonUseCase: %v", err)
	}

	if err := d.Start(); !errors.Is(err, errBoom) {
		t.Fatalf("Start should propagate guard error, got %v", err)
	}
}

func TestDaemonUseCaseEventsMerged(t *testing.T) {
	vault := newFakeVault("/vault")
	repo := newFakeGuardRepo()
	d, err := NewDaemonUseCase(
		[]daemonconfig.Resource{resource("/vault")},
		vault,
		[]repository.GuardRepository{repo},
	)
	if err != nil {
		t.Fatalf("NewDaemonUseCase: %v", err)
	}
	if err := d.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}

	repo.events <- guard.GuardEvent{Blocked: true}
	ev := <-d.Events()
	if ev.Resource != "/vault" {
		t.Errorf("resource tag = %q, want /vault", ev.Resource)
	}
	if !ev.Event.Blocked {
		t.Error("event payload not forwarded")
	}
	d.Stop()
}

func TestDaemonUseCaseStopLocksThenStopsGuards(t *testing.T) {
	vault := newFakeVault("/vault")
	repo := newFakeGuardRepo()
	d, err := NewDaemonUseCase(
		[]daemonconfig.Resource{resource("/vault")},
		vault,
		[]repository.GuardRepository{repo},
	)
	if err != nil {
		t.Fatalf("NewDaemonUseCase: %v", err)
	}
	if err := d.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}

	d.Stop()
	if vault.unlocked["/vault"] {
		t.Error("resource should be locked on stop")
	}
	if !repo.stopped {
		t.Error("guard must stop after the vault is locked")
	}
}

func TestDaemonUseCaseStopRetriesOnBusy(t *testing.T) {
	vault := newFakeVault("/vault")
	// First pass Lock(false) succeeds; second pass Lock(true) returns
	// ErrKeyBusy twice, then succeeds.
	vault.lockErrs["/vault"] = []error{
		nil,
		repository.ErrKeyBusy,
		repository.ErrKeyBusy,
		nil,
	}
	repo := newFakeGuardRepo()
	d, err := NewDaemonUseCase(
		[]daemonconfig.Resource{resource("/vault")},
		vault,
		[]repository.GuardRepository{repo},
	)
	if err != nil {
		t.Fatalf("NewDaemonUseCase: %v", err)
	}
	if err := d.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}

	d.Stop()
	if vault.unlocked["/vault"] {
		t.Error("resource should be locked after retries")
	}
	if len(vault.lockErrs["/vault"]) != 0 {
		t.Errorf("lock error queue not consumed: %v", vault.lockErrs["/vault"])
	}
	if !repo.stopped {
		t.Error("guard must be stopped after locking")
	}
}

func TestDaemonUseCaseStopKeyMissingIsSuccess(t *testing.T) {
	vault := newFakeVault("/vault")
	// First pass: already gone (ErrKeyMissing) — treated as success.
	// Second pass: also gone.
	vault.lockErrs["/vault"] = []error{repository.ErrKeyMissing, repository.ErrKeyMissing}
	repo := newFakeGuardRepo()
	d, err := NewDaemonUseCase(
		[]daemonconfig.Resource{resource("/vault")},
		vault,
		[]repository.GuardRepository{repo},
	)
	if err != nil {
		t.Fatalf("NewDaemonUseCase: %v", err)
	}
	if err := d.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}

	d.Stop()
	if !repo.stopped {
		t.Error("guard must be stopped even when the key was already gone")
	}
}

// Regression for issue #53: a need_encryption: true resource whose fscrypt policy is entirely gone
// (e.g. a backup restore replaced the tree with plaintext while the daemon was down) must not turn
// Stop's lockdown into an infinite retry loop like a genuinely busy key does
// (TestDaemonUseCaseStopBlocksUntilAllLocked): there's no key to remove. Stop must log the
// condition, complete and detach the guard instead of deadlocking shutdown.
func TestDaemonUseCaseStopNotEncryptedDoesNotBlockForever(t *testing.T) {
	vault := newFakeVault("/vault")
	// Every Lock call on /vault hits the policy-less path, forever — unlike
	// busyForever this condition can never resolve on its own, so a fix that
	// merely retries a few extra times before giving up would still pass a
	// bounded-queue version of this test; only a fix that stops retrying
	// this specific error can pass here.
	vault.notEncryptedForever["/vault"] = true
	repo := newFakeGuardRepo()
	d, err := NewDaemonUseCase(
		[]daemonconfig.Resource{resource("/vault")},
		vault,
		[]repository.GuardRepository{repo},
	)
	if err != nil {
		t.Fatalf("NewDaemonUseCase: %v", err)
	}
	if err := d.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}

	stopDone := make(chan struct{})
	go func() {
		d.Stop()
		close(stopDone)
	}()

	select {
	case <-stopDone:
	case <-time.After(5 * time.Second):
		t.Fatal("Stop blocked forever on a resource with no fscrypt policy at all — this is the issue #53 deadlock")
	}
	if !repo.stopped {
		t.Error("guard must still be stopped once the lockdown finishes")
	}
}

func TestDaemonUseCaseStopBlocksUntilAllLocked(t *testing.T) {
	t.Parallel()
	vault := newFakeVault("/vault")
	// A process holds files open in the vault for an unbounded time: every
	// Lock returns ErrKeyBusy until the test "closes" the files.
	vault.busyForever["/vault"] = true
	repo := newFakeGuardRepo()
	d := startDaemon(t, vault, []daemonconfig.Resource{resource("/vault")}, []repository.GuardRepository{repo})

	stopDone := make(chan struct{})
	go func() {
		d.Stop()
		close(stopDone)
	}()

	// Stop has exhausted its retry budget by now; it must NOT give up and
	// detach the guard while the vault is still unlocked.
	time.Sleep(lockRetryDelay * time.Duration(maxLockRetries+10))
	select {
	case <-stopDone:
		t.Fatal("Stop returned while the vault was still locked: fail-open regression")
	default:
	}
	if repo.isStopped() {
		t.Error("guard must stay attached while the vault is still unlocked")
	}
	if !vault.isUnlocked("/vault") {
		t.Error("vault should still be provisioned (busy) at this point")
	}

	// The pinning process finally closes its files: the vault locks and
	// Stop completes, detaching the guards only afterwards.
	vault.clearLockErrs("/vault")
	select {
	case <-stopDone:
	case <-time.After(5 * time.Second):
		t.Fatal("Stop did not complete once the vault could be locked")
	}
	if vault.isUnlocked("/vault") {
		t.Error("vault must be locked once Stop returned")
	}
	if !repo.isStopped() {
		t.Error("guard must be stopped after the vault is locked")
	}
}

func TestDaemonUseCaseStopNonEncryptedResourceNotLocked(t *testing.T) {
	vault := newFakeVault()
	repo := newFakeGuardRepo()
	d, err := NewDaemonUseCase(
		[]daemonconfig.Resource{{Path: "/plain", NeedEncryption: false}},
		vault,
		[]repository.GuardRepository{repo},
	)
	if err != nil {
		t.Fatalf("NewDaemonUseCase: %v", err)
	}
	if err := d.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}

	d.Stop()
	if len(vault.lockErrs) != 0 {
		t.Errorf("plain resource must not be locked: %v", vault.lockErrs)
	}
	if !repo.stopped {
		t.Error("guard must still stop")
	}
}

func TestDaemonUseCaseStopHandsOverOnlyWhenAsked(t *testing.T) {
	for _, handOver := range []bool{false, true} {
		repo := newFakeGuardRepo()
		d, err := NewDaemonUseCase([]daemonconfig.Resource{{Path: "/run/user/1000/ssh-agent", Runtime: true}},
			newFakeVault(), []repository.GuardRepository{repo})
		if err != nil {
			t.Fatalf("NewDaemonUseCase: %v", err)
		}
		if err := d.Start(); err != nil {
			t.Fatalf("Start: %v", err)
		}
		if handOver {
			d.HandOverOnStop()
		}
		d.Stop()
		if repo.handedOver != handOver || !repo.stopped {
			t.Errorf("HandOverOnStop %v: guard handed over %v, stopped %v", handOver, repo.handedOver, repo.stopped)
		}
	}
}

func TestDaemonUseCaseStopIdempotent(t *testing.T) {
	vault := newFakeVault("/vault")
	d, err := NewDaemonUseCase(
		[]daemonconfig.Resource{resource("/vault")},
		vault,
		[]repository.GuardRepository{newFakeGuardRepo()},
	)
	if err != nil {
		t.Fatalf("NewDaemonUseCase: %v", err)
	}
	if err := d.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}

	d.Stop()
	// Second Stop must not double-lock (the queue would empty out and
	// panic the fake otherwise).
	d.Stop()
}

func TestDaemonUseCaseResources(t *testing.T) {
	res := []daemonconfig.Resource{resource("/vault")}
	d, err := NewDaemonUseCase(res, newFakeVault("/vault"), []repository.GuardRepository{newFakeGuardRepo()})
	if err != nil {
		t.Fatalf("NewDaemonUseCase: %v", err)
	}
	if got := d.Resources(); len(got) != 1 || got[0].Path != "/vault" {
		t.Fatalf("Resources() = %v", got)
	}
}

// startDaemon is a helper that boots a daemon with the given vault,
// resources and guards.
func startDaemon(t *testing.T, vault *fakeVault, resources []daemonconfig.Resource, guards []repository.GuardRepository) DaemonUseCase {
	t.Helper()
	d, err := NewDaemonUseCase(resources, vault, guards)
	if err != nil {
		t.Fatalf("NewDaemonUseCase: %v", err)
	}
	if err := d.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	return d
}

func TestDaemonUseCaseReloadLenMismatch(t *testing.T) {
	d := startDaemon(t, newFakeVault("/a"), []daemonconfig.Resource{resource("/a")}, []repository.GuardRepository{newFakeGuardRepo()})
	err := d.Reload([]daemonconfig.Resource{resource("/a")}, nil)
	if err == nil {
		t.Fatal("expected error on resource/guard count mismatch")
	}
}

func TestDaemonUseCaseReloadBeforeStart(t *testing.T) {
	vault := newFakeVault("/a")
	d, err := NewDaemonUseCase([]daemonconfig.Resource{resource("/a")}, vault, []repository.GuardRepository{newFakeGuardRepo()})
	if err != nil {
		t.Fatalf("NewDaemonUseCase: %v", err)
	}
	if err := d.Reload([]daemonconfig.Resource{resource("/a")}, []repository.GuardRepository{newFakeGuardRepo()}); err == nil {
		t.Fatal("expected error when reloading before start")
	}
}

func TestDaemonUseCaseReloadRefusesRootMovedWhileOldAlive(t *testing.T) {
	old := newFakeGuardRepo()
	old.anchor, old.anchorAlive = guard.GuardInodeKey{Dev: 1, Ino: 10}, true
	d := startDaemon(t, newFakeVault("/a"), []daemonconfig.Resource{resource("/a")}, []repository.GuardRepository{old})

	next := newFakeGuardRepo()
	next.anchor = guard.GuardInodeKey{Dev: 1, Ino: 20}
	if err := d.Reload([]daemonconfig.Resource{resource("/a")}, []repository.GuardRepository{next}); err == nil {
		t.Fatal("a kept resource re-pointed while its old root still exists must refuse the reload")
	}
	if old.stopped {
		t.Error("the old guard must keep running after a refused reload")
	}
	if !next.stopped {
		t.Error("the refused new guard must be detached")
	}
}

func TestDaemonUseCaseReloadAllowsDeletedRootToMove(t *testing.T) {
	old := newFakeGuardRepo()
	old.anchor = guard.GuardInodeKey{Dev: 1, Ino: 10} // alive=false: the kernel zeroed the anchor
	d := startDaemon(t, newFakeVault("/a"), []daemonconfig.Resource{resource("/a")}, []repository.GuardRepository{old})

	next := newFakeGuardRepo()
	next.anchor = guard.GuardInodeKey{Dev: 1, Ino: 20}
	if err := d.Reload([]daemonconfig.Resource{resource("/a")}, []repository.GuardRepository{next}); err != nil {
		t.Fatalf("a recreated root must re-anchor on reload: %v", err)
	}
}

func TestDaemonUseCaseReloadKeptResources(t *testing.T) {
	vault := newFakeVault("/a")
	old := newFakeGuardRepo()
	d := startDaemon(t, vault, []daemonconfig.Resource{resource("/a")}, []repository.GuardRepository{old})

	next := newFakeGuardRepo()
	if err := d.Reload([]daemonconfig.Resource{resource("/a")}, []repository.GuardRepository{next}); err != nil {
		t.Fatalf("Reload: %v", err)
	}

	if !old.stopped {
		t.Error("the replaced guard must be stopped after the new one is attached")
	}
	if !next.started {
		t.Error("the new guard must be started")
	}
	if got := d.Resources(); len(got) != 1 || got[0].Path != "/a" {
		t.Fatalf("Resources() = %v", got)
	}

	// Events from the new guard must flow into the merged stream.
	next.events <- guard.GuardEvent{Blocked: true}
	select {
	case ev := <-d.Events():
		if ev.Resource != "/a" || !ev.Event.Blocked {
			t.Fatalf("unexpected event: %+v", ev)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("no event from the new guard after reload")
	}
}

func TestDaemonUseCaseStartPopulateFailure(t *testing.T) {
	vault := newFakeVault("/vault")
	repo := newFakeGuardRepo()
	repo.populateErr = errBoom
	d, err := NewDaemonUseCase(
		[]daemonconfig.Resource{resource("/vault")},
		vault,
		[]repository.GuardRepository{repo},
	)
	if err != nil {
		t.Fatalf("NewDaemonUseCase: %v", err)
	}

	startErr := d.Start()
	if !errors.Is(startErr, errBoom) {
		t.Fatalf("Start should propagate populate error, got %v", startErr)
	}
	// A populate failure reproduces on every start: it must carry the
	// critical tag (exit 78, RestartPreventExitStatus) or systemd crash-loops
	// the daemon, cycling every vault through unlock/lock.
	if !errors.Is(startErr, constants.ErrCriticalStartup) {
		t.Errorf("populate failure must be ErrCriticalStartup, got %v", startErr)
	}
	if !vault.unlocked["/vault"] {
		t.Error("resource should have been unlocked before the populate attempt")
	}

	// The caller (runDaemon) responds to a failed Start with Stop(): the
	// already-unlocked resource must be locked back and the guard stopped.
	d.Stop()
	if vault.unlocked["/vault"] {
		t.Error("resource must be locked back after a failed start")
	}
	if !repo.stopped {
		t.Error("guard must be stopped after a failed start")
	}
}

func TestDaemonUseCaseReloadPopulateFailure(t *testing.T) {
	vault := newFakeVault("/a", "/b")
	old := newFakeGuardRepo()
	d := startDaemon(t, vault, []daemonconfig.Resource{resource("/a")}, []repository.GuardRepository{old})

	newA, newB := newFakeGuardRepo(), newFakeGuardRepo()
	newB.populateErr = errBoom
	err := d.Reload(
		[]daemonconfig.Resource{resource("/a"), resource("/b")},
		[]repository.GuardRepository{newA, newB},
	)
	if err == nil {
		t.Fatal("expected error when a new guard fails to populate")
	}

	if old.stopped {
		t.Error("a failed reload must not stop the old guards")
	}
	if !newA.stopped || !newB.stopped {
		t.Error("newly built guards must be detached on failed reload")
	}
	if vault.unlocked["/b"] {
		t.Error("a resource unlocked during the reload must be locked back on rollback")
	}
	if got := d.Resources(); len(got) != 1 || got[0].Path != "/a" {
		t.Fatalf("Resources() must still expose the old configuration: %v", got)
	}
}

func TestDaemonUseCaseReloadAddedResourceUnlocked(t *testing.T) {
	vault := newFakeVault("/a", "/b")
	old := newFakeGuardRepo()
	d := startDaemon(t, vault, []daemonconfig.Resource{resource("/a")}, []repository.GuardRepository{old})

	newA, newB := newFakeGuardRepo(), newFakeGuardRepo()
	err := d.Reload(
		[]daemonconfig.Resource{resource("/a"), resource("/b")},
		[]repository.GuardRepository{newA, newB},
	)
	if err != nil {
		t.Fatalf("Reload: %v", err)
	}

	if !old.stopped {
		t.Error("the replaced guard for the kept resource must be stopped")
	}
	if !newA.started || !newB.started {
		t.Error("all new guards must be started")
	}
	if !vault.unlocked["/b"] {
		t.Error("newly added encrypted resource must be unlocked")
	}
}

func TestDaemonUseCaseReloadAddedAlreadyProvisionedNotUnlocked(t *testing.T) {
	vault := newFakeVault("/a", "/b")
	vault.unlocked["/b"] = true // already unlocked by someone else
	old := newFakeGuardRepo()
	d := startDaemon(t, vault, []daemonconfig.Resource{resource("/a")}, []repository.GuardRepository{old})

	newA, newB := newFakeGuardRepo(), newFakeGuardRepo()
	if err := d.Reload(
		[]daemonconfig.Resource{resource("/a"), resource("/b")},
		[]repository.GuardRepository{newA, newB},
	); err != nil {
		t.Fatalf("Reload: %v", err)
	}
	for _, p := range vault.unlockCalls {
		if p == "/b" {
			t.Error("already-provisioned resource must not be unlocked")
		}
	}
}

func TestDaemonUseCaseReloadAddedUnencryptedFailsKeepsOld(t *testing.T) {
	vault := newFakeVault("/a") // /b has no fscrypt policy
	old := newFakeGuardRepo()
	d := startDaemon(t, vault, []daemonconfig.Resource{resource("/a")}, []repository.GuardRepository{old})

	newA, newB := newFakeGuardRepo(), newFakeGuardRepo()
	err := d.Reload(
		[]daemonconfig.Resource{resource("/a"), resource("/b")},
		[]repository.GuardRepository{newA, newB},
	)
	if err == nil {
		t.Fatal("expected error for unencrypted added resource")
	}

	if old.stopped {
		t.Error("the old configuration must keep running after a failed reload")
	}
	if !newA.stopped || !newB.stopped {
		t.Error("newly built guards must be detached on failed reload")
	}
	if got := d.Resources(); len(got) != 1 || got[0].Path != "/a" {
		t.Fatalf("Resources() must still expose the old configuration: %v", got)
	}
}

func TestDaemonUseCaseReloadRollbackLocksUnlocked(t *testing.T) {
	vault := newFakeVault("/a", "/b")
	old := newFakeGuardRepo()
	d := startDaemon(t, vault, []daemonconfig.Resource{resource("/a")}, []repository.GuardRepository{old})

	newA, newB := newFakeGuardRepo(), newFakeGuardRepo()
	newB.startErr = errBoom
	err := d.Reload(
		[]daemonconfig.Resource{resource("/a"), resource("/b")},
		[]repository.GuardRepository{newA, newB},
	)
	if err == nil {
		t.Fatal("expected error when a new guard fails to start")
	}

	if old.stopped {
		t.Error("a failed reload must not stop the old guards")
	}
	if vault.unlocked["/b"] {
		t.Error("a resource unlocked during the reload must be locked back on rollback")
	}
	// /a was unlocked at start; /b must have been unlocked (and locked
	// back) by the reload.
	if len(vault.unlockCalls) != 2 || vault.unlockCalls[1] != "/b" {
		t.Errorf("unexpected unlock calls: %v", vault.unlockCalls)
	}
}

func TestDaemonUseCaseReloadRemovedResourceRefused(t *testing.T) {
	vault := newFakeVault("/a", "/b")
	oldA, oldB := newFakeGuardRepo(), newFakeGuardRepo()
	d := startDaemon(t, vault,
		[]daemonconfig.Resource{resource("/a"), resource("/b")},
		[]repository.GuardRepository{oldA, oldB},
	)

	newA := newFakeGuardRepo()
	err := d.Reload([]daemonconfig.Resource{resource("/a")}, []repository.GuardRepository{newA})
	if err == nil {
		t.Fatal("reload that removes a protected resource must be refused")
	}
	if !strings.Contains(err.Error(), "/b") {
		t.Errorf("refusal must name the dropped resource, got: %v", err)
	}

	// The old configuration is untouched and keeps running.
	if oldA.stopped || oldB.stopped {
		t.Error("the running guards must be kept after a refused reload")
	}
	if !newA.isStopped() {
		t.Error("the newly built guard must be detached after a refused reload")
	}
	if got := d.Resources(); len(got) != 2 {
		t.Fatalf("Resources() must still expose the full configuration: %v", got)
	}
	// /b stays protected and unlocked (it was unlocked at start) — the
	// refusal leaves the fscrypt lifecycle untouched.
	if !vault.unlocked["/b"] {
		t.Error("/b must remain untouched by a refused reload")
	}
}

func TestDaemonUseCaseReloadDropsReleasedLibDir(t *testing.T) {
	lib := daemonconfig.Resource{Path: "/a/app-1", ReadOnly: true}
	oldA, oldLib := newFakeGuardRepo(), newFakeGuardRepo()
	oldLib.anchor = guard.GuardInodeKey{Dev: 1, Ino: 10} // alive=false: its writer deleted it
	d := startDaemon(t, newFakeVault("/a"), []daemonconfig.Resource{resource("/a"), lib},
		[]repository.GuardRepository{oldA, oldLib})

	newA := newFakeGuardRepo()
	if err := d.Reload([]daemonconfig.Resource{resource("/a")}, []repository.GuardRepository{newA}); err != nil {
		t.Fatalf("a reload dropping a deleted lib_dir must commit: %v", err)
	}
	if !oldLib.isStopped() {
		t.Error("the dropped lib_dir's guard must detach")
	}
	if got := d.Resources(); len(got) != 1 {
		t.Errorf("Resources() = %v, want only /a", got)
	}
}

func TestDaemonUseCaseReloadRefusesDroppingLiveLibDir(t *testing.T) {
	lib := daemonconfig.Resource{Path: "/a/app-1", ReadOnly: true}
	oldA, oldLib := newFakeGuardRepo(), newFakeGuardRepo()
	oldLib.anchor, oldLib.anchorAlive = guard.GuardInodeKey{Dev: 1, Ino: 10}, true
	d := startDaemon(t, newFakeVault("/a"), []daemonconfig.Resource{resource("/a"), lib},
		[]repository.GuardRepository{oldA, oldLib})

	newA := newFakeGuardRepo()
	if err := d.Reload([]daemonconfig.Resource{resource("/a")}, []repository.GuardRepository{newA}); err == nil {
		t.Fatal("a lib_dir whose root still exists must not be dropped by a reload")
	}
	if oldLib.isStopped() {
		t.Error("the running lib_dir guard must be kept after a refused reload")
	}
}

// A [readable] its writer deleted is released like a lib_dir; a [narrow] never is (its files hold
// secrets narrower than the parent's list).
func TestDaemonUseCaseReloadReleasesOnlyReadableNested(t *testing.T) {
	for _, tc := range []struct {
		name     string
		readable bool
	}{{"readable", true}, {"narrow", false}} {
		t.Run(tc.name, func(t *testing.T) {
			nested := daemonconfig.Resource{Path: "/a/f", NarrowOf: "/a", Readable: tc.readable}
			oldA, oldN := newFakeGuardRepo(), newFakeGuardRepo()
			oldN.anchor = guard.GuardInodeKey{Dev: 1, Ino: 10} // alive=false: its writer deleted it
			d := startDaemon(t, newFakeVault("/a"), []daemonconfig.Resource{resource("/a"), nested},
				[]repository.GuardRepository{oldA, oldN})
			err := d.Reload([]daemonconfig.Resource{resource("/a")}, []repository.GuardRepository{newFakeGuardRepo()})
			if tc.readable != (err == nil) {
				t.Fatalf("Reload = %v", err)
			}
		})
	}
}

// A live [readable] root isn't dropped by a reload, as a [narrow]'s isn't: a restart drops it.
func TestDaemonUseCaseReloadRefusesDroppingLiveReadable(t *testing.T) {
	nested := daemonconfig.Resource{Path: "/a/f", NarrowOf: "/a", Readable: true}
	oldA, oldN := newFakeGuardRepo(), newFakeGuardRepo()
	oldN.anchor, oldN.anchorAlive = guard.GuardInodeKey{Dev: 1, Ino: 10}, true
	d := startDaemon(t, newFakeVault("/a"), []daemonconfig.Resource{resource("/a"), nested},
		[]repository.GuardRepository{oldA, oldN})
	if err := d.Reload([]daemonconfig.Resource{resource("/a")}, []repository.GuardRepository{newFakeGuardRepo()}); err == nil {
		t.Fatal("a live [readable] must not be dropped by a reload")
	}
	if oldN.isStopped() {
		t.Error("the running [readable] guard must be kept")
	}
}

func TestDaemonUseCaseReloadThenStop(t *testing.T) {
	vault := newFakeVault("/a", "/b")
	old := newFakeGuardRepo()
	d := startDaemon(t, vault, []daemonconfig.Resource{resource("/a")}, []repository.GuardRepository{old})

	newA, newB := newFakeGuardRepo(), newFakeGuardRepo()
	if err := d.Reload(
		[]daemonconfig.Resource{resource("/a"), resource("/b")},
		[]repository.GuardRepository{newA, newB},
	); err != nil {
		t.Fatalf("Reload: %v", err)
	}

	d.Stop()
	if !newA.stopped || !newB.stopped {
		t.Error("current guards must be stopped on shutdown after reload")
	}
	if vault.unlocked["/b"] {
		t.Error("resource unlocked by reload must be locked on shutdown")
	}
}

func TestDaemonUseCaseReloadRefusedDuringShutdown(t *testing.T) {
	vault := newFakeVault("/a")
	// A process holds files open in /a, so the lockdown blocks in its
	// force-flush loop. A SIGHUP-driven reload arrives in that window: it
	// must be refused — attaching new guards or unlocking resources during
	// shutdown could leave plaintext behind after the daemon exits.
	vault.busyForever["/a"] = true
	old := newFakeGuardRepo()
	d := startDaemon(t, vault, []daemonconfig.Resource{resource("/a")}, []repository.GuardRepository{old})

	stopDone := make(chan struct{})
	go func() {
		d.Stop()
		close(stopDone)
	}()

	// Wait until the lockdown has started (it holds the daemon's write
	// lock for its whole duration).
	deadline := time.Now().Add(5 * time.Second)
	for vault.lockCallCount() == 0 {
		if time.Now().After(deadline) {
			t.Fatal("Stop never started the lockdown")
		}
		time.Sleep(10 * time.Millisecond)
	}

	unlockCallsAfterStart := len(vault.unlockCalls)

	// The reload is serialized behind the lockdown's write lock and must
	// come back refused once the lockdown completes.
	next := newFakeGuardRepo()
	reloadDone := make(chan error, 1)
	go func() {
		reloadDone <- d.Reload([]daemonconfig.Resource{resource("/a")}, []repository.GuardRepository{next})
	}()

	// While the lockdown is still blocked, the reload must not have made
	// any progress: no unlock, no commit.
	select {
	case err := <-reloadDone:
		t.Fatalf("reload completed while the lockdown was still running: %v", err)
	case <-time.After(50 * time.Millisecond):
	}
	if len(vault.unlockCalls) != unlockCallsAfterStart {
		t.Fatalf("reload unlocked resources during shutdown: %v", vault.unlockCalls)
	}

	// The pinning process closes its files: the lockdown finishes and the
	// waiting reload is refused.
	vault.clearLockErrs("/a")
	select {
	case <-stopDone:
	case <-time.After(5 * time.Second):
		t.Fatal("Stop did not complete once the vault could be locked")
	}
	select {
	case err := <-reloadDone:
		if err == nil {
			t.Fatal("reload must be refused once shutdown is in progress")
		}
		if !strings.Contains(err.Error(), "shutdown") {
			t.Errorf("refusal should mention the shutdown, got: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("reload never returned after the lockdown completed")
	}

	if !next.isStopped() {
		t.Error("the new guard must be detached after a refused reload")
	}
	if vault.isUnlocked("/a") {
		t.Error("the resource must stay locked after the shutdown")
	}
}

// Regression for the rollback ordering bypass: a failed reload used to detach the new guards BEFORE
// locking the freshly unlocked resource back, so a busy pin left it unlocked with no guard (old
// guards don't cover a resource the old config lacked). Rollback must lock first, while the new
// guards still deny, and detach only afterwards.
func TestDaemonUseCaseReloadRollbackOrderLocksWhileGuarded(t *testing.T) {
	vault := newFakeVault("/a", "/b")
	old := newFakeGuardRepo()
	d := startDaemon(t, vault, []daemonconfig.Resource{resource("/a")}, []repository.GuardRepository{old})

	newA, newB := newFakeGuardRepo(), newFakeGuardRepo()
	newB.startErr = errBoom
	err := d.Reload(
		[]daemonconfig.Resource{resource("/a"), resource("/b")},
		[]repository.GuardRepository{newA, newB},
	)
	if err == nil {
		t.Fatal("expected error when a new guard fails to start")
	}

	if vault.unlocked["/b"] {
		t.Error("the unlocked resource must be locked back on rollback")
	}
	if !newA.isStopped() || !newB.isStopped() {
		t.Error("on a clean lock-back the new guards must be detached")
	}
	if old.isStopped() {
		t.Error("the old guards must stay attached")
	}
}

// TestDaemonUseCaseReloadRollbackBusyPinKeepsGuardsAttached covers the
// pinned-fd case: when the lock-back cannot complete within the bounded
// rollback budget, the new guards must STAY ATTACHED (denying access to the
// still-unlocked resource) and must be retired by the daemon's Stop, so an
// unlocked-and-unguarded state is unreachable.
func TestDaemonUseCaseReloadRollbackBusyPinKeepsGuardsAttached(t *testing.T) {
	t.Parallel()
	vault := newFakeVault("/a", "/b")
	old := newFakeGuardRepo()
	d := startDaemon(t, vault, []daemonconfig.Resource{resource("/a")}, []repository.GuardRepository{old})

	newA, newB := newFakeGuardRepo(), newFakeGuardRepo()
	newB.startErr = errBoom
	vault.busyForever["/b"] = true

	err := d.Reload(
		[]daemonconfig.Resource{resource("/a"), resource("/b")},
		[]repository.GuardRepository{newA, newB},
	)
	if err == nil {
		t.Fatal("expected error when a new guard fails to start")
	}

	// Rollback exhausted its bounded budget: the guards stay attached as
	// orphans while /b remains unlocked.
	if !vault.isUnlocked("/b") {
		t.Error("/b should still be unlocked (pin held) at this point")
	}
	if newA.isStopped() || newB.isStopped() {
		t.Error("orphaned guards must stay attached while the resource is unlocked")
	}
	if old.isStopped() {
		t.Error("the old guards must stay attached")
	}

	// Stop() must lock the configured vaults and then retire the orphans.
	stopDone := make(chan struct{})
	go func() {
		d.Stop()
		close(stopDone)
	}()
	select {
	case <-stopDone:
	case <-time.After(10 * time.Second):
		t.Fatal("Stop did not complete")
	}
	if vault.isUnlocked("/a") {
		t.Error("configured vault must be locked after Stop")
	}
	if !newA.isStopped() || !newB.isStopped() {
		t.Error("orphaned guards must be stopped by Stop")
	}
	if !old.isStopped() {
		t.Error("main guards must be stopped by Stop")
	}
}

// Regression for the security-review finding on the issue #53 fix: a newly-unlocked resource whose
// policy vanishes before rollback can lock it back (e.g. a backup restore racing a SIGHUP reload)
// has no old guard to fall back on. Unlike Stop (where every guard detaches together),
// rollbackReload must treat repository.ErrNotEncrypted like a stuck busy key: the new guard stays
// attached (orphaned), denying access, or the resource ends up both unencrypted AND unguarded.
func TestDaemonUseCaseReloadRollbackNotEncryptedKeepsGuardsAttached(t *testing.T) {
	t.Parallel()
	vault := newFakeVault("/a", "/b")
	old := newFakeGuardRepo()
	d := startDaemon(t, vault, []daemonconfig.Resource{resource("/a")}, []repository.GuardRepository{old})

	newA, newB := newFakeGuardRepo(), newFakeGuardRepo()
	newB.startErr = errBoom
	vault.notEncryptedForever["/b"] = true

	err := d.Reload(
		[]daemonconfig.Resource{resource("/a"), resource("/b")},
		[]repository.GuardRepository{newA, newB},
	)
	if err == nil {
		t.Fatal("expected error when a new guard fails to start")
	}

	// Rollback exhausted its bounded budget on a permanent (never-encrypted)
	// condition: the guards must be orphaned (kept attached), never treated
	// as "resolved" and detached.
	if newA.isStopped() || newB.isStopped() {
		t.Error("orphaned guards must stay attached — /b has no fscrypt policy and no old guard to fall back on")
	}
	if old.isStopped() {
		t.Error("the old guards must stay attached")
	}

	stopDone := make(chan struct{})
	go func() {
		d.Stop()
		close(stopDone)
	}()
	select {
	case <-stopDone:
	case <-time.After(10 * time.Second):
		t.Fatal("Stop did not complete")
	}
	if !newA.isStopped() || !newB.isStopped() {
		t.Error("orphaned guards must be stopped by Stop")
	}
	if !old.isStopped() {
		t.Error("main guards must be stopped by Stop")
	}
}

// TestDaemonUseCaseGroupedEncryptionRootsDeduplicated is the regression test
// for the grouped-watch config: N watch paths inside one vault (one `watch:`
// group) share a single fscrypt key lifecycle — the vault must be unlocked
// exactly once at start and locked exactly once per pass at shutdown, no
// matter how many watch paths reference it.
func TestDaemonUseCaseGroupedEncryptionRootsDeduplicated(t *testing.T) {
	vault := newFakeVault("/vault")
	guards := []repository.GuardRepository{newFakeGuardRepo(), newFakeGuardRepo(), newFakeGuardRepo()}
	resources := []daemonconfig.Resource{
		{Path: "/vault/Local Storage", NeedEncryption: true, EncryptionRoot: "/vault"},
		{Path: "/vault/Session Storage", NeedEncryption: true, EncryptionRoot: "/vault"},
		{Path: "/vault/Cookies", NeedEncryption: true, EncryptionRoot: "/vault"},
	}
	d, err := NewDaemonUseCase(resources, vault, guards)
	if err != nil {
		t.Fatalf("NewDaemonUseCase: %v", err)
	}
	if err := d.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}

	// One unlock for the shared root: the per-resource loop deduplicated.
	if got := len(vault.unlockCalls); got != 1 {
		t.Errorf("unlock calls = %v, want exactly [/vault]", vault.unlockCalls)
	}

	d.Stop()
	// The lockdown locks the shared root once (first pass) and the force
	// flush confirms it keyless — both targeting the same single root.
	if vault.isUnlocked("/vault") {
		t.Error("vault must be locked after Stop")
	}
	for i, g := range guards {
		if !g.(*fakeGuardRepo).isStopped() {
			t.Errorf("guards[%d] must be stopped", i)
		}
	}
}

// A reload adding a need_encryption:false resource (a lib_dir from a catalog refresh) must succeed
// without touching fscrypt. It used to fall through to IsProvisioned, which the real vault fails on
// a policy-less directory, rejecting the whole reload (a restart, which filters these out up front,
// worked).
func TestDaemonUseCaseReloadAddsUnencryptedResource(t *testing.T) {
	vault := newFakeVault("/a")
	vault.strictPlain = true
	old := newFakeGuardRepo()
	d := startDaemon(t, vault, []daemonconfig.Resource{resource("/a")}, []repository.GuardRepository{old})

	lib := daemonconfig.Resource{Path: "/lib", NeedEncryption: false, ReadOnly: true}
	newA, newLib := newFakeGuardRepo(), newFakeGuardRepo()
	if err := d.Reload(
		[]daemonconfig.Resource{resource("/a"), lib},
		[]repository.GuardRepository{newA, newLib},
	); err != nil {
		t.Fatalf("Reload adding an unencrypted resource: %v", err)
	}
	if !newLib.started {
		t.Error("the added unencrypted resource's guard must be started")
	}
	for _, p := range vault.unlockCalls {
		if p == "/lib" {
			t.Error("an unencrypted resource must never be unlocked")
		}
	}
}

// withMounted fakes the mount table: dev is mounted while *on.
func withMounted(t *testing.T, dev uint64, on *bool) {
	t.Helper()
	orig := mountedDev
	mountedDev = func(d uint64) (bool, error) { return d == dev && *on, nil }
	t.Cleanup(func() { mountedDev = orig })
}

func TestDaemonUseCaseReloadRuntimeRootReleasedOnlyWhenUnmounted(t *testing.T) {
	run := daemonconfig.Resource{Path: "/run/user/1000/ssh-agent", Runtime: true}
	for _, mounted := range []bool{true, false} {
		oldA, oldRun := newFakeGuardRepo(), newFakeGuardRepo()
		oldRun.anchor, oldRun.anchorAlive = guard.GuardInodeKey{Dev: 7, Ino: 10}, true
		withMounted(t, 7, &mounted)
		d := startDaemon(t, newFakeVault("/a"), []daemonconfig.Resource{resource("/a"), run},
			[]repository.GuardRepository{oldA, oldRun})

		err := d.Reload([]daemonconfig.Resource{resource("/a")}, []repository.GuardRepository{newFakeGuardRepo()})
		if mounted && err == nil {
			t.Error("a runtime root whose mount is still there (hidden by another mount) must not be dropped")
		}
		if !mounted && err != nil {
			t.Errorf("a runtime root whose mount went at logout must be dropped: %v", err)
		}
	}
}

func TestDaemonUseCaseReloadRuntimeRootMovedWhileMounted(t *testing.T) {
	run := daemonconfig.Resource{Path: "/run/user/1000/ssh-agent", Runtime: true}
	for _, mounted := range []bool{true, false} {
		oldRun := newFakeGuardRepo()
		oldRun.anchor, oldRun.anchorAlive = guard.GuardInodeKey{Dev: 7, Ino: 10}, true
		withMounted(t, 7, &mounted)
		d := startDaemon(t, newFakeVault(), []daemonconfig.Resource{run}, []repository.GuardRepository{oldRun})

		newRun := newFakeGuardRepo()
		newRun.anchor, newRun.anchorAlive = guard.GuardInodeKey{Dev: 9, Ino: 3}, true
		err := d.Reload([]daemonconfig.Resource{run}, []repository.GuardRepository{newRun})
		if mounted && err == nil {
			t.Error("a runtime path naming another directory while the guarded one's mount lives must be refused")
		}
		if !mounted && err != nil {
			t.Errorf("a new login's mount must replace a logged-out one: %v", err)
		}
	}
}

func TestRepeatLogOncePerErrorAndOnRecovery(t *testing.T) {
	hook := logtest.NewGlobal()
	defer hook.Reset()
	var r repeatLog
	gone := errors.New("stating guarded path /x: no such file or directory")
	for range 3 {
		r.report("sweep /x", &r.inodes, gone)
	}
	r.report("sweep /x", &r.inodes, errors.New("another"))
	r.report("sweep /x", &r.inodes, nil)
	r.report("sweep /x", &r.inodes, nil)
	var msgs []string
	for _, e := range hook.AllEntries() {
		msgs = append(msgs, e.Message)
	}
	if len(msgs) != 3 || !strings.Contains(msgs[0], "no such file") || !strings.Contains(msgs[1], "another") ||
		!strings.Contains(msgs[2], "ok again") {
		t.Fatalf("want one line per distinct error and one on recovery, got %q", msgs)
	}
}

type fakeLockdownReporter struct {
	mu      sync.Mutex
	waiting [][]string
	done    int
}

func (r *fakeLockdownReporter) Waiting(roots []string) map[string][]string {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.waiting = append(r.waiting, roots)
	return map[string][]string{"/vault": {"Discord (pid 4242, /x/Discord)"}}
}

func (r *fakeLockdownReporter) Done() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.done++
}

func (r *fakeLockdownReporter) snapshot() (waiting [][]string, done int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slicesClone(r.waiting), r.done
}

func slicesClone(in [][]string) [][]string { return append([][]string(nil), in...) }

// A lockdown blocked by open files names the processes holding them, in the log and to the
// reporter, and reports Done only once the vault locked: never before the guard could detach.
func TestDaemonUseCaseStopNamesWhatHoldsAVault(t *testing.T) {
	t.Parallel()
	hook := logtest.NewGlobal()
	defer hook.Reset()
	vault := newFakeVault("/vault")
	vault.busyForever["/vault"] = true
	repo := newFakeGuardRepo()
	rep := &fakeLockdownReporter{}
	d, err := NewDaemonUseCase([]daemonconfig.Resource{resource("/vault")}, vault,
		[]repository.GuardRepository{repo}, WithLockdownReporter(rep))
	if err != nil {
		t.Fatal(err)
	}
	if err := d.Start(); err != nil {
		t.Fatal(err)
	}
	stopDone := make(chan struct{})
	go func() {
		d.Stop()
		close(stopDone)
	}()
	// logBlocked asks the reporter before it logs: wait for the log line, not the Waiting call.
	named := func() bool {
		for _, e := range hook.AllEntries() {
			if strings.Contains(e.Message, "/vault is still unlocked: waiting for Discord (pid 4242, /x/Discord)") {
				return true
			}
		}
		return false
	}
	deadline := time.Now().Add(5 * time.Second)
	for !named() && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if !named() {
		t.Error("the blocked lockdown's log does not name the holder")
	}
	waiting, done := rep.snapshot()
	if len(waiting) == 0 || len(waiting[0]) != 1 || waiting[0][0] != "/vault" {
		t.Fatalf("reporter asked about %v, want [[/vault]]", waiting)
	}
	if done != 0 {
		t.Error("Done reported while the vault was still unlocked")
	}
	vault.clearLockErrs("/vault")
	select {
	case <-stopDone:
	case <-time.After(5 * time.Second):
		t.Fatal("Stop did not complete once the vault could be locked")
	}
	if _, done := rep.snapshot(); done != 1 {
		t.Errorf("Done reported %d times, want once", done)
	}
}

// Stop lets go of the daemon's own holds on each vault before its first Lock: one it kept would
// leave the key busy and the lockdown waiting on the daemon itself.
func TestDaemonStopReleasesHoldsBeforeLocking(t *testing.T) {
	vault := newFakeVault("/a", "/b")
	var released []string
	locksAtRelease := -1
	d, err := NewDaemonUseCase([]daemonconfig.Resource{resource("/a"), resource("/b")}, vault,
		[]repository.GuardRepository{newFakeGuardRepo(), newFakeGuardRepo()},
		WithVaultHoldRelease(func(root string) {
			released = append(released, root)
			if locksAtRelease < 0 {
				locksAtRelease = vault.lockCallCount()
			}
		}))
	if err != nil {
		t.Fatal(err)
	}
	if err := d.Start(); err != nil {
		t.Fatal(err)
	}
	before := vault.lockCallCount()
	d.Stop()
	if !slices.Equal(released, []string{"/a", "/b"}) {
		t.Errorf("released %v, want every root once: [/a /b]", released)
	}
	if locksAtRelease != before {
		t.Errorf("%d Lock call(s) ran before the release", locksAtRelease-before)
	}
}

// Without the list of what a vault holds the next start can't tell what was taken out: the guards stay.
func TestDaemonStopKeepsGuardsWhenTheListFails(t *testing.T) {
	for _, listErr := range []error{errors.New("too deep"), nil} {
		repo := newFakeGuardRepo()
		vault := newFakeVault("/v")
		lockedFirst := false
		d, err := NewDaemonUseCase([]daemonconfig.Resource{{Path: "/v", NeedEncryption: true}}, vault,
			[]repository.GuardRepository{repo}, WithBeforeDetach(func([]string) error {
				lockedFirst = !vault.unlocked["/v"]
				return listErr
			}))
		if err != nil {
			t.Fatal(err)
		}
		if err := d.Start(); err != nil {
			t.Fatal(err)
		}
		d.Stop()
		if !lockedFirst {
			t.Error("the vault must be locked before its list is made")
		}
		if repo.stopped != (listErr == nil) {
			t.Errorf("list error %v: guard stopped = %v", listErr, repo.stopped)
		}
	}
}
