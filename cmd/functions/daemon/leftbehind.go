package daemon

import (
	"errors"
	"fmt"
	"maps"
	"os"
	"slices"
	"sync"
	"time"

	log "github.com/sirupsen/logrus"

	"github.com/Virgula0/app-listener/internal/binledger"
	"github.com/Virgula0/app-listener/internal/daemonconfig"
	"github.com/Virgula0/app-listener/internal/fscrypt"
	"github.com/Virgula0/app-listener/internal/guard"
	ebpf "github.com/Virgula0/app-listener/internal/infrastructure"
)

// leftSaveEvery bounds what a crash loses. A tick with nothing new is one map lookup.
const leftSaveEvery = 5 * time.Second

// leftStore keeps the guards' left-behind marks (guard.LeftBehindFiles) in the ledger, so they hold over
// a restart, and between two runs what each vault holds (guard.WithVaultFiles).
type leftStore struct {
	ledger *binledger.Ledger
	// vaultDir is fscrypt.Vault.VaultDir and listVault guard.LockedVaultFiles; a test's own.
	vaultDir  func(root string) (*os.File, error)
	listVault func(dir *os.File) ([]ebpf.InodeGen, error)
	outlives  func() bool // guard.OutlivesProcess
	done      chan struct{}
	stop      sync.Once

	mu      sync.Mutex
	saved   uint64                     // guard.LeftBehindSeq at the last save
	marks   map[string][]ebpf.InodeGen // what it saved
	dirs    map[string]ebpf.DirRef     // the ledger's VaultDirs
	started bool                       // noteStarted
	closed  bool
}

func newLeftStore(l *binledger.Ledger) *leftStore {
	return &leftStore{ledger: l, listVault: guard.LockedVaultFiles, outlives: guard.OutlivesProcess, done: make(chan struct{})}
}

// attach has v's vaults followed over a crash: v learns where the last run's really are, and records where its own
// are before it unlocks them.
func (s *leftStore) attach(v *fscrypt.Vault) error {
	s.vaultDir = v.VaultDir
	dirs, err := recallVaults(s.ledger, v)
	if err != nil {
		return err
	}
	s.dirs = dirs
	v.RecordUnlocks(s.recordDir)
	return nil
}

func (s *leftStore) recordDir(path string, ref ebpf.DirRef) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.dirs[path] == ref {
		return nil
	}
	if err := s.ledger.SaveVaultDir(path, ref); err != nil {
		return err
	}
	s.dirs[path] = ref
	return nil
}

// recallVaults tells v where the last run's vaults really are. One that no longer exists is left out.
func recallVaults(l *binledger.Ledger, v *fscrypt.Vault) (map[string]ebpf.DirRef, error) {
	dirs, err := l.VaultDirs()
	if err != nil {
		return nil, err
	}
	var errs []error
	for root, ref := range dirs {
		if err := v.Recall(root, ref); err != nil && !errors.Is(err, ebpf.ErrDirGone) {
			errs = append(errs, err)
		}
	}
	return dirs, errors.Join(errs...)
}

// at returns the files saved for path; below adds those of every path under it.
func (s *leftStore) at(path string, below bool) ([]ebpf.InodeGen, error) {
	return s.ledger.LeftBehindAt(path, below)
}

// vaultFiles returns what the vault at root held when its last guard went.
func (s *leftStore) vaultFiles(root string) ([]ebpf.InodeGen, error) {
	files, _, err := s.ledger.VaultFiles(root)
	return files, err
}

// noteStarted runs once cfg's vaults are unlocked with all their guards on: what was taken out of them is marked, and
// their lists are dropped, since from now on a file may rightly leave.
func (s *leftStore) noteStarted(cfg *daemonconfig.Config) {
	s.mu.Lock()
	s.started = true
	s.mu.Unlock()
	if err := s.save(); err != nil {
		log.Errorf("daemon: %v", err)
		return // the lists stay: they are all that tells
	}
	s.forgetDirs(cfg)
	for _, root := range vaultRoots(cfg) {
		if err := s.ledger.DropVaultFiles(root); err != nil {
			log.Errorf("daemon: %v — a file an app moves out of %s from now on may be denied after a crash", err, root)
		}
	}
}

// forgetDirs drops the vaults cfg has no section for: they are none of this run's.
func (s *leftStore) forgetDirs(cfg *daemonconfig.Config) {
	s.mu.Lock()
	defer s.mu.Unlock()
	roots := vaultRoots(cfg)
	for root := range s.dirs {
		if slices.Contains(roots, root) {
			continue
		}
		if err := s.ledger.DropVaultDir(root); err != nil {
			log.Warnf("daemon: %v", err)
			continue
		}
		delete(s.dirs, root)
	}
}

// beforeDetach is the usecase's WithBeforeDetach. The vaults of a start that failed keep their lists: this run
// may not have compared them yet. An error keeps the guards in force past this process: without a list the next
// start could not tell what was taken out, and whoever owns the vault can make listing it fail.
func (s *leftStore) beforeDetach(roots []string) error {
	s.mu.Lock()
	started := s.started
	s.mu.Unlock()
	if !started {
		roots = nil
	}
	lists, err := s.listAll(roots)
	// The marks after the walk, so a file deleted in between is in one of the two.
	err = errors.Join(err, s.save())
	if err = errors.Join(err, s.saveLists(lists)); err != nil && !s.outlives() {
		log.Errorf("daemon: CRITICAL: %v — and the guards can't outlive this process: a file taken out of the vaults "+
			"before the next start is not guarded", err)
		return nil
	}
	return err
}

// listAfterCrash lists the vaults of a killed run, which couldn't, while its pinned guards still enforce: they must
// not go before it succeeded. A list already there is older than every guard since: that run never finished its
// start, or failed to list only some.
func (s *leftStore) listAfterCrash(cfg *daemonconfig.Config) error {
	var roots []string
	for _, root := range s.allRoots(cfg) {
		if _, ok, err := s.ledger.VaultFiles(root); err != nil || !ok {
			roots = append(roots, root)
		}
	}
	lists, err := s.listAll(roots)
	return errors.Join(err, s.saveLists(lists))
}

// allRoots are cfg's vaults and those the last run unlocked: cfg leaves out a section whose path is missing now.
func (s *leftStore) allRoots(cfg *daemonconfig.Config) []string {
	roots := vaultRoots(cfg)
	for root := range s.dirs {
		if !slices.Contains(roots, root) {
			roots = append(roots, root)
		}
	}
	return roots
}

// listAll lists what the vaults at roots hold. Not a file vault's: it is encrypted in place, by its path.
func (s *leftStore) listAll(roots []string) (map[string][]ebpf.InodeGen, error) {
	lists := map[string][]ebpf.InodeGen{}
	var errs []error
	for _, root := range roots {
		files, isDir, err := s.list(root)
		switch {
		case errors.Is(err, ebpf.ErrDirGone):
			log.Warnf("daemon: %v", err)
		case errors.Is(err, ebpf.ErrNoInodeGen):
			log.Errorf("daemon: %v — a file taken out of the vault before the next start's guards attach is not guarded", err)
		case err != nil:
			errs = append(errs, err)
		case isDir:
			lists[root] = files
		}
	}
	return lists, errors.Join(errs...)
}

func (s *leftStore) list(root string) (files []ebpf.InodeGen, isDir bool, err error) {
	dir, err := s.vaultDir(root)
	if err != nil || dir == nil {
		return nil, false, err
	}
	defer dir.Close()
	files, err = s.listVault(dir)
	return files, true, err
}

func (s *leftStore) saveLists(lists map[string][]ebpf.InodeGen) error {
	var errs []error
	for root, files := range lists {
		if err := s.ledger.SaveVaultFiles(root, files); err != nil {
			errs = append(errs, fmt.Errorf("saving what the vault %s holds: %w", root, err))
		}
	}
	return errors.Join(errs...)
}

func vaultRoots(cfg *daemonconfig.Config) []string {
	var roots []string
	for i := range cfg.Resources {
		r := &cfg.Resources[i]
		if root := r.EncryptionRootOrPath(); r.NeedEncryption && !slices.Contains(roots, root) {
			roots = append(roots, root)
		}
	}
	return roots
}

// save writes the marks if they changed since the last save. A single-file root's save marks the old file for as
// long as it takes to free it: the counter moves, the marks don't.
func (s *leftStore) save() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return errors.New("the ledger is closed")
	}
	seq, ok, err := guard.LeftBehindSeq()
	if err == nil && (!ok || seq == s.saved) {
		return nil
	}
	if err == nil {
		var files map[string][]ebpf.InodeGen
		if files, err = guard.LeftBehindFiles(); err == nil && !maps.EqualFunc(files, s.marks, slices.Equal) {
			if err = s.ledger.SaveLeftBehind(files); err == nil {
				s.marks = files
			}
		}
	}
	if err != nil {
		return fmt.Errorf("saving the files left behind by guarded paths: %w", err)
	}
	s.saved = seq
	return nil
}

func (s *leftStore) run() {
	t := time.NewTicker(leftSaveEvery)
	defer t.Stop()
	for {
		select {
		case <-t.C:
			if err := s.save(); err != nil {
				log.Errorf("daemon: %v — after a restart their other names are not guarded", err)
			}
		case <-s.done:
			return
		}
	}
}

// close ends run, after a save in progress: the ledger is closed next.
func (s *leftStore) close() {
	s.stop.Do(func() { close(s.done) })
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closed = true
}
