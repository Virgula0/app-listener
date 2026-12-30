package daemon

import (
	"os"
	"slices"
	"sync"
	"time"

	log "github.com/sirupsen/logrus"

	"github.com/Virgula0/app-listener/internal/binledger"
	"github.com/Virgula0/app-listener/internal/daemonconfig"
	"github.com/Virgula0/app-listener/internal/guard"
	ebpf "github.com/Virgula0/app-listener/internal/infrastructure"
)

// leftSaveEvery bounds what a crash loses. A tick with nothing new is one map lookup.
const leftSaveEvery = 5 * time.Second

// leftStore keeps the guards' left-behind marks (guard.LeftBehindFiles) in the ledger, so they hold over
// a restart, and between two runs what each vault holds (guard.WithVaultFiles).
type leftStore struct {
	ledger *binledger.Ledger
	// listVault is guard.LockedVaultFiles; a test's own.
	listVault func(root string) ([]ebpf.InodeGen, error)
	done      chan struct{}
	stop      sync.Once

	mu      sync.Mutex
	saved   uint64 // guard.LeftBehindSeq at the last save
	started bool   // noteStarted
	closed  bool
}

func newLeftStore(l *binledger.Ledger) *leftStore {
	return &leftStore{ledger: l, listVault: guard.LockedVaultFiles, done: make(chan struct{})}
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
	if !s.save() {
		return // the lists stay: they are all that tells
	}
	for _, root := range vaultRoots(cfg) {
		if err := s.ledger.DropVaultFiles(root); err != nil {
			log.Errorf("daemon: %v — a file an app moves out of %s from now on may be denied after a crash", err, root)
		}
	}
}

// beforeDetach is the usecase's WithBeforeDetach. The vaults of a start that failed keep their lists: this run
// may not have compared them yet.
func (s *leftStore) beforeDetach(roots []string) {
	s.mu.Lock()
	started := s.started
	s.mu.Unlock()
	lists := map[string][]ebpf.InodeGen{}
	for _, root := range roots {
		if started {
			s.list(root, lists)
		}
	}
	// The marks after the walk, so a file deleted in between is in one of the two.
	if s.save() {
		s.saveLists(lists)
	}
}

// listAfterCrash lists the vaults of a killed run, which couldn't, while its pinned guards still enforce. A list
// already there is older than every guard since: that run never finished its start.
func (s *leftStore) listAfterCrash(cfg *daemonconfig.Config) {
	lists := map[string][]ebpf.InodeGen{}
	for _, root := range vaultRoots(cfg) {
		if _, ok, err := s.ledger.VaultFiles(root); err != nil || !ok {
			s.list(root, lists)
		}
	}
	s.saveLists(lists)
}

const unlistedVault = "a file taken out of it before the next start's guards attach is not guarded"

// list adds root's files to lists. Not a file vault's: it is encrypted in place, by its path.
func (s *leftStore) list(root string, lists map[string][]ebpf.InodeGen) {
	if info, err := os.Stat(root); err == nil && !info.IsDir() {
		return
	}
	files, err := s.listVault(root)
	if err != nil {
		log.Errorf("daemon: %v — %s", err, unlistedVault)
		return
	}
	lists[root] = files
}

func (s *leftStore) saveLists(lists map[string][]ebpf.InodeGen) {
	for root, files := range lists {
		if err := s.ledger.SaveVaultFiles(root, files); err != nil {
			log.Errorf("daemon: saving what the vault %s holds: %v — %s", root, err, unlistedVault)
		}
	}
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

// save writes the marks if they changed since the last save; false when it couldn't.
func (s *leftStore) save() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return false
	}
	seq, ok, err := guard.LeftBehindSeq()
	if err == nil && (!ok || seq == s.saved) {
		return true
	}
	if err == nil {
		var files map[string][]ebpf.InodeGen
		if files, err = guard.LeftBehindFiles(); err == nil {
			err = s.ledger.SaveLeftBehind(files)
		}
	}
	if err != nil {
		log.Errorf("daemon: saving the files left behind by guarded paths: %v — after a restart their "+
			"other names are not guarded", err)
		return false
	}
	s.saved = seq
	return true
}

func (s *leftStore) run() {
	t := time.NewTicker(leftSaveEvery)
	defer t.Stop()
	for {
		select {
		case <-t.C:
			s.save()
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
