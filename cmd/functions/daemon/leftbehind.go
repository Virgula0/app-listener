package daemon

import (
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"time"

	log "github.com/sirupsen/logrus"

	"github.com/Virgula0/app-listener/internal/binledger"
	"github.com/Virgula0/app-listener/internal/guard"
	ebpf "github.com/Virgula0/app-listener/internal/infrastructure"
)

// leftSaveEvery bounds what a crash loses. A tick with nothing new is one map lookup.
const leftSaveEvery = 5 * time.Second

// leftStore keeps the guards' left-behind marks (guard.LeftBehindFiles) in the ledger, so they hold over
// a restart.
type leftStore struct {
	ledger *binledger.Ledger
	done   chan struct{}
	stop   sync.Once

	mu     sync.Mutex
	saved  uint64 // guard.LeftBehindSeq at the last save
	closed bool
}

func newLeftStore(l *binledger.Ledger) *leftStore {
	return &leftStore{ledger: l, done: make(chan struct{})}
}

// at returns the files saved for path; below adds those of every path under it.
func (s *leftStore) at(path string, below bool) ([]ebpf.InodeGen, error) {
	all, err := s.ledger.LeftBehind()
	if err != nil {
		return nil, fmt.Errorf("reading the files %s left behind: %w", path, err)
	}
	path = filepath.Clean(path)
	files := all[path]
	if below {
		for p, list := range all {
			if strings.HasPrefix(p, path+"/") {
				files = append(files, list...)
			}
		}
	}
	return files, nil
}

// save writes the marks if they changed since the last save.
func (s *leftStore) save() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return
	}
	seq, ok, err := guard.LeftBehindSeq()
	if err == nil && (!ok || seq == s.saved) {
		return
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
		return
	}
	s.saved = seq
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
