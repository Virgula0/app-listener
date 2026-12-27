package daemon

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Virgula0/app-listener/internal/daemonconfig"
	"github.com/Virgula0/app-listener/internal/install"
)

// A version installed while a reload rebuilds the watches must still ask for a refresh.
func TestCatalogWatchRebuildLosesNoVersion(t *testing.T) {
	root := t.TempDir()
	r, err := newCatalogRefresher("", install.Current(), &daemonconfig.Config{}, nil, &fakeCatalogs{}, func() {}, func() bool { return false })
	if err != nil {
		t.Fatal(err)
	}
	r.listUsers = func() ([]install.User, error) { return nil, nil }
	r.refreshes.stop() // only the recorded cause is read
	r.resyncs.stop()
	r.plan = []*watchPattern{newWatchPattern(filepath.Join(root, "app-*", "bin"), true, false)}
	go r.watchLoop()
	defer r.stop()

	asked := func() bool {
		r.mu.Lock()
		defer r.mu.Unlock()
		n := r.causes
		r.cause, r.causes = "", 0
		return n > 0
	}
	time.Sleep(200 * time.Millisecond)
	for i := range 300 {
		dir := filepath.Join(root, fmt.Sprintf("app-%d", i))
		r.poke()
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "bin"), nil, 0o700); err != nil {
			t.Fatal(err)
		}
		seen := false
		for end := time.Now().Add(2 * time.Second); !seen && time.Now().Before(end); time.Sleep(time.Millisecond) {
			seen = asked()
		}
		if !seen {
			t.Fatalf("version %d, installed during a rebuild, went unnoticed", i)
		}
		if err := os.RemoveAll(dir); err != nil {
			t.Fatal(err)
		}
		time.Sleep(2 * time.Millisecond)
		asked()
	}
}
