package daemon

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/sys/unix"

	"github.com/Virgula0/app-listener/internal/daemonconfig"
	"github.com/Virgula0/app-listener/internal/install"
)

// fakeInotify hands out one watch descriptor per path, like inotify does per inode.
type fakeInotify struct {
	wds     map[string]int32
	removed []int32
	now     time.Time
}

func newFakeInotify() *fakeInotify {
	return &fakeInotify{wds: map[string]int32{}, now: time.Unix(1000, 0)}
}

func (f *fakeInotify) set() *watchSet {
	return newWatchSet(func(p string) (int32, error) {
		if _, err := os.Stat(p); err != nil {
			return 0, err
		}
		if wd, ok := f.wds[p]; ok {
			return wd, nil
		}
		wd := int32(len(f.wds) + 1) //nolint:gosec // test
		f.wds[p] = wd
		return wd, nil
	}, func(wd int32) { f.removed = append(f.removed, wd) }, func() time.Time { return f.now })
}

func TestWatchSetBinaryWriteTriggersNotMkdir(t *testing.T) {
	root := filepath.Join(t.TempDir(), ".config", "discord")
	mkdirs(t, root)
	fi := newFakeInotify()
	s := fi.set()
	s.build([]*watchPattern{newWatchPattern(filepath.Join(root, "*", "Discord"), true, false)})

	mkdirs(t, filepath.Join(root, "0.0.2"))
	s.handle(fi.wds[root], unix.IN_CREATE|unix.IN_ISDIR, "0.0.2")
	if r, _, _ := s.take(); r {
		t.Fatal("a new version dir alone must not trigger a refresh")
	}
	vdir := fi.wds[filepath.Join(root, "0.0.2")]
	if vdir == 0 {
		t.Fatal("the new version dir must be followed")
	}
	s.handle(vdir, unix.IN_CREATE, "Discord")
	if r, _, _ := s.take(); r {
		t.Fatal("creating the binary must not trigger before its write completes")
	}
	s.handle(vdir, unix.IN_CLOSE_WRITE, "Other")
	if r, _, _ := s.take(); r {
		t.Fatal("a name the pattern does not match must not trigger")
	}
	s.handle(vdir, unix.IN_CLOSE_WRITE, "Discord")
	// The re-sync too: an in-place update (same path) changes no config line for the refresh.
	if r, rs, _ := s.take(); !r || !rs {
		t.Fatalf("a completed write of the binary in a home pattern: refresh=%v resync=%v, want both", r, rs)
	}
}

// An updater re-pointing its link by unlink + symlink() emits IN_CREATE only; a regular file's
// IN_CREATE still waits for its write.
func TestWatchSetSymlinkCreateTriggers(t *testing.T) {
	bin := filepath.Join(t.TempDir(), ".local", "bin")
	mkdirs(t, bin)
	fi := newFakeInotify()
	s := fi.set()
	s.build([]*watchPattern{newWatchPattern(filepath.Join(bin, "claude"), true, false)})

	if err := os.WriteFile(filepath.Join(bin, "claude"), nil, 0o755); err != nil {
		t.Fatal(err)
	}
	s.handle(fi.wds[bin], unix.IN_CREATE, "claude")
	if r, rs, _ := s.take(); r || rs {
		t.Fatal("a regular file's IN_CREATE must not trigger before its write completes")
	}
	if err := os.Remove(filepath.Join(bin, "claude")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../share/claude/versions/2", filepath.Join(bin, "claude")); err != nil {
		t.Fatal(err)
	}
	s.handle(fi.wds[bin], unix.IN_CREATE, "claude")
	if r, rs, _ := s.take(); !r || !rs {
		t.Fatalf("a symlink created at the binary's name: refresh=%v resync=%v, want both", r, rs)
	}
}

func TestWatchSetVersionDirMovedInWhole(t *testing.T) {
	root := filepath.Join(t.TempDir(), "discord")
	mkdirs(t, root, filepath.Join(root, "0.0.3"))
	if err := os.WriteFile(filepath.Join(root, "0.0.3", "Discord"), nil, 0o755); err != nil {
		t.Fatal(err)
	}
	fi := newFakeInotify()
	s := fi.set()
	s.build([]*watchPattern{newWatchPattern(filepath.Join(root, "*", "Discord"), true, false)})
	s.handle(fi.wds[root], unix.IN_MOVED_TO|unix.IN_ISDIR, "0.0.3")
	if r, _, _ := s.take(); !r {
		t.Fatal("a version dir moved in with its binary must trigger a refresh")
	}
}

func TestWatchSetSystemBinaryRenameTriggersResync(t *testing.T) {
	bin := filepath.Join(t.TempDir(), "usr", "bin")
	mkdirs(t, bin)
	fi := newFakeInotify()
	s := fi.set()
	s.build([]*watchPattern{newWatchPattern(filepath.Join(bin, "ssh"), false, false)})
	s.handle(fi.wds[bin], unix.IN_CLOSE_WRITE, "ssh.pacnew")
	if r, rs, _ := s.take(); r || rs {
		t.Fatal("the package manager's temp file must not trigger")
	}
	s.handle(fi.wds[bin], unix.IN_MOVED_TO, "ssh")
	if r, rs, _ := s.take(); r || !rs {
		t.Fatalf("a rename onto a whitelisted system binary: refresh=%v resync=%v, want resync only", r, rs)
	}
}

func TestWatchSetMissingRootWatchesDeepestAncestor(t *testing.T) {
	home := t.TempDir()
	fi := newFakeInotify()
	s := fi.set()
	s.build([]*watchPattern{newWatchPattern(filepath.Join(home, ".local", "bin", "claude"), true, false)})
	if fi.wds[home] == 0 {
		t.Fatalf("the deepest existing ancestor must be watched, got %v", fi.wds)
	}
	mkdirs(t, filepath.Join(home, ".local", "bin"))
	s.handle(fi.wds[home], unix.IN_CREATE|unix.IN_ISDIR, ".local")
	if fi.wds[filepath.Join(home, ".local", "bin")] == 0 {
		t.Fatal("a fixed component created after the watch must be followed down (mkdir -p)")
	}
	s.handle(fi.wds[filepath.Join(home, ".local", "bin")], unix.IN_MOVED_TO, "claude")
	if r, _, _ := s.take(); !r {
		t.Fatal("the binary landing in the created chain must trigger")
	}
}

func TestWatchSetFloodIsCapped(t *testing.T) {
	root := t.TempDir()
	fi := newFakeInotify()
	s := fi.set()
	s.build([]*watchPattern{newWatchPattern(filepath.Join(root, "*", "Discord"), true, false)})
	for i := range maxTempWatches + 50 {
		name := fmt.Sprintf("junk%d", i)
		mkdirs(t, filepath.Join(root, name))
		s.handle(fi.wds[root], unix.IN_CREATE|unix.IN_ISDIR, name)
	}
	if s.count[watchTemp] > maxTempWatches {
		t.Fatalf("%d temporary watches, cap %d", s.count[watchTemp], maxTempWatches)
	}
	if r, _, _ := s.take(); !r {
		t.Fatal("past the cap a new directory must fall back to a rescan")
	}
}

func TestWatchSetOverflowRescansAndRebuilds(t *testing.T) {
	s := newFakeInotify().set()
	s.handle(-1, unix.IN_Q_OVERFLOW, "")
	if r, rs, b := s.take(); !r || !rs || !b {
		t.Fatalf("overflow: refresh=%v resync=%v rebuild=%v, want all", r, rs, b)
	}
}

// A followed directory still there after the TTL (an app installed while the daemon runs) stays
// watched: its next update lands inside it.
func TestWatchSetFollowedDirectoryOutlivesTTL(t *testing.T) {
	root := t.TempDir()
	fi := newFakeInotify()
	s := fi.set()
	s.build([]*watchPattern{newWatchPattern(filepath.Join(root, "*", "Discord"), true, false)})
	v1 := filepath.Join(root, "v1")
	mkdirs(t, v1)
	s.handle(fi.wds[root], unix.IN_CREATE|unix.IN_ISDIR, "v1")
	fi.now = fi.now.Add(tempWatchTTL + time.Second)
	s.expire()
	if s.count[watchTemp] != 0 || s.count[watchGlob] != 1 || len(fi.removed) != 0 {
		t.Fatalf("after the TTL: counts=%v removed=%v, want v1 kept", s.count, fi.removed)
	}
	s.handle(fi.wds[v1], unix.IN_MOVED_TO, "Discord")
	if r, _, _ := s.take(); !r {
		t.Fatal("an update inside a directory followed past its TTL must trigger")
	}
}

// Steam's runtime: pv-runtime/<existing>/steamrt3c_platform_<new>/... appears below a glob level that
// already existed when the watch was built.
func TestWatchSetExistingGlobLevelsAreWatched(t *testing.T) {
	root := t.TempDir()
	runtime := filepath.Join(root, "steam-runtime-steamrt")
	mkdirs(t, filepath.Join(runtime, "steamrt3c_platform_1", "files", "libexec"))
	mkdirs(t, filepath.Join(runtime, "var"))
	fi := newFakeInotify()
	s := fi.set()
	s.build([]*watchPattern{newWatchPattern(
		filepath.Join(root, "*", "steamrt3c_platform_*", "files", "libexec", "lsof"), true, false)})
	if fi.wds[filepath.Join(runtime, "var")] != 0 {
		t.Error("a directory no component matches must not be watched")
	}
	if fi.wds[filepath.Join(runtime, "steamrt3c_platform_1", "files", "libexec")] == 0 {
		t.Error("an existing match's own directory must be watched: a binary replaced there")
	}
	next := filepath.Join(runtime, "steamrt3c_platform_2")
	mkdirs(t, filepath.Join(next, "files", "libexec"))
	s.handle(fi.wds[runtime], unix.IN_CREATE|unix.IN_ISDIR, "steamrt3c_platform_2")
	s.handle(fi.wds[filepath.Join(next, "files", "libexec")], unix.IN_CLOSE_WRITE, "lsof")
	if r, rs, _ := s.take(); !r || !rs {
		t.Fatalf("the new runtime's lsof: refresh=%v resync=%v, want both", r, rs)
	}
}

// Only a root going away needs a rebuild: apps delete directories below a glob all the time, and the
// parent's watch sees them return.
func TestWatchSetGlobDirRemovalKeepsTheWatch(t *testing.T) {
	root := t.TempDir()
	v1 := filepath.Join(root, "v1")
	mkdirs(t, v1)
	fi := newFakeInotify()
	s := fi.set()
	s.build([]*watchPattern{newWatchPattern(filepath.Join(root, "*", "Discord"), true, false)})
	s.handle(fi.wds[v1], unix.IN_IGNORED, "")
	if _, _, b := s.take(); b || s.count[watchGlob] != 0 {
		t.Fatalf("rebuild=%v counts=%v, want the one watch dropped", b, s.count)
	}
	s.handle(fi.wds[root], unix.IN_IGNORED, "")
	if _, _, b := s.take(); !b {
		t.Fatal("a root going away must rebuild")
	}
}

// inotify follows an inode: a directory moved away keeps reporting under its old path.
func TestWatchSetGlobDirMovedAwayIsDropped(t *testing.T) {
	root := t.TempDir()
	mkdirs(t, filepath.Join(root, "v1", "bin"))
	fi := newFakeInotify()
	s := fi.set()
	s.build([]*watchPattern{newWatchPattern(filepath.Join(root, "*", "bin", "app"), true, false)})
	s.handle(fi.wds[root], unix.IN_MOVED_FROM|unix.IN_ISDIR, "v1")
	if len(s.dirs) != 1 || s.count[watchGlob] != 0 || len(fi.removed) != 2 {
		t.Fatalf("dirs=%d counts=%v removed=%v, want only the root left", len(s.dirs), s.count, fi.removed)
	}
}

// A FIFO swapped in for a directory must not block the watcher.
func TestReadDirRefusesFIFO(t *testing.T) {
	fifo := filepath.Join(t.TempDir(), "v1")
	if err := unix.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	done := make(chan int, 1)
	go func() { done <- len(readDir(fifo, 8)) }()
	select {
	case n := <-done:
		if n != 0 {
			t.Fatalf("%d entries in a FIFO", n)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("opening a FIFO blocks")
	}
}

func TestWatchSetExistingGlobDirsAreCapped(t *testing.T) {
	root := t.TempDir()
	for i := range maxGlobWatches + 50 {
		mkdirs(t, filepath.Join(root, fmt.Sprintf("junk%d", i)))
	}
	fi := newFakeInotify()
	s := fi.set()
	s.build([]*watchPattern{newWatchPattern(filepath.Join(root, "*", "Discord"), true, false)})
	if s.count[watchGlob] > maxGlobWatches {
		t.Fatalf("%d glob watches, cap %d", s.count[watchGlob], maxGlobWatches)
	}
	if r, _, _ := s.take(); !r {
		t.Fatal("past the cap the set must ask for a rescan")
	}
	mkdirs(t, filepath.Join(root, "v2"))
	s.handle(fi.wds[root], unix.IN_CREATE|unix.IN_ISDIR, "v2")
	s.handle(fi.wds[filepath.Join(root, "v2")], unix.IN_CLOSE_WRITE, "Discord")
	if r, _, _ := s.take(); !r {
		t.Fatal("a new version must still be followed when the glob watches are full")
	}
}

func TestWatchSetLibDirAppearanceTriggers(t *testing.T) {
	root := t.TempDir()
	mkdirs(t, filepath.Join(root, "Proton 9", "files"))
	fi := newFakeInotify()
	s := fi.set()
	s.build([]*watchPattern{newWatchPattern(filepath.Join(root, "Proton*", "files", "lib"), true, true)})
	s.handle(fi.wds[root], unix.IN_CREATE|unix.IN_ISDIR, "Proton 9")
	mkdirs(t, filepath.Join(root, "Proton 9", "files", "lib"))
	s.handle(fi.wds[filepath.Join(root, "Proton 9", "files")], unix.IN_CREATE|unix.IN_ISDIR, "lib")
	if r, _, _ := s.take(); !r {
		t.Fatal("a lib dir appearing must trigger the refresh that adopts it")
	}
}

// An updater removing an old version after the new one was admitted must schedule the refresh that
// drops its lines and lib_dir section; nothing ever arrives then.
func TestWatchSetHomeDepartureTriggersRefresh(t *testing.T) {
	root := filepath.Join(t.TempDir(), "discord")
	mkdirs(t, root)
	fi := newFakeInotify()
	s := fi.set()
	s.build([]*watchPattern{
		newWatchPattern(filepath.Join(root, "app-*", "Discord"), true, false),
		newWatchPattern(filepath.Join(root, "app-*"), true, true),
	})
	s.handle(fi.wds[root], unix.IN_DELETE|unix.IN_ISDIR, "SingletonLock")
	if r, rs, _ := s.take(); r || rs {
		t.Fatal("a name no pattern matches must not trigger")
	}
	s.handle(fi.wds[root], unix.IN_DELETE|unix.IN_ISDIR, "app-1.0.166")
	if r, rs, _ := s.take(); !r || rs {
		t.Fatalf("an old version dir deleted: refresh=%v resync=%v, want refresh only", r, rs)
	}
	s.handle(fi.wds[root], unix.IN_MOVED_FROM|unix.IN_ISDIR, "app-1.0.167")
	if r, _, _ := s.take(); !r {
		t.Fatal("an old version dir moved away must trigger the refresh")
	}
}

func TestWatchSetSystemDepartureDoesNotTrigger(t *testing.T) {
	bin := filepath.Join(t.TempDir(), "usr", "bin")
	mkdirs(t, bin)
	fi := newFakeInotify()
	s := fi.set()
	s.build([]*watchPattern{newWatchPattern(filepath.Join(bin, "ssh"), false, false)})
	s.handle(fi.wds[bin], unix.IN_DELETE, "ssh")
	if r, rs, _ := s.take(); r || rs {
		t.Fatalf("a removed system binary has nothing to admit: refresh=%v resync=%v", r, rs)
	}
}

func TestDebouncerCoalescesAndBoundsWait(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var runs atomic.Int32
		d := &debouncer{quiet: 50 * time.Millisecond, maxWait: 200 * time.Millisecond, minGap: 0,
			fire: func() { runs.Add(1) }}
		defer d.stop()
		start := time.Now()
		for time.Since(start) < 400*time.Millisecond {
			d.poke()
			time.Sleep(10 * time.Millisecond)
		}
		time.Sleep(100 * time.Millisecond)
		if n := runs.Load(); n < 2 || n > 4 {
			t.Fatalf("400ms of constant pokes ran %d time(s): want a run per maxWait, not one per poke or none", n)
		}
	})
}

func TestDebouncerMinGap(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var runs atomic.Int32
		d := &debouncer{quiet: time.Millisecond, maxWait: time.Millisecond, minGap: 300 * time.Millisecond,
			fire: func() { runs.Add(1) }}
		defer d.stop()
		d.now()
		time.Sleep(50 * time.Millisecond)
		d.now()
		time.Sleep(100 * time.Millisecond)
		if n := runs.Load(); n != 1 {
			t.Fatalf("a second run within minGap: %d runs, want 1", n)
		}
		time.Sleep(300 * time.Millisecond)
		if n := runs.Load(); n != 2 {
			t.Fatalf("the deferred run must happen after minGap: %d runs, want 2", n)
		}
	})
}

func TestDebouncerPendingCoversWaitAndRun(t *testing.T) {
	release := make(chan struct{})
	var ran atomic.Int32
	d := &debouncer{quiet: 20 * time.Millisecond, maxWait: time.Second, minGap: 0,
		fire: func() { ran.Add(1); <-release }}
	defer d.stop()
	if d.pending() {
		t.Fatal("idle: nothing pending")
	}
	d.poke()
	if !d.pending() {
		t.Fatal("a scheduled run must count as pending")
	}
	for ran.Load() == 0 {
		time.Sleep(5 * time.Millisecond)
	}
	if !d.pending() {
		t.Fatal("a running run must count as pending")
	}
	close(release)
	deadline := time.Now().Add(time.Second)
	for d.pending() && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if d.pending() {
		t.Fatal("pending after the run finished")
	}
}

func TestLogRefreshChange(t *testing.T) {
	var b bytes.Buffer
	logRefreshChange(&b, install.SectionChange{Section: "/h/.config/discord", Admitted: []string{"/a", "/b"}})
	want := "<6>DAEMON catalog-refresh  resource=/h/.config/discord  admitted=/a,/b  dropped=-\n"
	if b.String() != want {
		t.Fatalf("got %q, want %q", b.String(), want)
	}
}

// Below a pattern's last level only a departure holding a configured path asks for a refresh: a
// Chromium temp file renamed inside ~/.config/discord leaves no line to drop.
func TestWatchSetIntermediateDepartureNeedsConfiguredPath(t *testing.T) {
	root := filepath.Join(t.TempDir(), "discord")
	mkdirs(t, root)
	fi := newFakeInotify()
	s := fi.set()
	s.configured = configuredUnder(&daemonconfig.Config{Resources: []daemonconfig.Resource{{
		Path: root, Binaries: []daemonconfig.BinaryRule{{Path: filepath.Join(root, "0.0.172", "Discord")}},
	}}})
	s.build([]*watchPattern{newWatchPattern(filepath.Join(root, "*", "Discord"), true, false)})

	s.handle(fi.wds[root], unix.IN_MOVED_FROM, "Preferences.tmp")
	s.handle(fi.wds[root], unix.IN_DELETE|unix.IN_ISDIR, "0.0.170")
	if r, rs, _ := s.take(); r || rs {
		t.Fatal("a departure holding no configured path must not trigger")
	}
	s.handle(fi.wds[root], unix.IN_DELETE|unix.IN_ISDIR, "0.0.172")
	if r, _, _ := s.take(); !r {
		t.Fatal("the version dir of a configured line removed must trigger the refresh")
	}
	if cause, n := s.takeCause(); n != 1 || cause != filepath.Join(root, "0.0.172")+" (removed or moved away)" {
		t.Fatalf("cause = %q (%d)", cause, n)
	}
}

func TestWatchSetRecordsFirstCause(t *testing.T) {
	root := filepath.Join(t.TempDir(), "discord")
	mkdirs(t, filepath.Join(root, "0.0.2"))
	fi := newFakeInotify()
	s := fi.set()
	s.build([]*watchPattern{newWatchPattern(filepath.Join(root, "*", "Discord"), true, false)})
	s.handle(fi.wds[root], unix.IN_CREATE|unix.IN_ISDIR, "0.0.2")
	dir := fi.wds[filepath.Join(root, "0.0.2")]
	s.handle(dir, unix.IN_CLOSE_WRITE, "Discord")
	s.handle(dir, unix.IN_MOVED_TO, "Discord")
	cause, n := s.takeCause()
	if want := filepath.Join(root, "0.0.2", "Discord") + " (binary written)"; cause != want || n != 2 {
		t.Fatalf("cause = %q (%d), want %q (2)", cause, n, want)
	}
	if cause, n := s.takeCause(); cause != "" || n != 0 {
		t.Fatalf("takeCause must clear: %q %d", cause, n)
	}
}

func TestConfiguredUnder(t *testing.T) {
	in := configuredUnder(&daemonconfig.Config{Resources: []daemonconfig.Resource{{
		Path:     "/h/.config/discord",
		Binaries: []daemonconfig.BinaryRule{{Path: "/h/s/ubuntu12_32/steam", Link: "/h/s/bin/steam"}},
	}}})
	for path, want := range map[string]bool{
		"/h/s/ubuntu12_32": true, "/h/s/ubuntu12_3": false, "/h/s/bin": true, "/h/s/bin/steam": true,
		"/h/.config/discord": true, "/h/.config": true, "/h/s/steam.pid": false,
	} {
		if got := in(path); got != want {
			t.Errorf("configuredUnder(%s) = %v, want %v", path, got, want)
		}
	}
}
