package collector

import (
	"fmt"
	"os"
	"sort"
	"sync"
	"time"

	log "github.com/sirupsen/logrus"
	"golang.org/x/sys/unix"

	"github.com/Virgula0/app-listener/internal/forensics"
	"github.com/Virgula0/app-listener/internal/guard"
	ebpf "github.com/Virgula0/app-listener/internal/infrastructure"
)

const (
	// maxNetExes is networkmonitor.bpf.c's watch_exe_inodes max_entries.
	maxNetExes = 64
	// netRestartDelay coalesces new exes into one network-probe restart.
	netRestartDelay = 200 * time.Millisecond
	// maxExecNames bounds netWatch's exec-path memory.
	maxExecNames = 4096
	// netHandoverDrain is how long a replaced network monitor keeps delivering what it read before
	// the handover boundary.
	netHandoverDrain = 500 * time.Millisecond
)

// netWatch picks the exes the network probes watch: those of processes that touched a resource
// (any guard event on it, or a denial anywhere), and the exes their descendants exec afterwards (a
// stealer's `curl` never touches a resource itself). The kernel table holds 64; an exe that
// doesn't fit degrades the segment (ProbeNetworkFull). Observation only: the set never reaches a
// guard.
type netWatch struct {
	r *run

	mu      sync.Mutex
	exes    map[forensics.InodeKey]string // real key -> a path naming that inode
	tainted map[uint32]bool
	// execNames: exec'd paths by real key (lineage), and keys wanted before a path was known: a
	// short-lived reader is gone from /proc by the time its guard event is read.
	execNames map[forensics.InodeKey]string
	unnamed   map[forensics.InodeKey]bool
	full      bool
	failed    bool
	pending   *time.Timer
	cur       *netFeed
	feeds     []*netFeed // not yet closed
	stopped   bool
	restarts  sync.Mutex // serializes restart; never held with mu across Engines.Network
}

// netFeed is one running network monitor and the KTime window it is authoritative for.
type netFeed struct {
	src NetSource
	// from: before it, the previous feed reports the exes it watched (old).
	from uint64
	old  map[forensics.InodeKey]bool
	mine map[forensics.InodeKey]bool
	mu   sync.Mutex
	// until: KTime from which a newer feed reports; 0 while this is the newest.
	until uint64
	done  chan struct{}
}

func newNetWatch(r *run) *netWatch {
	return &netWatch{r: r, exes: map[forensics.InodeKey]string{}, tainted: map[uint32]bool{},
		execNames: map[forensics.InodeKey]string{}, unnamed: map[forensics.InodeKey]bool{}}
}

// touch: pid touched a resource while running exe (the kernel-reported key).
func (w *netWatch) touch(pid uint32, exe forensics.InodeKey) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.stopped {
		return
	}
	w.tainted[pid] = true
	w.addLocked(exe, pid, "")
}

func (w *netWatch) lineage(ev *ebpf.LineageEvent) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.stopped {
		return
	}
	switch ev.Type {
	case ebpf.LineageFork:
		if w.tainted[ev.PPID] {
			w.tainted[ev.PID] = true
		}
	case ebpf.LineageExec:
		exe := forensics.InodeKey{Dev: ev.ExeDev, Ino: ev.ExeIno}
		if ev.ExecName != "" && ev.ExecName[0] == '/' {
			if len(w.execNames) >= maxExecNames {
				clear(w.execNames)
			}
			w.execNames[realKey(exe)] = ev.ExecName
		}
		if w.tainted[ev.PID] || w.unnamed[realKey(exe)] {
			w.addLocked(exe, ev.PID, ev.ExecName)
		}
	case ebpf.LineageExit:
		delete(w.tainted, ev.PID)
	}
}

func realKey(k forensics.InodeKey) forensics.InodeKey {
	r := guard.GuardInodeKey{Dev: k.Dev, Ino: k.Ino}.Real()
	return forensics.InodeKey{Dev: r.Dev, Ino: r.Ino}
}

func (w *netWatch) addLocked(exe forensics.InodeKey, pid uint32, hint string) {
	if exe.IsZero() {
		return
	}
	exe = realKey(exe)
	if _, ok := w.exes[exe]; ok {
		return
	}
	path := pathOfInode(exe, pid, hint, w.execNames[exe])
	if path == "" {
		if len(w.unnamed) < maxExecNames {
			w.unnamed[exe] = true // named by a later exec, if any
		}
		return
	}
	delete(w.unnamed, exe)
	if len(w.exes) >= maxNetExes {
		if !w.full {
			w.full = true
			go w.r.degrade(ProbeNetworkFull, fmt.Errorf("%d exes already watched", maxNetExes))
		}
		return
	}
	w.exes[exe] = path
	if w.pending == nil {
		w.pending = time.AfterFunc(netRestartDelay, w.restart)
	}
}

// pathOfInode names exe by a path whose stat is that very inode: the network monitor keys by
// stat, so a path naming anything else would watch the wrong binary.
func pathOfInode(exe forensics.InodeKey, pid uint32, hints ...string) string {
	cands := []string{}
	if target, err := os.Readlink(fmt.Sprintf("/proc/%d/exe", pid)); err == nil {
		cands = append(cands, target)
	}
	for _, h := range hints {
		if h != "" && h[0] == '/' {
			cands = append(cands, h)
		}
	}
	for _, p := range cands {
		dev, ino, err := ebpf.StatInode(p)
		if err == nil && dev == exe.Dev && ino == exe.Ino {
			return p
		}
	}
	return ""
}

// restart replaces the network monitor with one watching the current set. The new one attaches
// first; from a boot-clock boundary on it alone reports, before it only for newly added exes, so
// the handover neither loses nor duplicates an event.
func (w *netWatch) restart() {
	w.restarts.Lock()
	defer w.restarts.Unlock()
	w.mu.Lock()
	w.pending = nil
	if w.stopped {
		w.mu.Unlock()
		return
	}
	paths := make([]string, 0, len(w.exes))
	next := make(map[forensics.InodeKey]bool, len(w.exes))
	for k, p := range w.exes {
		paths = append(paths, p)
		next[k] = true
	}
	prev := w.cur
	w.mu.Unlock()
	sort.Strings(paths)

	began := time.Now()
	src, err := w.r.c.cfg.Engines.Network(paths)
	if err != nil {
		w.attachFailed(err)
		return
	}
	feed := &netFeed{src: src, from: bootNow(), mine: next, done: make(chan struct{})}
	if prev != nil {
		feed.old = prev.mine
		prev.mu.Lock()
		prev.until = feed.from
		prev.mu.Unlock()
	}

	w.mu.Lock()
	if w.stopped {
		w.mu.Unlock()
		src.Stop()
		return
	}
	w.cur = feed
	w.feeds = append(w.feeds, feed)
	w.r.pumps.Go(func() { w.r.pumpNet(feed) })
	w.mu.Unlock()
	log.Infof("forensics: network probes watch %d exe(s) (attached in %s)", len(paths),
		time.Since(began).Round(time.Millisecond))

	if prev != nil {
		time.AfterFunc(netHandoverDrain, prev.close)
	}
}

// attachFailed degrades the segment on the first network attach failure only.
func (w *netWatch) attachFailed(err error) {
	w.mu.Lock()
	first := !w.failed
	w.failed = true
	w.mu.Unlock()
	if first {
		w.r.degrade(ProbeNetwork, err)
	}
}

// keep reports whether this feed is the one to record ev (see restart).
func (f *netFeed) keep(ev *ebpf.NetEvent) bool {
	if ev.KTime == 0 {
		return true
	}
	f.mu.Lock()
	until := f.until
	f.mu.Unlock()
	if until != 0 && ev.KTime >= until {
		return false
	}
	if ev.KTime < f.from && f.old[realKey(forensics.InodeKey{Dev: ev.ExeDev, Ino: ev.ExeIno})] {
		return false
	}
	return true
}

func (f *netFeed) close() {
	f.mu.Lock()
	defer f.mu.Unlock()
	select {
	case <-f.done:
	default:
		f.src.Stop()
		close(f.done)
	}
}

func (w *netWatch) stop() {
	w.mu.Lock()
	w.stopped = true
	if w.pending != nil {
		w.pending.Stop()
		w.pending = nil
	}
	w.mu.Unlock()
	w.restarts.Lock() // an in-flight restart has added its pump or stopped its source
	defer w.restarts.Unlock()
	w.mu.Lock()
	feeds := w.feeds
	w.feeds = nil
	w.mu.Unlock()
	for _, f := range feeds {
		f.close()
	}
}

func (r *run) pumpNet(f *netFeed) {
	handle := func(ev *ebpf.NetEvent) {
		if ev.PID != r.selfPID && f.keep(ev) {
			rec := FromNetEvent(ev, r.env)
			r.emit(&rec)
		}
	}
	events := f.src.Events()
	for {
		select {
		case ev := <-events:
			handle(&ev)
		case <-f.done:
			drain(events, handle)
			return
		case <-r.stop:
			drain(events, handle)
			return
		}
	}
}

// bootNow is CLOCK_BOOTTIME (ns), the clock NetEvent.KTime uses.
func bootNow() uint64 {
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_BOOTTIME, &ts); err != nil {
		return 0
	}
	return uint64(ts.Nano()) //nolint:gosec // boot time is positive
}
