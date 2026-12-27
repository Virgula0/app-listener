package collector

import (
	"errors"
	"fmt"
	"sync"

	"github.com/Virgula0/app-listener/internal/forensics"
	"github.com/Virgula0/app-listener/internal/guard"
	ebpf "github.com/Virgula0/app-listener/internal/infrastructure"
)

// NetWatchCapacity is how many exes a segment watches: the size the engine gives the network
// probes' watch table (networkmonitor.WithWatchCapacity). Exes are never evicted, since re-adding
// one after it was evicted would miss its next first connect.
const NetWatchCapacity = 4096

// netWatch picks the exes the network probes watch: those of processes that touched a resource
// (any guard event on it, or a denial anywhere), and the exes their descendants exec afterwards (a
// stealer's `curl` never touches a resource itself). Exes are the kernel's dev:ino keys, written
// into the running probes' table: no path is involved, so a memfd or deleted exe is watched too.
// What can't be watched degrades the segment. Observation only: the set never reaches a guard.
type netWatch struct {
	r *run

	mu  sync.Mutex
	src NetSource // nil when the network probes did not attach
	// attaching (until setSource): the exes touched meanwhile wait in early.
	attaching bool
	early     map[forensics.InodeKey]bool

	watched map[forensics.InodeKey]bool
	tainted map[uint32]bool
	// exes is each live process's exe from its FORK or EXEC (kernel-reported), for guard events
	// that carry none (a process whose memory is gone).
	exes     map[uint32]forensics.InodeKey
	degraded map[string]bool
	stopped  bool
	// files, once the monitor attached, records a touching process's writes outside resources.
	files FileSource
	// procExe (nil when /proc's pids aren't the kernel's) names an exe neither the event nor a
	// lineage record did.
	procExe func(pid uint32) forensics.InodeKey
}

func newNetWatch(r *run) *netWatch {
	return &netWatch{r: r, attaching: true, early: map[forensics.InodeKey]bool{},
		watched: map[forensics.InodeKey]bool{}, tainted: map[uint32]bool{},
		exes: map[uint32]forensics.InodeKey{}, degraded: map[string]bool{}}
}

// setSource ends the attach: src (nil: the probes did not attach) watches what was touched so far.
func (w *netWatch) setSource(src NetSource) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.src, w.attaching = src, false
	for exe := range w.early {
		w.addLocked(exe)
	}
	w.early = nil
}

// touch: pid touched a resource while running exe (the kernel-reported key).
func (w *netWatch) touch(pid uint32, exe forensics.InodeKey) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.stopped {
		return
	}
	w.tainted[pid] = true
	if w.files != nil {
		w.files.Taint(pid)
	}
	if exe.IsZero() {
		exe = w.exes[pid]
	}
	if exe.IsZero() && w.procExe != nil {
		// A pid reused since the event only watches one more exe: the touching process is gone.
		if exe = w.procExe(pid); !exe.IsZero() {
			w.exes[pid] = exe
		}
	}
	w.addLocked(exe)
}

func (w *netWatch) lineage(ev *ebpf.LineageEvent) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.stopped {
		return
	}
	if exe := (forensics.InodeKey{Dev: ev.ExeDev, Ino: ev.ExeIno}); ev.Type != ebpf.LineageExit && !exe.IsZero() {
		w.exes[ev.PID] = exe
	}
	switch ev.Type {
	case ebpf.LineageFork:
		if w.tainted[ev.PPID] {
			w.tainted[ev.PID] = true
		}
	case ebpf.LineageExec:
		if w.tainted[ev.PID] {
			w.addLocked(forensics.InodeKey{Dev: ev.ExeDev, Ino: ev.ExeIno})
		}
	case ebpf.LineageExit:
		delete(w.tainted, ev.PID)
		delete(w.exes, ev.PID)
	}
}

func (w *netWatch) setProcExe(fn func(uint32) forensics.InodeKey) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.procExe = fn
}

func (w *netWatch) setFiles(fs FileSource) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.files = fs
	for pid := range w.tainted { // touched while the monitor attached
		fs.Taint(pid)
	}
}

// realKey drops a multicall applet tag: the probes write no applet table for these rows, so the
// kernel looks every process of that file up by its plain key.
func realKey(k forensics.InodeKey) forensics.InodeKey {
	r := guard.GuardInodeKey{Dev: k.Dev, Ino: k.Ino}.Real()
	return forensics.InodeKey{Dev: r.Dev, Ino: r.Ino}
}

var errNoExe = errors.New("the kernel reported no executable for a process that touched a resource")

func (w *netWatch) addLocked(exe forensics.InodeKey) {
	if w.attaching {
		w.early[exe] = true
		return
	}
	if w.src == nil {
		return // already degraded as ProbeNetwork
	}
	if exe.IsZero() {
		w.degradeLocked(ProbeNetworkUnnamed, errNoExe)
		return
	}
	exe = realKey(exe)
	if w.watched[exe] {
		return
	}
	if len(w.watched) >= NetWatchCapacity {
		w.degradeLocked(ProbeNetworkFull, fmt.Errorf("%d exes already watched", NetWatchCapacity))
		return
	}
	if err := w.src.Watch(exe); err != nil {
		w.degradeLocked(ProbeNetworkFull, fmt.Errorf("watching exe %d:%d: %w", exe.Dev, exe.Ino, err))
		return
	}
	w.watched[exe] = true
}

// degradeLocked records probe once per segment; the store write runs off the caller's lock.
func (w *netWatch) degradeLocked(probe string, err error) {
	if w.degraded[probe] {
		return
	}
	w.degraded[probe] = true
	w.r.pumps.Go(func() { w.r.degrade(probe, err) })
}

func (w *netWatch) stop() {
	w.mu.Lock()
	w.stopped = true
	w.mu.Unlock()
	if w.src != nil {
		w.src.Stop()
	}
}

func (r *run) pumpNet(src NetSource) {
	handle := func(ev *ebpf.NetEvent) {
		if ev.PID != r.selfPID.Load() {
			rec := FromNetEvent(ev, r.env)
			r.emit(&rec)
		}
	}
	events := src.Events()
	for {
		select {
		case ev := <-events:
			handle(&ev)
		case <-r.stop:
			drain(events, handle)
			return
		}
	}
}
