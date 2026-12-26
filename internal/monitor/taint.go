package monitor

import (
	"sync"

	log "github.com/sirupsen/logrus"

	ebpf "github.com/Virgula0/app-listener/internal/infrastructure"
)

// maxTainted bounds taintSet; past it the set restarts (logged): what it loses is collection of
// writes outside the targets, never an event on a target.
const maxTainted = 1 << 16

// maxPendingLineage bounds taintSet.pending; past it the oldest is applied early.
const maxPendingLineage = 1 << 14

// taintSet holds the processes whose writes outside the targets pass (WithTaintedWrites): those
// with an event on a target, those Taint names, and the children they fork afterwards. Keyed by
// pid with its start time (0 = unknown: a Taint from a guard event); an EXIT clears it.
//
// Forks and exits come from another ring than the events judged here, often ahead of it. They wait
// in pending until an event of their KTime or later is judged: applied as read, an EXIT would hide
// its process's last writes, and a FORK read before the parent's secret read would leave the child
// untainted.
type taintSet struct {
	mu      sync.Mutex
	procs   map[uint32]uint64
	pending []ebpf.LineageEvent
}

func newTaintSet() *taintSet { return &taintSet{procs: map[uint32]uint64{}} }

// touch marks an event's process, as of that event's ktime.
func (t *taintSet) touch(pid uint32, start, ktime uint64) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.catchUpLocked(ktime)
	t.markLocked(pid, start)
}

// mark marks pid from now on.
func (t *taintSet) mark(pid uint32, start uint64) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.markLocked(pid, start)
}

func (t *taintSet) markLocked(pid uint32, start uint64) {
	if s, ok := t.procs[pid]; ok && (s == start || start == 0) {
		return
	}
	if len(t.procs) >= maxTainted {
		log.Warnf("monitor: %d processes touched a target: forgetting them, their writes elsewhere "+
			"go unrecorded until they touch one again", len(t.procs))
		clear(t.procs)
	}
	t.procs[pid] = start
}

// has: at ktime pid is tainted and, when both start times are known, is the same process.
func (t *taintSet) has(pid uint32, start, ktime uint64) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.catchUpLocked(ktime)
	return t.hasLocked(pid, start)
}

func (t *taintSet) hasLocked(pid uint32, start uint64) bool {
	s, ok := t.procs[pid]
	return ok && (s == 0 || start == 0 || s == start)
}

func (t *taintSet) lineage(ev *ebpf.LineageEvent) {
	if ev.Type != ebpf.LineageFork && ev.Type != ebpf.LineageExit {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if len(t.pending) >= maxPendingLineage {
		t.applyLocked(&t.pending[0])
		t.pending = t.pending[1:]
	}
	t.pending = append(t.pending, *ev)
}

// catchUpLocked applies the lineage up to ktime.
func (t *taintSet) catchUpLocked(ktime uint64) {
	n := 0
	for n < len(t.pending) && t.pending[n].KTime <= ktime {
		t.applyLocked(&t.pending[n])
		n++
	}
	t.pending = t.pending[n:]
}

func (t *taintSet) applyLocked(ev *ebpf.LineageEvent) {
	if ev.Type == ebpf.LineageFork {
		if t.hasLocked(ev.PPID, ev.ParentStartTime) {
			t.markLocked(ev.PID, ev.StartTime)
		}
		return
	}
	if t.hasLocked(ev.PID, ev.StartTime) {
		delete(t.procs, ev.PID)
	}
}

// outsideWrite is what a tainted process does outside the targets that is recorded: the trail of
// a secret copied, packed or dropped (staging), never its reads.
func outsideWrite(t ebpf.EventType) bool {
	switch t {
	case ebpf.EventWrite, ebpf.EventDelete, ebpf.EventRename, ebpf.EventHardlink, ebpf.EventSymlink,
		ebpf.EventMkdir, ebpf.EventMknod, ebpf.EventAttr:
		return true
	}
	return false
}

// Taint marks pid as having touched a target (a guard event the monitor did not see), so its
// writes outside the targets pass from now on. No-op without WithTaintedWrites.
func (m *Monitor) Taint(pid uint32) {
	if m.taint != nil {
		m.taint.mark(pid, 0)
	}
}

func (m *Monitor) taintedWrite(ev *ebpf.FileEvent) bool {
	return m.taint != nil && outsideWrite(ev.Type) && m.taint.has(ev.PID, ev.StartTime, ev.KTime)
}

// targetEvent records ev's process as tainted when ev, on a target, passes.
func (m *Monitor) targetEvent(ev *ebpf.FileEvent, passed bool) bool {
	if passed && m.taint != nil {
		m.taint.touch(ev.PID, ev.StartTime, ev.KTime)
	}
	return passed
}
