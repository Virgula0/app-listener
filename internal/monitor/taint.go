package monitor

import (
	"sync"

	log "github.com/sirupsen/logrus"

	ebpf "github.com/Virgula0/app-listener/internal/infrastructure"
)

// maxTainted bounds taintSet; past it the set restarts (logged): what it loses is collection of
// writes outside the targets, never an event on a target.
const maxTainted = 1 << 16

// taintSet holds the processes whose writes outside the targets pass (WithTaintedWrites): those
// with an event on a target, those Taint names, and the children they fork afterwards. Keyed by
// pid with its start time (0 = unknown: a Taint from a guard event); an EXIT clears it.
type taintSet struct {
	mu    sync.Mutex
	procs map[uint32]uint64
}

func newTaintSet() *taintSet { return &taintSet{procs: map[uint32]uint64{}} }

func (t *taintSet) mark(pid uint32, start uint64) {
	t.mu.Lock()
	defer t.mu.Unlock()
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

// has: pid is tainted and, when both start times are known, is the same process.
func (t *taintSet) has(pid uint32, start uint64) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	s, ok := t.procs[pid]
	return ok && (s == 0 || start == 0 || s == start)
}

func (t *taintSet) lineage(ev *ebpf.LineageEvent) {
	switch ev.Type {
	case ebpf.LineageFork:
		if t.has(ev.PPID, ev.ParentStartTime) {
			t.mark(ev.PID, ev.StartTime)
		}
	case ebpf.LineageExit:
		t.mu.Lock()
		if s, ok := t.procs[ev.PID]; ok && (s == 0 || ev.StartTime == 0 || s == ev.StartTime) {
			delete(t.procs, ev.PID)
		}
		t.mu.Unlock()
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
	return m.taint != nil && outsideWrite(ev.Type) && m.taint.has(ev.PID, ev.StartTime)
}

// targetEvent records ev's process as tainted when ev, on a target, passes.
func (m *Monitor) targetEvent(ev *ebpf.FileEvent, passed bool) bool {
	if passed && m.taint != nil {
		m.taint.mark(ev.PID, ev.StartTime)
	}
	return passed
}
