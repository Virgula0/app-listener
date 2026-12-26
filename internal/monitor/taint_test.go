package monitor

import (
	"path/filepath"
	"testing"

	ebpf "github.com/Virgula0/app-listener/internal/infrastructure"
)

func taintEvent(t *testing.T, typ ebpf.EventType, path string, pid uint32, start uint64) (ebpf.FileEvent, ebpf.BpfEvent) {
	t.Helper()
	ev, be, _ := decodeRecord(rawEvent(typ, probeID(t, "vfs_write"), path, 0x800012, 9, 7, 8, 7))
	ev.PID, ev.StartTime = pid, start
	return ev, be
}

// A process that read a target has its writes elsewhere recorded (a secret staged in /tmp), not
// its reads; another process's writes are not, nor anything without the option.
func TestFilterEvent_TaintedWritesOutsideTargets(t *testing.T) {
	watched := filepath.Join(t.TempDir(), "watched")
	newM := func(on bool) *Monitor {
		m := &Monitor{targets: dirTarget(watched), watchInodes: map[uint64][]watchedInode{}}
		if on {
			m.taint = newTaintSet()
		}
		return m
	}
	pass := func(m *Monitor, typ ebpf.EventType, path string, pid uint32, start uint64) bool {
		ev, be := taintEvent(t, typ, path, pid, start)
		return m.filterEvent(&ev, &be)
	}
	m := newM(true)
	if !pass(m, ebpf.EventRead, watched+"/logins.json", 10, 100) {
		t.Fatal("the target read did not pass")
	}
	for _, c := range []struct {
		name  string
		typ   ebpf.EventType
		pid   uint32
		start uint64
		want  bool
	}{
		{"staging write", ebpf.EventWrite, 10, 100, true},
		{"rename", ebpf.EventRename, 10, 100, true},
		{"chmod", ebpf.EventAttr, 10, 100, true},
		{"read elsewhere", ebpf.EventRead, 10, 100, false},
		{"stat elsewhere", ebpf.EventStat, 10, 100, false},
		{"another process", ebpf.EventWrite, 11, 100, false},
		{"pid reused", ebpf.EventWrite, 10, 200, false},
	} {
		if got := pass(m, c.typ, "/tmp/x", c.pid, c.start); got != c.want {
			t.Errorf("%s: passed %v, want %v", c.name, got, c.want)
		}
	}
	off := newM(false)
	pass(off, ebpf.EventRead, watched+"/logins.json", 10, 100)
	if pass(off, ebpf.EventWrite, "/tmp/x", 10, 100) {
		t.Error("a write outside the targets passed without WithTaintedWrites")
	}
}

// Children forked after the touch inherit it (a stealer's `tar` packing the copy); Taint marks a
// process the guard saw; an exit ends it.
func TestTaintSet_ForkTaintExit(t *testing.T) {
	m := &Monitor{targets: dirTarget("/watched"), watchInodes: map[uint64][]watchedInode{}, taint: newTaintSet()}
	write := func(pid uint32, start uint64) bool {
		ev, be := taintEvent(t, ebpf.EventWrite, "/tmp/x", pid, start)
		return m.filterEvent(&ev, &be)
	}
	m.Taint(20)
	m.taint.lineage(&ebpf.LineageEvent{Type: ebpf.LineageFork, PID: 21, PPID: 20, StartTime: 210, ParentStartTime: 200})
	m.taint.lineage(&ebpf.LineageEvent{Type: ebpf.LineageFork, PID: 31, PPID: 30, StartTime: 310, ParentStartTime: 300})
	if !write(20, 200) || !write(21, 210) || write(31, 310) {
		t.Fatal("want the guard-tainted process and its child recorded, the other child not")
	}
	m.taint.lineage(&ebpf.LineageEvent{Type: ebpf.LineageExit, PID: 21, StartTime: 210})
	if write(21, 211) {
		t.Fatal("a reused pid after the exit is still tainted")
	}
}

// The lineage ring is read apart from the file ring and may be ahead of it: an event is judged by the
// forks and exits before its own KTime, not by those read so far.
func TestTaintSet_LineageReadAheadOfFiles(t *testing.T) {
	const parent, child, other = 40, 41, 42
	m := &Monitor{targets: dirTarget("/watched"), watchInodes: map[uint64][]watchedInode{}, taint: newTaintSet()}
	event := func(typ ebpf.EventType, path string, pid uint32, ktime uint64) bool {
		ev, be := taintEvent(t, typ, path, pid, uint64(pid)*10)
		ev.KTime = ktime
		return m.filterEvent(&ev, &be)
	}
	for _, l := range []ebpf.LineageEvent{
		{Type: ebpf.LineageFork, PID: other, PPID: parent, KTime: 5},
		{Type: ebpf.LineageFork, PID: child, PPID: parent, KTime: 20},
		{Type: ebpf.LineageExit, PID: child, KTime: 40},
		{Type: ebpf.LineageExit, PID: parent, KTime: 50},
	} {
		l.StartTime, l.ParentStartTime = uint64(l.PID)*10, uint64(l.PPID)*10
		m.taint.lineage(&l)
	}
	if !event(ebpf.EventRead, "/watched/key", parent, 10) {
		t.Fatal("the target read did not pass")
	}
	if event(ebpf.EventWrite, "/tmp/x", other, 25) {
		t.Error("a child forked before the read is tainted")
	}
	if !event(ebpf.EventWrite, "/tmp/x", child, 30) {
		t.Error("the write of a child forked after the read was lost: its FORK was read before the read")
	}
	if !event(ebpf.EventWrite, "/tmp/x", parent, 45) {
		t.Error("a write before the exit was lost: the EXIT was read first")
	}
	if event(ebpf.EventWrite, "/tmp/x", parent, 60) {
		t.Error("still tainted after the exit")
	}
	if n := len(m.taint.procs); n != 0 {
		t.Errorf("%d processes left in the set after they exited", n)
	}
}

// The EXIT read between a process's secret read and its write must not end the taint early.
func TestTaintSet_ExitReadBeforeLastWrite(t *testing.T) {
	m := &Monitor{targets: dirTarget("/watched"), watchInodes: map[uint64][]watchedInode{}, taint: newTaintSet()}
	event := func(typ ebpf.EventType, path string, ktime uint64) bool {
		ev, be := taintEvent(t, typ, path, 40, 400)
		ev.KTime = ktime
		return m.filterEvent(&ev, &be)
	}
	event(ebpf.EventRead, "/watched/key", 10)
	m.taint.lineage(&ebpf.LineageEvent{Type: ebpf.LineageExit, PID: 40, StartTime: 400, KTime: 30})
	if !event(ebpf.EventWrite, "/tmp/x", 20) {
		t.Error("a write before the exit was lost: the EXIT was read first")
	}
	if event(ebpf.EventWrite, "/tmp/x", 40) {
		t.Error("still tainted after the exit")
	}
}

// Lineage nothing consults must not pile up, nor lose the taint of a process it forked.
func TestTaintSet_PendingLineageBounded(t *testing.T) {
	ts := newTaintSet()
	ts.mark(50, 500)
	ts.lineage(&ebpf.LineageEvent{Type: ebpf.LineageFork, PID: 51, PPID: 50, StartTime: 510, ParentStartTime: 500, KTime: 1})
	for i := range uint32(2 * maxPendingLineage) {
		ts.lineage(&ebpf.LineageEvent{Type: ebpf.LineageFork, PID: 100 + i, PPID: 1, StartTime: 1, KTime: 2})
	}
	if n := len(ts.pending); n > maxPendingLineage {
		t.Errorf("%d lineage events pending, want at most %d", n, maxPendingLineage)
	}
	if !ts.has(51, 510, 0) {
		t.Error("the fork pushed out of the queue was not applied")
	}
}
