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
