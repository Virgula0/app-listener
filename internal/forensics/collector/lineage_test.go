package collector

import (
	"slices"
	"testing"

	"github.com/Virgula0/app-listener/internal/forensics"
)

func pk(pid uint32) forensics.ProcKey { return forensics.ProcKey{BootID: "b", PID: pid, StartTime: uint64(pid) * 10} }

func lin(op string, pid, ppid uint32, wall int64) *forensics.Record {
	r := &forensics.Record{Kind: forensics.KindLineage, Op: op, Proc: pk(pid), Wall: wall}
	if ppid != 0 {
		r.Parent = pk(ppid)
	}
	return r
}

func act(pid uint32, resource string, wall int64) *forensics.Record {
	return &forensics.Record{Kind: forensics.KindNet, Op: "SEND", Proc: pk(pid), Resource: resource, Wall: wall,
		Endpoint: "1.2.3.4:443", Outcome: forensics.OutcomeAllowed}
}

func ops(s sink) []string {
	var out []string
	for _, r := range s {
		out = append(out, r.Op+":"+string(rune('0'+r.Proc.PID%10)))
	}
	return out
}

// A shell loop's children that do nothing recorded leave no lineage rows; they are counted.
func TestLineage_SilentSubtreeDropped(t *testing.T) {
	var out sink
	f := newLineageFilter()
	f.add(lin("FORK", 2, 1, 1), out.put)
	f.add(lin("EXEC", 2, 1, 2), out.put)
	f.add(lin("FORK", 3, 2, 3), out.put)
	f.add(lin("EXIT", 3, 2, 4), out.put)
	f.add(lin("EXIT", 2, 1, 5), out.put)
	if len(out) != 0 || f.dropped != 5 || len(f.procs) != 0 {
		t.Fatalf("rows %v, dropped %d, tracked %d: want nothing stored, 5 dropped, nothing left", ops(out), f.dropped, len(f.procs))
	}
}

// A record writes the held lineage of its process and every ancestor first, oldest first.
func TestLineage_RecordKeepsAncestry(t *testing.T) {
	var out sink
	f := newLineageFilter()
	f.add(lin("FORK", 2, 1, 1), out.put)
	f.add(lin("EXEC", 2, 1, 2), out.put)
	f.add(lin("FORK", 3, 2, 3), out.put)
	f.add(lin("FORK", 4, 2, 4), out.put) // a silent sibling
	f.add(act(3, "", 5), out.put)
	f.add(lin("EXIT", 4, 2, 6), out.put)
	f.add(lin("EXIT", 3, 2, 7), out.put)
	want := []string{"FORK:2", "EXEC:2", "FORK:3", "SEND:3", "EXIT:3"}
	if got := ops(out); !slices.Equal(got, want) || f.dropped != 2 {
		t.Fatalf("rows %v, dropped %d: want %v and the sibling's FORK and EXIT dropped", got, f.dropped, want)
	}
}

// Children of a process that touched a resource are kept from birth, even when silent: an exec
// after a secret read is an episode trigger.
func TestLineage_TaintedParentKeepsChildren(t *testing.T) {
	var out sink
	f := newLineageFilter()
	f.add(lin("FORK", 2, 1, 1), out.put)
	f.add(act(2, "/home/u/.ssh", 2), out.put)
	f.add(lin("FORK", 3, 2, 3), out.put)
	f.add(lin("EXEC", 3, 2, 4), out.put)
	f.add(lin("EXIT", 3, 2, 5), out.put)
	want := []string{"FORK:2", "SEND:2", "FORK:3", "EXEC:3", "EXIT:3"}
	if got := ops(out); !slices.Equal(got, want) || f.dropped != 0 {
		t.Fatalf("rows %v, dropped %d: want %v", got, f.dropped, want)
	}
}

// Ring buffers deliver out of order: a record that came before its process's FORK still keeps it.
func TestLineage_RecordBeforeForkKeeps(t *testing.T) {
	var out sink
	f := newLineageFilter()
	f.add(lin("FORK", 2, 1, 1), out.put)
	g := act(3, "", 2)
	g.Proc.StartTime = 0 // a guard record
	f.add(g, out.put)
	f.add(lin("FORK", 3, 2, 1), out.put)
	f.add(lin("EXIT", 3, 2, 3), out.put)
	want := []string{"SEND:3", "FORK:2", "FORK:3", "EXIT:3"}
	if got := ops(out); !slices.Equal(got, want) {
		t.Fatalf("rows %v: want %v", got, want)
	}
}

// An exited silent parent stays held while a child lives: the child's later record writes it.
func TestLineage_ExitedParentHeldForLiveChild(t *testing.T) {
	var out sink
	f := newLineageFilter()
	f.add(lin("FORK", 2, 1, 1), out.put)
	f.add(lin("FORK", 3, 2, 2), out.put)
	f.add(lin("EXIT", 2, 1, 3), out.put)
	g := act(3, "", 4)
	g.Proc.StartTime = 0
	f.add(g, out.put)
	want := []string{"FORK:2", "EXIT:2", "FORK:3", "SEND:3"}
	if got := ops(out); !slices.Equal(got, want) {
		t.Fatalf("rows %v: want %v", got, want)
	}
}

func TestLineage_KeepAllBeforeRotation(t *testing.T) {
	var out sink
	f := newLineageFilter()
	f.add(lin("FORK", 2, 1, 1), out.put)
	f.add(lin("EXEC", 2, 1, 2), out.put)
	f.keepAll(out.put)
	f.add(lin("EXIT", 2, 1, 3), out.put)
	if got := ops(out); !slices.Equal(got, []string{"FORK:2", "EXEC:2", "EXIT:2"}) || f.dropped != 0 {
		t.Fatalf("rows %v, dropped %d: a rotation writes what is held", got, f.dropped)
	}
}

// A process-gate denial carries no exe: the process's EXEC record names it (by inode).
func TestLineage_FillsExeOfGateRecord(t *testing.T) {
	var out sink
	f := newLineageFilter()
	exec := lin("EXEC", 2, 1, 1)
	exec.Exe = forensics.InodeKey{Dev: 259, Ino: 4242}
	f.add(lin("FORK", 2, 1, 0), out.put)
	f.add(exec, out.put)
	gate := &forensics.Record{Kind: forensics.KindGuard, Op: "PTRACE", Proc: forensics.ProcKey{BootID: "b", PID: 2},
		Outcome: forensics.OutcomeDenied, Reason: "PTRACE", Wall: 2}
	f.add(gate, out.put)
	if last := out[len(out)-1]; last.Op != "PTRACE" || last.Exe != exec.Exe {
		t.Fatalf("gate row %+v: want the exec's exe %v", last, exec.Exe)
	}
}
