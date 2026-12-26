package collector

import (
	"testing"
	"time"

	"github.com/Virgula0/app-listener/internal/forensics"
	"github.com/Virgula0/app-listener/internal/forensics/graph"
)

func guardRec(op string, wall int64) forensics.Record {
	r := rec(forensics.KindGuard, op, 10, 0, wall)
	r.Proc.StartTime, r.KTime, r.Hook, r.Resource = 0, 0, "file_permission", "/res"
	return r
}

const ms = int64(time.Millisecond)

// The guard's copy of a call the monitor recorded is dropped, whichever arrives first, and
// counted; the monitor's row (sized, kernel-stamped) stays.
func TestMirror_GuardCopyOfMonitorDropped(t *testing.T) {
	var out sink
	c := newCoalescer(time.Second)
	for i := range 4 {
		w := int64(i) * 100 * ms
		g := guardRec("READ", w+2*ms)
		if i%2 == 0 {
			c.add(&g, t0, out.put)
			c.add(ptr(rec(forensics.KindFile, "READ", 10, 100, w)), t0, out.put)
		} else {
			c.add(ptr(rec(forensics.KindFile, "READ", 10, 100, w)), t0, out.put)
			c.add(&g, t0, out.put)
		}
	}
	c.flushAll(out.put)
	if len(out) != 1 || out[0].Kind != forensics.KindFile || out[0].Count != 4 || c.mirror.dropped != 4 {
		t.Fatalf("rows %+v, dropped %d: want the monitor's row only, 4 guard copies dropped", out, c.mirror.dropped)
	}
}

// Denials, gates and suspect marks are the guard's own; an access the monitor did not see is kept.
func TestMirror_GuardOwnEventsKept(t *testing.T) {
	var out sink
	c := newCoalescer(time.Second)
	c.add(ptr(rec(forensics.KindFile, "READ", 10, 100, 0)), t0, out.put)
	denied := guardRec("READ", ms)
	denied.Outcome = forensics.OutcomeDenied
	gate := guardRec("READ", ms)
	gate.Reason = "PTRACE"
	other := guardRec("READ", ms)
	other.Path = "/res/other"
	late := guardRec("READ", 2*int64(time.Second))
	for _, r := range []*forensics.Record{&denied, &gate, &other, &late} {
		c.add(r, t0, out.put)
	}
	c.flushAll(out.put)
	if len(out) != 5 || c.mirror.dropped != 0 {
		t.Fatalf("rows %+v, dropped %d: want all 5 kept", out, c.mirror.dropped)
	}
}

// A pause in the monitor's records of a key ends its span: a guard access inside the pause is one
// the monitor may have missed, so it is kept.
func TestMirror_GapEndsSpan(t *testing.T) {
	var out sink
	c := newCoalescer(time.Second)
	c.add(ptr(rec(forensics.KindFile, "STAT", 10, 0, 0)), t0, out.put)
	c.add(ptr(rec(forensics.KindFile, "STAT", 10, 0, 3*int64(time.Second))), t0, out.put)
	g := guardRec("STAT", int64(time.Second)+500*ms)
	c.add(&g, t0, out.put)
	c.flushAll(out.put)
	if c.mirror.dropped != 0 {
		t.Fatalf("dropped %d: the guard access in the monitor's 3s pause must be kept", c.mirror.dropped)
	}
}

// A key the monitor and the guard both see every 2s (a poller's stat) is one coalesced guard run
// over several of the monitor's spans: each of its events is a copy, so the whole run is dropped.
func TestMirror_PeriodicCopiesAcrossSpansDropped(t *testing.T) {
	var out sink
	c := newCoalescer(5 * time.Second)
	for i := range 3 {
		w := int64(i) * 2 * int64(time.Second)
		c.add(ptr(rec(forensics.KindFile, "STAT", 10, 0, w)), t0, out.put)
		g := guardRec("STAT", w+2*ms)
		c.add(&g, t0, out.put)
	}
	c.flushAll(out.put)
	if len(out) != 1 || out[0].Kind != forensics.KindFile || c.mirror.dropped != 3 {
		t.Fatalf("rows %+v, dropped %d: want the monitor's row only, 3 guard copies dropped", out, c.mirror.dropped)
	}
}

// One guard run spanning a monitor pause is kept whole: the access in the pause may be one the
// monitor missed, and a row can't be split after coalescing.
func TestMirror_RunOverAPauseKept(t *testing.T) {
	var out sink
	c := newCoalescer(5 * time.Second)
	for _, w := range []int64{0, 2 * int64(time.Second)} {
		c.add(ptr(rec(forensics.KindFile, "STAT", 10, 0, w)), t0, out.put)
	}
	for _, w := range []int64{2 * ms, int64(time.Second), 2*int64(time.Second) + 2*ms} {
		g := guardRec("STAT", w)
		c.add(&g, t0, out.put)
	}
	c.flushAll(out.put)
	if c.mirror.dropped != 0 {
		t.Fatalf("dropped %d: the guard access at 1s, in the monitor's pause, must keep its run", c.mirror.dropped)
	}
}

// The rings drain separately: the process's EXIT (or its next WRITE, which closes READ runs) may
// arrive before the monitor's record of a call the guard tap already reported.
func TestMirror_CopyClosedBeforeMonitorRecordDropped(t *testing.T) {
	exit := rec(forensics.KindLineage, "EXIT", 10, 0, 3*ms)
	exec := rec(forensics.KindLineage, "EXEC", 10, 0, 3*ms)
	for name, tc := range map[string]struct {
		op     string
		closer forensics.Record
	}{
		"exit":  {"STAT", exit},
		"exec":  {"STAT", exec},
		"write": {"READ", rec(forensics.KindFile, "WRITE", 10, 5, 3*ms)},
	} {
		var out sink
		c := newCoalescer(5 * time.Second)
		c.add(ptr(guardRec(tc.op, 2*ms)), t0, out.put)
		c.add(&tc.closer, t0, out.put)
		c.add(ptr(rec(forensics.KindFile, tc.op, 10, 0, ms)), t0.Add(100*time.Millisecond), out.put)
		c.expire(t0.Add(10*time.Second), out.put)
		for _, r := range out {
			if r.Kind == forensics.KindGuard {
				t.Errorf("%s: rows %+v: the guard's copy was stored beside the monitor's row", name, out)
			}
		}
		if len(out) != 2 || c.mirror.dropped != 1 {
			t.Errorf("%s: %d rows, dropped %d: want the closer and the monitor's row, 1 copy dropped", name,
				len(out), c.mirror.dropped)
		}
	}
}

// A copy the monitor never confirms is stored once its ring had time to catch up; a rotation
// stores it at once.
func TestMirror_UnconfirmedCopyStored(t *testing.T) {
	for name, flush := range map[string]func(*coalescer, *sink){
		"expire":   func(c *coalescer, out *sink) { c.expire(t0.Add(graph.ReceiveLag), out.put) },
		"rotation": func(c *coalescer, out *sink) { c.flushAll(out.put) },
	} {
		var out sink
		c := newCoalescer(5 * time.Second)
		c.add(ptr(guardRec("STAT", ms)), t0, out.put)
		c.add(ptr(rec(forensics.KindLineage, "EXIT", 10, 0, 3*ms)), t0, out.put)
		c.expire(t0.Add(graph.ReceiveLag/2), out.put)
		if len(out) != 1 {
			t.Fatalf("%s: rows %+v before the lag passed: want the EXIT only", name, out)
		}
		flush(c, &out)
		if len(out) != 2 || out[1].Kind != forensics.KindGuard {
			t.Errorf("%s: rows %+v: want the guard's access the monitor missed", name, out)
		}
	}
}

// What is the guard's own is written as soon as its run closes.
func TestMirror_OwnEventsNeverHeld(t *testing.T) {
	var out sink
	c := newCoalescer(5 * time.Second)
	denied, gate, suspect := guardRec("READ", ms), guardRec("READ", ms), guardRec("READ", ms)
	denied.Outcome, gate.Reason, suspect.Reason = forensics.OutcomeDenied, "PTRACE", "suspect"
	for _, r := range []*forensics.Record{&denied, &gate, &suspect} {
		c.add(r, t0, out.put)
	}
	c.add(ptr(rec(forensics.KindLineage, "EXIT", 10, 0, 3*ms)), t0, out.put)
	if len(out) != 4 || out[3].Kind != forensics.KindLineage {
		t.Fatalf("rows %+v: want the denial, gate and suspect mark, then the EXIT", out)
	}
}

// A reused pid's accesses start their own run while the previous process's is held.
func TestMirror_ReusedPidNotMergedIntoHeldRun(t *testing.T) {
	var out sink
	c := newCoalescer(5 * time.Second)
	c.add(ptr(guardRec("STAT", ms)), t0, out.put)
	c.add(ptr(rec(forensics.KindLineage, "EXIT", 10, 0, 3*ms)), t0, out.put)
	c.add(ptr(guardRec("STAT", 5*ms)), t0, out.put)
	c.flushAll(out.put)
	if len(out) != 3 || out[1].Count > 1 || out[2].Count > 1 || out[1].Wall != ms || out[2].Wall != 5*ms {
		t.Fatalf("rows %+v: want the exit, then both processes' accesses apart", out)
	}
}
