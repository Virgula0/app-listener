package collector

import (
	"testing"
	"time"

	"github.com/Virgula0/app-listener/internal/forensics"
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
