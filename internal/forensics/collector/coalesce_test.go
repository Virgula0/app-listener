package collector

import (
	"context"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Virgula0/app-listener/internal/forensics"
	"github.com/Virgula0/app-listener/internal/forensics/store"
)

type sink []forensics.Record

func (s *sink) put(r *forensics.Record) { *s = append(*s, *r) }

func ptr(r forensics.Record) *forensics.Record { return &r }

var t0 = time.Unix(1000, 0)

func rec(kind forensics.Kind, op string, pid uint32, bytes int64, wall int64) forensics.Record {
	return forensics.Record{Kind: kind, Op: op, Proc: forensics.ProcKey{BootID: "b", PID: pid, StartTime: 7},
		Exe: forensics.InodeKey{Dev: 1, Ino: 2}, File: forensics.InodeKey{Dev: 1, Ino: 9}, Path: "/res/k",
		Bytes: bytes, Wall: wall, KTime: uint64(wall) + 1, Outcome: forensics.OutcomeAllowed, Hook: "vfs_read"} //nolint:gosec // test
}

func TestCoalesce_ConsecutiveIdenticalMerged(t *testing.T) {
	var out sink
	c := newCoalescer(time.Second)
	for i := range 3 {
		c.add(ptr(rec(forensics.KindFile, "READ", 10, 100, int64(10+i))), t0, out.put)
	}
	c.flushAll(out.put)
	if len(out) != 1 {
		t.Fatalf("got %d rows, want 1", len(out))
	}
	if r := out[0]; r.Count != 3 || r.Bytes != 300 || r.Wall != 10 || r.KTime != 11 {
		t.Fatalf("merged row %+v: want count 3, 300 bytes, the first event's Wall/KTime", r)
	}
}

func TestCoalesce_DeniedNeverMergedWithAllowed(t *testing.T) {
	var out sink
	c := newCoalescer(time.Second)
	denied := rec(forensics.KindGuard, "READ", 10, 0, 2)
	denied.Outcome = forensics.OutcomeDenied
	c.add(ptr(rec(forensics.KindGuard, "READ", 10, 0, 1)), t0, out.put)
	c.add(&denied, t0, out.put)
	c.add(&denied, t0, out.put)
	c.flushAll(out.put)
	if len(out) != 2 || out[0].Outcome != forensics.OutcomeAllowed || out[1].Outcome != forensics.OutcomeDenied ||
		out[1].Count != 2 {
		t.Fatalf("rows %+v: want the allowed row apart from 2 merged denied ones", out)
	}
}

// A write between two reads of one process closes the read run: the staging rule sums only the
// reads before a file's first write, so a later re-read must not be stamped before the write.
func TestCoalesce_InterleavedOpClosesRun(t *testing.T) {
	var out sink
	c := newCoalescer(time.Second)
	c.add(ptr(rec(forensics.KindFile, "READ", 10, 100, 1)), t0, out.put)
	c.add(ptr(rec(forensics.KindFile, "WRITE", 10, 100, 2)), t0, out.put)
	c.add(ptr(rec(forensics.KindFile, "READ", 10, 100, 3)), t0, out.put)
	c.flushAll(out.put)
	if len(out) != 3 || out[0].Wall != 1 || out[1].Op != "WRITE" || out[2].Wall != 3 {
		t.Fatalf("rows %+v: want read, write, read kept apart in order", out)
	}
}

// An EOF read (or any unsized one) never merges into sized reads: a sum must stay exact or be
// absent, never a guess.
func TestCoalesce_UnknownBytesStaysUnknown(t *testing.T) {
	var out sink
	c := newCoalescer(time.Second)
	c.add(ptr(rec(forensics.KindFile, "READ", 10, 100, 1)), t0, out.put)
	c.add(ptr(rec(forensics.KindFile, "READ", 10, 100, 2)), t0, out.put)
	c.add(ptr(rec(forensics.KindFile, "READ", 10, 0, 3)), t0, out.put)
	c.add(ptr(rec(forensics.KindFile, "READ", 10, 0, 4)), t0, out.put)
	c.flushAll(out.put)
	if len(out) != 2 || out[0].Bytes != 200 || out[0].Count != 2 || out[1].Bytes != 0 || out[1].Count != 2 {
		t.Fatalf("rows %+v: want 200 bytes x2 sized, then 2 unsized", out)
	}
}

func TestCoalesce_AgeClosesRun(t *testing.T) {
	var out sink
	c := newCoalescer(time.Second)
	c.add(ptr(rec(forensics.KindNet, "SEND", 10, 5, 1)), t0, out.put)
	c.expire(t0.Add(500*time.Millisecond), out.put)
	if len(out) != 0 {
		t.Fatalf("a young run was flushed: %+v", out)
	}
	c.add(ptr(rec(forensics.KindNet, "SEND", 10, 5, 2)), t0.Add(600*time.Millisecond), out.put)
	c.expire(t0.Add(time.Second), out.put)
	if len(out) != 1 || out[0].Count != 2 {
		t.Fatalf("rows %+v: want the run flushed once its first event is 1s old", out)
	}
}

// A lineage record of a pid closes that pid's runs (any start time): a reused pid whose events
// carry no start time (the guard's) must not be merged into the previous process.
func TestCoalesce_LineageClosesPidRuns(t *testing.T) {
	var out sink
	c := newCoalescer(time.Second)
	g := rec(forensics.KindGuard, "READ", 10, 0, 1)
	g.Proc.StartTime = 0
	c.add(&g, t0, out.put)
	c.add(&forensics.Record{Kind: forensics.KindLineage, Op: "EXIT", Proc: forensics.ProcKey{BootID: "b", PID: 10, StartTime: 7}, Wall: 2}, t0, out.put)
	c.add(&g, t0, out.put)
	c.flushAll(out.put)
	if len(out) != 3 || out[0].Kind != forensics.KindLineage || out[1].Count > 1 || out[2].Count > 1 {
		t.Fatalf("rows %+v: want the exit and both guard rows (not merged across the exit)", out)
	}
}

func TestCoalesce_CountSaturates(t *testing.T) {
	var out sink
	c := newCoalescer(time.Second)
	r := rec(forensics.KindFile, "READ", 10, 1, 1)
	c.add(&r, t0, out.put)
	c.runs[r.Proc.PID][identity(&r)].n = ^uint32(0)
	c.add(&r, t0, out.put)
	c.flushAll(out.put)
	if len(out) != 2 || out[0].Count != ^uint32(0) || out[1].Count > 1 {
		t.Fatalf("rows %+v: a full count must start a new row", out)
	}
}

// A run open when the baseline ends is written to the baseline segment, not the next one.
func TestCoalesce_FlushedBeforeRotation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, st, g := newTestCollector(t, noEngines(), nil)
		ctx := context.Background()
		if _, _, err := c.Start(ctx, store.DatasetConfig{Name: "x"}); err != nil {
			t.Fatal(err)
		}
		tap := g.tap()
		for range 5 {
			tap(statEvent(42))
		}
		time.Sleep(2 * flushEvery) // queued, but the run is younger than coalesceAge
		if _, _, _, err := c.BaselineStop(ctx); err != nil {
			t.Fatal(err)
		}
		tap(statEvent(42))
		seg, err := c.Stop(ctx)
		if err != nil {
			t.Fatal(err)
		}
		segs, err := st.Segments(ctx, seg.Dataset)
		if err != nil || len(segs) != 2 {
			t.Fatalf("segments %+v, %v", segs, err)
		}
		if n := eventsIn(t, st, &segs[0]); n != 5 || segs[0].Rows != 1 {
			t.Fatalf("baseline: %d events in %d rows, want 5 in 1", n, segs[0].Rows)
		}
		if n := eventsIn(t, st, &segs[1]); n != 1 {
			t.Fatalf("detection: %d events, want 1", n)
		}
	})
}

// One splice(2) reports two nested READs (__do_splice, do_splice): they are never merged, so
// rules' twin pairing (equal sizes) still sees each pair.
func TestCoalesce_SpliceTwinsKeptApart(t *testing.T) {
	var out sink
	c := newCoalescer(time.Second)
	for i := range 3 {
		for _, hook := range []string{"__do_splice", "do_splice"} {
			r := rec(forensics.KindFile, "READ", 10, 64, int64(i))
			r.Hook = hook
			c.add(&r, t0, out.put)
		}
	}
	c.flushAll(out.put)
	if len(out) != 6 {
		t.Fatalf("got %d rows, want 6 (3 twin pairs)", len(out))
	}
	for i := range out {
		if want := []string{"__do_splice", "do_splice"}[i%2]; out[i].Hook != want || out[i].Count > 1 {
			t.Fatalf("row %d %+v: want hook %s, unmerged", i, out[i], want)
		}
	}
}

// A process's alternating events each merge into their own run.
func TestCoalesce_ConcurrentRunsMerge(t *testing.T) {
	var out sink
	c := newCoalescer(time.Second)
	recv, send := rec(forensics.KindNet, "RECV", 10, 50, 0), rec(forensics.KindNet, "SEND", 10, 20, 0)
	stat := rec(forensics.KindFile, "STAT", 10, 0, 0)
	for i := range 3 {
		recv.Wall, send.Wall, stat.Wall = int64(3*i), int64(3*i+1), int64(3*i+2)
		c.add(&recv, t0, out.put)
		c.add(&send, t0, out.put)
		c.add(ptr(rec(forensics.KindFile, "READ", 10, 100, int64(3*i+2))), t0, out.put)
		c.add(&stat, t0, out.put)
	}
	c.flushAll(out.put)
	if len(out) != 4 || out[0].Op != "RECV" || out[0].Count != 3 || out[0].Bytes != 150 || out[0].Wall != 0 ||
		out[1].Op != "SEND" || out[1].Count != 3 || out[2].Op != "READ" || out[2].Bytes != 300 || out[3].Count != 3 {
		t.Fatalf("rows %+v: want RECV, SEND, READ, STAT, 3 events each", out)
	}
}

// A WRITE closes the process's READ runs of every engine, not its other runs.
func TestCoalesce_WriteClosesReadRuns(t *testing.T) {
	var out sink
	c := newCoalescer(time.Second)
	c.add(ptr(rec(forensics.KindGuard, "READ", 10, 0, 1)), t0, out.put)
	c.add(ptr(rec(forensics.KindNet, "SEND", 10, 5, 1)), t0, out.put)
	c.add(ptr(rec(forensics.KindFile, "WRITE", 10, 9, 2)), t0, out.put)
	c.add(ptr(rec(forensics.KindGuard, "READ", 10, 0, 3)), t0, out.put)
	c.add(ptr(rec(forensics.KindNet, "SEND", 10, 5, 3)), t0, out.put)
	c.flushAll(out.put)
	got := map[string][]int64{}
	for _, r := range out {
		got[r.Op] = append(got[r.Op], r.Wall)
	}
	if len(out) != 4 || !slices.Equal(got["READ"], []int64{1, 3}) || !slices.Equal(got["SEND"], []int64{1}) {
		t.Fatalf("rows %+v: want the guard READs apart (closed by the write) and one SEND run", out)
	}
}
