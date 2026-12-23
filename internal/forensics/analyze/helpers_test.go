package analyze

import (
	"bytes"
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/Virgula0/app-listener/internal/forensics"
	"github.com/Virgula0/app-listener/internal/forensics/doc"
	"github.com/Virgula0/app-listener/internal/forensics/store"
)

const (
	t0  = int64(1_800_000_000_000_000_000)
	sec = int64(time.Second)
	mn  = 60 * sec
	day = 24 * 60 * mn
)

var (
	procA  = forensics.ProcKey{BootID: "b1", PID: 11, StartTime: 200}
	procB  = forensics.ProcKey{BootID: "b1", PID: 12, StartTime: 300}
	exeA   = forensics.InodeKey{Dev: 259, Ino: 1838}
	exeB   = forensics.InodeKey{Dev: 259, Ino: 1700}
	keyIno = forensics.InodeKey{Dev: 259, Ino: 77}

	procIdle = forensics.ProcKey{BootID: "b1", PID: 2, StartTime: 1}
	exeIdle  = forensics.InodeKey{Dev: 259, Ino: 2}
)

type fixture struct {
	st   *store.DB
	path string
	ds   string
	seg  int64
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "forensics", "forensics.db")
	st, err := store.Open(path, bytes.NewReader(bytes.Repeat([]byte{0x11}, 32)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	ds, err := st.CreateDataset(ctx, store.DatasetConfig{Name: "t"})
	if err != nil {
		t.Fatal(err)
	}
	seg, err := st.OpenSegment(ctx, ds.ID, store.PhaseBaseline)
	if err != nil {
		t.Fatal(err)
	}
	f := &fixture{st: st, path: path, ds: ds.ID, seg: seg.ID}
	// A day-old baseline row: detection then has a baseline to judge "new" against.
	f.add(t, rec(procIdle, exeIdle, forensics.KindLineage, "EXEC", t0-day))
	f.phase(t, store.PhaseDetection)
	return f
}

// newBaselineFixture is a dataset still in its baseline, with no rows yet.
func newBaselineFixture(t *testing.T) *fixture {
	t.Helper()
	return nextDataset(t, newFixture(t))
}

// newDatasetOf is a second dataset in f's store, in detection with a day-old baseline.
func newDatasetOf(t *testing.T, f *fixture) *fixture {
	t.Helper()
	b := nextDataset(t, f)
	b.add(t, rec(procIdle, exeIdle, forensics.KindLineage, "EXEC", t0-day))
	b.phase(t, store.PhaseDetection)
	return b
}

// nextDataset seals f's segment and starts another dataset's baseline in its store.
func nextDataset(t *testing.T, f *fixture) *fixture {
	t.Helper()
	ctx := context.Background()
	ds, err := f.st.CreateDataset(ctx, store.DatasetConfig{Name: "b"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.st.Seal(ctx, f.seg); err != nil {
		t.Fatal(err)
	}
	seg, err := f.st.OpenSegment(ctx, ds.ID, store.PhaseBaseline)
	if err != nil {
		t.Fatal(err)
	}
	return &fixture{st: f.st, path: f.path, ds: ds.ID, seg: seg.ID}
}

// phase seals the open segment and continues in a new one of phase.
func (f *fixture) phase(t *testing.T, phase store.Phase) {
	t.Helper()
	ctx := context.Background()
	if _, err := f.st.Seal(ctx, f.seg); err != nil {
		t.Fatal(err)
	}
	seg, err := f.st.OpenSegment(ctx, f.ds, phase)
	if err != nil {
		t.Fatal(err)
	}
	f.seg = seg.ID
}

// add appends recs and returns them with their store IDs.
func (f *fixture) add(t *testing.T, recs ...forensics.Record) []forensics.Record {
	t.Helper()
	if err := f.st.Append(context.Background(), f.seg, recs); err != nil {
		t.Fatal(err)
	}
	return recs
}

func (f *fixture) run(t *testing.T, from, to int64) []*doc.Finding {
	t.Helper()
	out, err := Run(context.Background(), f.st, f.ds, from, to)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func (f *fixture) findings(t *testing.T) []*doc.Finding {
	t.Helper()
	out, err := f.st.Findings(context.Background(), store.FindingFilter{})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func rec(p forensics.ProcKey, exe forensics.InodeKey, kind forensics.Kind, op string, wall int64) forensics.Record {
	return forensics.Record{Kind: kind, Op: op, Wall: wall, Proc: p, Exe: exe, Outcome: forensics.OutcomeAllowed}
}

func secretRead(p forensics.ProcKey, exe forensics.InodeKey, wall int64) forensics.Record {
	r := rec(p, exe, forensics.KindGuard, "READ", wall)
	r.File, r.Path, r.Resource, r.Bytes = keyIno, "/home/u/.ssh/id_ed25519", "ssh", 411
	return r
}

func send(p forensics.ProcKey, exe forensics.InodeKey, wall int64, endpoint string) forensics.Record {
	r := rec(p, exe, forensics.KindNet, "SEND", wall)
	r.Endpoint, r.Proto, r.Bytes = endpoint, 6, 4100
	return r
}

func deniedVia(p forensics.ProcKey, exe forensics.InodeKey, wall int64, hook string) forensics.Record {
	r := rec(p, exe, forensics.KindGuard, "OPEN", wall)
	r.File, r.Resource, r.Outcome, r.Hook = keyIno, "ssh", forensics.OutcomeDenied, hook
	return r
}

func detectors(f *doc.Finding) []string {
	var out []string
	for _, r := range f.Reasons {
		out = append(out, r.Detector)
	}
	return out
}
