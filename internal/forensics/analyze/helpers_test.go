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
)

var (
	procA  = forensics.ProcKey{BootID: "b1", PID: 11, StartTime: 200}
	procB  = forensics.ProcKey{BootID: "b1", PID: 12, StartTime: 300}
	exeA   = forensics.InodeKey{Dev: 259, Ino: 1838}
	exeB   = forensics.InodeKey{Dev: 259, Ino: 1700}
	keyIno = forensics.InodeKey{Dev: 259, Ino: 77}
)

type fixture struct {
	st  *store.DB
	ds  string
	seg int64
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "forensics", "forensics.db"),
		bytes.NewReader(bytes.Repeat([]byte{0x11}, 32)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	ds, err := st.CreateDataset(ctx, store.DatasetConfig{Name: "t"})
	if err != nil {
		t.Fatal(err)
	}
	seg, err := st.OpenSegment(ctx, ds.ID)
	if err != nil {
		t.Fatal(err)
	}
	return &fixture{st: st, ds: ds.ID, seg: seg.ID}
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
