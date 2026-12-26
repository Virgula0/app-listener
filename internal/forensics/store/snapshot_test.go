package store

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/Virgula0/app-listener/internal/forensics"
)

func snapshotOf(t *testing.T, s *DB, ref string) *Snapshot {
	t.Helper()
	snap, err := s.Snapshot(context.Background(), ref)
	if err != nil {
		t.Fatal(err)
	}
	return snap
}

func snapshotIDs(s *DB, snap *Snapshot) (ids []int64, err error) {
	err = s.SnapshotRecords(context.Background(), snap, func(recs []forensics.Record) error {
		for i := range recs {
			ids = append(ids, recs[i].ID)
		}
		return nil
	})
	return ids, err
}

// A snapshot is the baseline up to the named segment: later segments and detection stay out.
func TestSnapshot_StopsAtHash(t *testing.T) {
	s, _ := openTest(t)
	ds := newDataset(t, s)
	a := collect(t, s, ds.ID, records(2))
	collectPhase(t, s, ds.ID, PhaseDetection, records(3))
	b := collect(t, s, ds.ID, records(4))
	c := collectPhase(t, s, ds.ID, PhaseDetection, records(1))
	collect(t, s, ds.ID, records(5))

	for _, tc := range []struct {
		ref  string
		want int
		segs int
	}{{a.Hash, 2, 1}, {b.Hash[:8], 6, 2}, {c.Hash, 6, 2}} {
		snap := snapshotOf(t, s, tc.ref)
		ids, err := snapshotIDs(s, snap)
		if err != nil || len(ids) != tc.want || len(snap.Segments) != tc.segs {
			t.Errorf("snapshot %s: %d records in %d segments, %v; want %d in %d", tc.ref, len(ids), len(snap.Segments),
				err, tc.want, tc.segs)
		}
		if snap.Dataset != ds.ID || len(snap.Hash) != 64 {
			t.Errorf("snapshot = %+v", snap)
		}
	}
}

func TestSnapshot_Refusals(t *testing.T) {
	ctx := context.Background()
	s, _ := openTest(t)
	ds := newDataset(t, s)
	det := collectPhase(t, s, ds.ID, PhaseDetection, records(2))
	if _, err := s.Snapshot(ctx, det.Hash); err == nil {
		t.Error("a snapshot without a baseline was accepted")
	}
	for _, ref := range []string{"", det.Hash[:7], "zzzzzzzzzz", "0123456789abcdef", "%%%%%%%%"} {
		if _, err := s.Snapshot(ctx, ref); !errors.Is(err, ErrNotFound) {
			t.Errorf("Snapshot(%q) = %v, want ErrNotFound", ref, err)
		}
	}
}

func TestSnapshot_TamperedRowAborts(t *testing.T) {
	s, path := openTest(t)
	ds := newDataset(t, s)
	collect(t, s, ds.ID, records(3))
	b := collect(t, s, ds.ID, records(3))
	snap := snapshotOf(t, s, b.Hash)
	rawExec(t, path, `UPDATE records SET pid = pid + 1 WHERE id = ?`, b.LastID)
	if _, err := snapshotIDs(s, snap); !errors.Is(err, ErrIntegrity) {
		t.Fatalf("reading a tampered snapshot: %v, want ErrIntegrity", err)
	}
}

// Metadata is checked before any row is read, an earlier segment's included.
func TestSnapshot_TamperedLinkRefused(t *testing.T) {
	s, path := openTest(t)
	ds := newDataset(t, s)
	a := collectPhase(t, s, ds.ID, PhaseDetection, records(3))
	b := collect(t, s, ds.ID, records(3))
	rawExec(t, path, `UPDATE segments SET phase = 0 WHERE id = ?`, a.ID)
	if _, err := s.Snapshot(context.Background(), b.Hash); !errors.Is(err, ErrIntegrity) {
		t.Fatalf("detection relabelled as baseline: %v, want ErrIntegrity", err)
	}
}

// The store has one connection: reading a snapshot must not hold it across the callback, or a
// collecting dataset drops events for as long as a training runs.
func TestSnapshot_AppendsGoOnWhileReading(t *testing.T) {
	s, _ := openTest(t)
	ds := newDataset(t, s)
	a := collect(t, s, ds.ID, records(3))
	seg, err := s.OpenSegment(context.Background(), ds.ID, PhaseBaseline)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	calls := 0
	err = s.SnapshotRecords(ctx, snapshotOf(t, s, a.Hash), func([]forensics.Record) error {
		calls++
		return s.Append(ctx, seg.ID, records(1))
	})
	if err != nil || calls == 0 {
		t.Fatalf("append while reading: %v (%d calls)", err, calls)
	}
}

func TestSnapshot_CollectedTimeSkipsGaps(t *testing.T) {
	h := int64(time.Hour)
	at := func(from, to int64) Segment { return Segment{Start: time.Unix(0, from*h), End: time.Unix(0, to*h)} }
	snap := Snapshot{Segments: []Segment{at(0, 6), at(100, 104)}}
	if got := snap.Collected(); got != 10*time.Hour {
		t.Fatalf("Collected = %v, want 10h", got)
	}
	for _, tc := range []struct {
		share float64
		want  int64
	}{{0, 0}, {0.1, 1}, {0.8, 102}, {1, 104}} {
		if got := snap.At(tc.share); got != tc.want*h {
			t.Errorf("At(%v) = %vh, want %vh", tc.share, float64(got)/float64(h), tc.want)
		}
	}
}

// A dataset stands for its newest sealed segment, by name or id.
func TestFindSnapshot_ByDataset(t *testing.T) {
	ctx := context.Background()
	s, path := openTest(t)
	create := func(name string) string {
		t.Helper()
		ds, err := s.CreateDataset(ctx, DatasetConfig{Name: name})
		if err != nil {
			t.Fatal(err)
		}
		return ds.ID
	}
	find := func(ref, want string) {
		t.Helper()
		if snap, err := s.FindSnapshot(ctx, ref); err != nil || snap.Hash != want {
			t.Errorf("FindSnapshot(%q) = %+v, %v; want %s", ref, snap, err, want)
		}
	}
	refuse := func(ref, want string) {
		t.Helper()
		if _, err := s.FindSnapshot(ctx, ref); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("FindSnapshot(%q) = %v, want an error with %q", ref, err, want)
		}
	}
	laptop, unnamed := create("laptop"), storeLegacy(t, s, "")
	refuse("laptop", "no sealed segment")
	a := collect(t, s, laptop, records(2))
	find("laptop", a.Hash)
	b := collectPhase(t, s, laptop, PhaseDetection, records(1))
	other := collect(t, s, unnamed, records(1))
	find("laptop", b.Hash)
	find(laptop, b.Hash)
	find(unnamed, other.Hash)
	find(a.Hash[:8], a.Hash)
	refuse("", "not found")
	refuse("Laptop", "not found")

	// The open segment has no hash yet.
	if _, err := s.OpenSegment(ctx, laptop, PhaseBaseline); err != nil {
		t.Fatal(err)
	}
	find("laptop", b.Hash)

	twin := storeLegacy(t, s, "laptop")
	refuse("laptop", twin)
	find(laptop, b.Hash)

	// A name is only a way in: one moved to another dataset fails that dataset's MAC.
	rawExec(t, path, `UPDATE datasets SET name = 'moved' WHERE id = ?`, unnamed)
	if _, err := s.FindSnapshot(ctx, "moved"); !errors.Is(err, ErrIntegrity) {
		t.Errorf("a renamed dataset row: %v, want ErrIntegrity", err)
	}
}

// Snapshot is what a stored model's card is resolved with: no dataset name may answer for a hash.
func TestSnapshot_IgnoresDatasetNames(t *testing.T) {
	ctx := context.Background()
	s, _ := openTest(t)
	a := collect(t, s, newDataset(t, s).ID, records(1))
	ds, err := s.CreateDataset(ctx, DatasetConfig{Name: a.Hash})
	if err != nil {
		t.Fatal(err)
	}
	collect(t, s, ds.ID, records(1))
	if snap := snapshotOf(t, s, a.Hash); snap.Hash != a.Hash || snap.Dataset == ds.ID {
		t.Errorf("Snapshot(hash) = %+v", snap)
	}
}

// storeLegacy stores a dataset as versions without checkName did: any name, empty and duplicates too.
func storeLegacy(t *testing.T, s *DB, name string) string {
	t.Helper()
	id, err := s.insertDataset(context.Background(), s.db, &DatasetConfig{Name: name, RetentionSec: 3600, BaselineMaxSec: 3600})
	if err != nil {
		t.Fatal(err)
	}
	return id
}
