package store

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/Virgula0/app-listener/internal/forensics"
	"github.com/Virgula0/app-listener/internal/forensics/doc"
	"github.com/Virgula0/app-listener/internal/forensics/graph"
)

func TestSegment_PhaseIsSealedIntoTheMAC(t *testing.T) {
	ctx := context.Background()
	s, path := openTest(t)
	ds := newDataset(t, s)
	base := collect(t, s, ds.ID, records(2))
	det := collectPhase(t, s, ds.ID, PhaseDetection, records(2))
	segs, err := s.Segments(ctx, ds.ID)
	if err != nil {
		t.Fatal(err)
	}
	if segs[0].Phase != PhaseBaseline || segs[1].Phase != PhaseDetection {
		t.Fatalf("phases = %v, %v", segs[0].Phase, segs[1].Phase)
	}
	if segs[0].FirstID == 0 || segs[0].LastID < segs[0].FirstID || segs[1].FirstID <= segs[0].LastID {
		t.Fatalf("record ranges = %+v", segs)
	}
	if err := s.Verify(ctx, ds.ID); err != nil {
		t.Fatal(err)
	}
	// Relabelling detection rows as baseline would make them "known": the MAC refuses it.
	rawExec(t, path, `UPDATE segments SET phase = 0 WHERE id = ?`, det.ID)
	if err := s.Verify(ctx, ds.ID); !errors.Is(err, ErrIntegrity) {
		t.Fatalf("Verify after a phase flip: %v, want ErrIntegrity", err)
	}
	rawExec(t, path, `UPDATE segments SET phase = 1 WHERE id = ?`, det.ID)
	rawExec(t, path, `UPDATE segments SET phase = 1 WHERE id = ?`, base.ID)
	if err := s.Verify(ctx, ds.ID); !errors.Is(err, ErrIntegrity) {
		t.Fatalf("Verify after a baseline flip: %v, want ErrIntegrity", err)
	}
}

func TestRecords_PhaseAndAfterIDFilters(t *testing.T) {
	ctx := context.Background()
	s, _ := openTest(t)
	ds := newDataset(t, s)
	collect(t, s, ds.ID, records(2))
	collectPhase(t, s, ds.ID, PhaseDetection, records(3))
	base, det := PhaseBaseline, PhaseDetection
	if got, _ := s.Records(ctx, Query{Dataset: ds.ID, Phase: &base}); len(got) != 2 {
		t.Fatalf("baseline records = %d, want 2", len(got))
	}
	got, err := s.Records(ctx, Query{Dataset: ds.ID, Phase: &det})
	if err != nil || len(got) != 3 {
		t.Fatalf("detection records = %d, %v; want 3", len(got), err)
	}
	if after, _ := s.Records(ctx, Query{Dataset: ds.ID, AfterID: got[0].ID}); len(after) != 2 {
		t.Fatalf("records after %d = %d, want 2", got[0].ID, len(after))
	}
}

func TestPrune_BaselineNeverPruned(t *testing.T) {
	ctx := context.Background()
	s, path := openTest(t)
	clock := time.Unix(1_700_000_000, 0)
	s.now = func() time.Time { return clock }
	ds, err := s.CreateDataset(ctx, DatasetConfig{Name: "b", RetentionSec: 3600, MaxSize: 1})
	if err != nil {
		t.Fatal(err)
	}
	base := collect(t, s, ds.ID, records(2))
	det := collectPhase(t, s, ds.ID, PhaseDetection, records(2))
	later := collect(t, s, ds.ID, records(1))
	n, err := s.Prune(ctx, ds.ID, clock.Add(1000*time.Hour))
	if err != nil || n != 1 {
		t.Fatalf("prune: %d, %v; want only the detection segment", n, err)
	}
	segs, _ := s.Segments(ctx, ds.ID)
	if segs[0].Pruned || !segs[1].Pruned || segs[2].Pruned {
		t.Fatalf("segments = %+v", segs)
	}
	baseline := PhaseBaseline
	if got, _ := s.Records(ctx, Query{Dataset: ds.ID, Phase: &baseline}); len(got) != 3 {
		t.Fatalf("baseline records after prune = %d, want 3", len(got))
	}
	back, _ := s.Dataset(ctx, ds.ID)
	if back.Rows != 3 || back.Pruned != 1 || back.Hash != later.Hash {
		t.Fatalf("dataset after prune = %+v", back)
	}
	if err := s.Verify(ctx, ds.ID); err != nil {
		t.Fatalf("Verify after prune: %v", err)
	}
	// A tombstone is MACed: deleting a baseline segment's rows and copying a tombstone onto it fails.
	rawExec(t, path, `UPDATE segments SET pruned_mac = (SELECT pruned_mac FROM segments WHERE id = ?) WHERE id = ?`,
		det.ID, base.ID)
	rawExec(t, path, `DELETE FROM records WHERE segment = ?`, base.ID)
	if err := s.Verify(ctx, ds.ID); !errors.Is(err, ErrIntegrity) {
		t.Fatalf("Verify after a forged tombstone: %v, want ErrIntegrity", err)
	}
}

func TestDataset_BaselineSummaryAndCap(t *testing.T) {
	ctx := context.Background()
	s, path := openTest(t)
	clock := time.Unix(1_700_000_000, 0)
	s.now = func() time.Time { return clock }
	ds := newDataset(t, s)
	if ds.Config.BaselineMaxSec != int64(forensics.DefaultBaselineMax/time.Second) || ds.Phase != PhaseBaseline {
		t.Fatalf("new dataset = %+v", ds)
	}
	seg, err := s.OpenSegment(ctx, ds.ID, PhaseBaseline)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Append(ctx, seg.ID, records(2)); err != nil {
		t.Fatal(err)
	}
	clock = clock.Add(90 * time.Minute)
	if _, err := s.Seal(ctx, seg.ID); err != nil {
		t.Fatal(err)
	}
	open, err := s.OpenSegment(ctx, ds.ID, PhaseDetection)
	if err != nil {
		t.Fatal(err)
	}
	clock = clock.Add(time.Hour)
	back, err := s.Dataset(ctx, ds.ID)
	if err != nil {
		t.Fatal(err)
	}
	if back.Phase != PhaseDetection || back.BaselineSec != 90*60 || back.BaselineSize == 0 {
		t.Fatalf("summary = %+v", back)
	}
	// The cap is MACed with the dataset: lifting it without the key breaks the next seal.
	rawExec(t, path, `UPDATE datasets SET baseline_max_sec = 1 WHERE id = ?`, ds.ID)
	if _, err := s.Seal(ctx, open.ID); !errors.Is(err, ErrIntegrity) {
		t.Fatalf("Seal after a cap edit: %v, want ErrIntegrity", err)
	}
	if _, err := s.CreateDataset(ctx, DatasetConfig{Name: "long", BaselineMaxSec: maxRetentionSec + 1}); err == nil {
		t.Fatal("an out-of-range baseline cap was accepted")
	}
}

func TestRepeats_CountedOnTheFinding(t *testing.T) {
	ctx := context.Background()
	s, _ := openTest(t)
	ds := newDataset(t, s)
	id, err := s.SaveFinding(ctx, &doc.Finding{Dataset: ds.ID, Severity: doc.SeverityHigh,
		Episode: graph.Episode{ID: "ep1", Start: 100}})
	if err != nil {
		t.Fatal(err)
	}
	for _, rp := range []Repeat{
		{Finding: id, Episode: "ep2", Detector: "d", Wall: 200, Evidence: []int64{5, 6}},
		{Finding: id, Episode: "ep3", Detector: "d", Wall: 300, Evidence: []int64{7}},
		{Finding: id, Episode: "ep3", Detector: "d", Wall: 300, Evidence: []int64{7}},
	} {
		if err := s.SaveRepeat(ctx, &rp); err != nil {
			t.Fatal(err)
		}
	}
	f, err := s.Finding(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	if f.Repeats != 2 || f.LastRepeat != 300 {
		t.Fatalf("finding repeats = %d, last %d; want 2, 300", f.Repeats, f.LastRepeat)
	}
	list, err := s.Repeats(ctx, ds.ID, 0)
	if err != nil || len(list) != 2 || list[0].Evidence[1] != 6 {
		t.Fatalf("repeats = %+v, %v", list, err)
	}
	if err := s.SaveRepeat(ctx, &Repeat{Finding: id + 99, Episode: "x", Detector: "d"}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("repeat of a missing finding: %v, want ErrNotFound", err)
	}
	if err := s.RemoveDataset(ctx, ds.ID, false); err != nil {
		t.Fatal(err)
	}
}

// A dataset written before v2 stored no baseline cap (0) and MACed the v1 message: it still
// verifies, seals and reads as the default cap after the migration.
func TestDataset_V1RowStillVerifies(t *testing.T) {
	ctx := context.Background()
	s, path := openTest(t)
	ds := newDataset(t, s)
	collect(t, s, ds.ID, records(2))
	d, err := loadDataset(ctx, s.db, ds.ID)
	if err != nil {
		t.Fatal(err)
	}
	d.cfg.BaselineMaxSec = 0
	rawExec(t, path, `UPDATE datasets SET baseline_max_sec = 0, mac = ? WHERE id = ?`, s.key.MAC(d.macMessage()), ds.ID)
	if err := s.Verify(ctx, ds.ID); err != nil {
		t.Fatalf("Verify of a v1 dataset row: %v", err)
	}
	collect(t, s, ds.ID, records(1))
	back, err := s.Dataset(ctx, ds.ID)
	if err != nil || back.Config.BaselineMax() != forensics.DefaultBaselineMax {
		t.Fatalf("v1 dataset = %+v, %v", back, err)
	}
}

func TestActiveDataset_SetClearAndRemove(t *testing.T) {
	ctx := context.Background()
	s, _ := openTest(t)
	got, err := s.ActiveDataset(ctx)
	if err != nil || got != "" {
		t.Fatalf("initial active dataset = %q, %v", got, err)
	}
	ds := newDataset(t, s)
	if err := s.SetActiveDataset(ctx, ds.ID); err != nil {
		t.Fatal(err)
	}
	if got, err := s.ActiveDataset(ctx); err != nil || got != ds.ID {
		t.Fatalf("after set = %q, %v; want %q", got, err, ds.ID)
	}
	if err := s.SetActiveDataset(ctx, ""); err != nil {
		t.Fatal(err)
	}
	if got, err := s.ActiveDataset(ctx); err != nil || got != "" {
		t.Fatalf("after clear = %q, %v", got, err)
	}
	if err := s.SetActiveDataset(ctx, ds.ID); err != nil {
		t.Fatal(err)
	}
	if err := s.RemoveDataset(ctx, ds.ID, false); err != nil {
		t.Fatal(err)
	}
	if got, err := s.ActiveDataset(ctx); err != nil || got != "" {
		t.Fatalf("after remove = %q, %v", got, err)
	}
	if err := s.SetActiveDataset(ctx, "missing"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("set missing = %v, want ErrNotFound", err)
	}
}
