package store

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Virgula0/app-listener/internal/forensics"
	"github.com/Virgula0/app-listener/internal/forensics/doc"
	"github.com/Virgula0/app-listener/internal/forensics/graph"
	"github.com/Virgula0/app-listener/internal/forensics/model"
)

// loadModelOn stores a model fitted on dataset ds and loads it.
func loadModelOn(t *testing.T, s *DB, name, ds string) ModelInfo {
	t.Helper()
	m, err := s.SaveModel(t.Context(), modelBlob(t, name, func(h *model.Header) {
		h.Card, _ = json.Marshal(model.Card{Name: name, Dataset: ds, Snapshot: "abc", Kinds: []model.Kind{model.KindAE}})
	}))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SetLoaded(t.Context(), m.ID, true); err != nil {
		t.Fatal(err)
	}
	return m
}

// The loaded model judges against its dataset's baseline: without it nothing could be scored.
func TestRemoveDataset_RefusedForLoadedModel(t *testing.T) {
	ctx := context.Background()
	s, _ := openTest(t)
	ds, other := newDataset(t, s), newDataset(t, s)
	collect(t, s, ds.ID, records(3))
	m := loadModelOn(t, s, "m1", ds.ID)
	err := s.RemoveDataset(ctx, ds.ID, true)
	if !errors.Is(err, ErrLoaded) || !strings.Contains(err.Error(), "m1") {
		t.Fatalf("remove = %v, want ErrLoaded naming m1", err)
	}
	if recs, _ := s.Records(ctx, Query{Dataset: ds.ID}); len(recs) != 3 {
		t.Errorf("%d records left of 3", len(recs))
	}
	if err := s.RemoveDataset(ctx, other.ID, false); err != nil {
		t.Errorf("another dataset: %v", err)
	}
	if err := s.SetLoaded(ctx, m.ID, false); err != nil {
		t.Fatal(err)
	}
	if err := s.RemoveDataset(ctx, ds.ID, false); err != nil {
		t.Errorf("after the unload: %v", err)
	}
}

func TestScoring_PositionPerDataset(t *testing.T) {
	ctx := context.Background()
	s, path := openTest(t)
	a, b := newDataset(t, s), newDataset(t, s)
	if _, err := s.Scoring(ctx, a.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("before any: %v", err)
	}
	for _, p := range []Scoring{{a.ID, 10, 20}, {b.ID, 1, 2}, {a.ID, 10, 30}} {
		if err := s.SaveScoring(ctx, p); err != nil {
			t.Fatal(err)
		}
	}
	s.Close()
	s = openAt(t, path)
	if got, err := s.Scoring(ctx, a.ID); err != nil || got != (Scoring{a.ID, 10, 30}) {
		t.Errorf("Scoring = %+v, %v", got, err)
	}
	if err := s.RemoveDataset(ctx, b.ID, false); err != nil {
		t.Errorf("a scored dataset can't be removed: %v", err)
	}
	// Another model starts from its own load, not where the last one stopped.
	loadModelOn(t, s, "m1", "gone")
	if _, err := s.Scoring(ctx, a.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("after a load: %v", err)
	}
}

func ruleFinding(t *testing.T, s *DB, ds string) *doc.Finding {
	t.Helper()
	f := &doc.Finding{Schema: 1, Dataset: ds, Severity: doc.SeverityHigh, Sources: []doc.Source{doc.SourceRule},
		Episode: graph.Episode{ID: "b:1:1#1", Start: s.now().UnixNano(), Records: []int64{1}}, Title: "node: read the key",
		Facts:    []doc.Fact{{Text: "node read the key", Evidence: []int64{1}}},
		Reasons:  []doc.Reason{{Source: doc.SourceRule, Detector: "new-secret-reader", Evidence: []int64{1}}},
		Timeline: []doc.TimelineEntry{{Record: forensics.Record{ID: 1}}}}
	if _, err := s.SaveFinding(t.Context(), f); err != nil {
		t.Fatal(err)
	}
	return f
}

func TestAttachModel_KeepsSeverity(t *testing.T) {
	ctx := context.Background()
	s, _ := openTest(t)
	ds := newDataset(t, s)
	f := ruleFinding(t, s, ds.ID)
	if err := s.SetVerdict(ctx, f.ID, doc.VerdictBenign); err != nil {
		t.Fatal(err)
	}
	m := &doc.ModelScore{Name: "m1", Hash: "abcd", Threshold: 0.9, Scores: []doc.KindScore{{Kind: "ae", Raw: 3, Percentile: 0.95}}}
	why := []doc.Reason{{Source: doc.SourceModel, Detector: "ae", Text: "unusual", Evidence: []int64{1}}}
	for range 2 { // a tick after a restart attaches it again
		if err := s.AttachModel(ctx, f.ID, m, 0.95, why); err != nil {
			t.Fatal(err)
		}
	}
	got, err := s.Finding(ctx, f.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Severity != doc.SeverityHigh || got.Score != 0.95 || !reflect.DeepEqual(got.Model, m) || got.Title != f.Title ||
		got.Verdict != doc.VerdictBenign || !reflect.DeepEqual(got.Facts, f.Facts) {
		t.Errorf("finding = %+v", got)
	}
	if !slices.Equal(got.Sources, []doc.Source{doc.SourceRule, doc.SourceModel}) || len(got.Reasons) != 2 {
		t.Errorf("sources %v, %d reasons", got.Sources, len(got.Reasons))
	}
	for _, src := range got.Sources {
		if fs, err := s.Findings(ctx, FindingFilter{Source: src}); err != nil || len(fs) != 1 {
			t.Errorf("--source %s: %d findings, %v", src, len(fs), err)
		}
	}
	if err := s.AttachModel(ctx, 99, m, 1, nil); !errors.Is(err, ErrNotFound) {
		t.Errorf("no such finding: %v", err)
	}
}

func TestModelAlerts_CountsRepeats(t *testing.T) {
	ctx := context.Background()
	s, _ := openTest(t)
	ds := newDataset(t, s)
	now := s.now()
	add := func(hash, unscored string, start time.Time) *doc.Finding {
		f := &doc.Finding{Schema: 1, Dataset: ds.ID, Severity: doc.SeverityLow, Sources: []doc.Source{doc.SourceModel},
			Episode: graph.Episode{ID: hash + start.String(), Start: start.UnixNano()},
			Model:   &doc.ModelScore{Name: "m", Hash: hash, Unscored: unscored}}
		if _, err := s.SaveFinding(ctx, f); err != nil {
			t.Fatal(err)
		}
		return f
	}
	f := add("aa", "", now)
	add("aa", "", now.Add(-10*24*time.Hour))
	add("bb", "", now)
	add("aa", "it crashed the worker", now)
	for i, ep := range []string{"x", "y"} {
		if err := s.SaveRepeat(ctx, &Repeat{Finding: f.ID, Episode: ep, Detector: doc.DetectorModel, Wall: now.UnixNano() + int64(i)}); err != nil {
			t.Fatal(err)
		}
	}
	if n, err := s.ModelAlerts(ctx, "aa", now.Add(-7*24*time.Hour)); err != nil || n != 3 {
		t.Errorf("ModelAlerts = %d, %v; want 3 (a finding and its 2 repeats)", n, err)
	}
}
