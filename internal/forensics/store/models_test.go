package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"
	"testing"

	"github.com/Virgula0/app-listener/internal/forensics/features"
	"github.com/Virgula0/app-listener/internal/forensics/model"
)

func modelBlob(t *testing.T, name string, mutate func(h *model.Header)) []byte {
	t.Helper()
	card, err := json.Marshal(model.Card{Name: name, Dataset: "ds1", Snapshot: "abc", Kinds: []model.Kind{model.KindAE}})
	if err != nil {
		t.Fatal(err)
	}
	c := &model.Container{
		Header: model.Header{Schema: features.SchemaVersion, SchemaHash: features.SchemaHash(),
			SampleVersion: model.SampleVersion, Card: card},
		Sections: []model.Section{{Kind: model.KindAE, Name: "w", DType: model.F32, Shape: []int{2}, F32: []float32{1, 2}}},
	}
	if mutate != nil {
		mutate(&c.Header)
	}
	b, err := model.Encode(c)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func saveModel(t *testing.T, s *DB, name string) ModelInfo {
	t.Helper()
	m, err := s.SaveModel(context.Background(), modelBlob(t, name, nil))
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func TestModels_SaveOpenRoundTrip(t *testing.T) {
	ctx := context.Background()
	s, _ := openTest(t)
	m := saveModel(t, s, "m1")
	if m.ID == 0 || m.Name != "m1" || len(m.Hash) != 64 || m.Card.Snapshot != "abc" || m.Size == 0 || m.Loaded {
		t.Fatalf("saved = %+v", m)
	}
	for _, ref := range []string{"m1", m.Hash[:8], m.Hash} {
		got, c, err := s.OpenModel(ctx, ref)
		if err != nil || c == nil || got.ID != m.ID || len(c.Sections) != 1 || !slices.Equal(c.Sections[0].F32, []float32{1, 2}) {
			t.Fatalf("OpenModel(%q) = %+v, %v, %v", ref, got, c, err)
		}
	}
	for _, ref := range []string{"nope", m.Hash[:7]} {
		if _, _, err := s.OpenModel(ctx, ref); !errors.Is(err, ErrNotFound) {
			t.Errorf("OpenModel(%q) = %v, want ErrNotFound", ref, err)
		}
	}
	if _, err := s.SaveModel(ctx, modelBlob(t, "m1", nil)); !errors.Is(err, ErrExists) {
		t.Errorf("duplicate name: %v, want ErrExists", err)
	}
	ls, err := s.Models(ctx)
	if err != nil || len(ls) != 1 || ls[0].ID != m.ID {
		t.Fatalf("Models = %+v, %v", ls, err)
	}
}

func TestModels_TamperedBlobRefused(t *testing.T) {
	ctx := context.Background()
	s, path := openTest(t)
	m := saveModel(t, s, "m1")
	if err := s.SetLoaded(ctx, m.ID, true); err != nil {
		t.Fatal(err)
	}
	// One byte of the last float, like a swapped model that blinds detection.
	rawExec(t, path, `UPDATE models SET blob = substr(blob, 1, length(blob)-1) || x'00' WHERE id = ?`, m.ID)
	if _, _, err := s.OpenModel(ctx, "m1"); !errors.Is(err, model.ErrMAC) {
		t.Errorf("OpenModel = %v, want ErrMAC", err)
	}
	if _, _, err := s.LoadedModel(ctx); !errors.Is(err, model.ErrMAC) {
		t.Errorf("LoadedModel = %v, want ErrMAC", err)
	}
}

func TestModels_SaveRefusesBadContainer(t *testing.T) {
	ctx := context.Background()
	s, _ := openTest(t)
	if _, err := s.SaveModel(ctx, modelBlob(t, "m1", func(h *model.Header) { h.Schema++ })); !errors.Is(err, model.ErrSchema) {
		t.Errorf("schema mismatch: %v, want ErrSchema", err)
	}
	if _, err := s.SaveModel(ctx, []byte("ALFMODEL junk")); !errors.Is(err, model.ErrBounds) {
		t.Errorf("junk: %v, want ErrBounds", err)
	}
	if _, err := s.SaveModel(ctx, modelBlob(t, "", nil)); err == nil {
		t.Error("an unnamed model was saved")
	}
}

func TestModels_OneLoaded(t *testing.T) {
	ctx := context.Background()
	s, _ := openTest(t)
	a, b := saveModel(t, s, "a"), saveModel(t, s, "b")
	if _, _, err := s.LoadedModel(ctx); !errors.Is(err, ErrNotFound) {
		t.Fatalf("nothing loaded: %v, want ErrNotFound", err)
	}
	for _, id := range []int64{a.ID, b.ID} {
		if err := s.SetLoaded(ctx, id, true); err != nil {
			t.Fatal(err)
		}
		got, _, err := s.LoadedModel(ctx)
		if err != nil || got.ID != id {
			t.Fatalf("loaded = %+v, %v, want id %d", got, err, id)
		}
	}
	ls, err := s.Models(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range ls {
		if m.Loaded != (m.ID == b.ID) {
			t.Errorf("%s loaded = %v", m.Name, m.Loaded)
		}
	}
	if err := s.SetLoaded(ctx, b.ID, false); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.LoadedModel(ctx); !errors.Is(err, ErrNotFound) {
		t.Fatalf("after unload: %v, want ErrNotFound", err)
	}
	if err := s.SetLoaded(ctx, 999, true); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown id: %v, want ErrNotFound", err)
	}
}

func TestModels_RemoveLoadedRefused(t *testing.T) {
	ctx := context.Background()
	s, _ := openTest(t)
	m := saveModel(t, s, "m1")
	if err := s.SetLoaded(ctx, m.ID, true); err != nil {
		t.Fatal(err)
	}
	if err := s.RemoveModel(ctx, m.ID); !errors.Is(err, ErrLoaded) {
		t.Fatalf("remove loaded: %v, want ErrLoaded", err)
	}
	if err := s.SetLoaded(ctx, m.ID, false); err != nil {
		t.Fatal(err)
	}
	if err := s.RemoveModel(ctx, m.ID); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.OpenModel(ctx, "m1"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("after remove: %v, want ErrNotFound", err)
	}
}

func TestMigrateV4_AddsModelsKeepsData(t *testing.T) {
	ctx := context.Background()
	s, src := openTest(t)
	ds := newDataset(t, s)
	collect(t, s, ds.ID, records(3))
	s.Close()

	// Roll the file back to v3: drop what 004 adds.
	db, err := sql.Open("sqlite3", "file:"+src)
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{`DROP TABLE models`, `DROP TABLE scoring`, `DROP TABLE finding_keys`, `PRAGMA user_version = 3`} {
		if _, err := db.ExecContext(ctx, q); err != nil {
			db.Close()
			t.Fatalf("%s: %v", q, err)
		}
	}
	db.Close()

	s2 := openAt(t, src)
	if err := s2.Verify(ctx, ds.ID); err != nil {
		t.Fatalf("v3 data after migrating: %v", err)
	}
	if _, err := s2.SaveModel(ctx, modelBlob(t, "m1", nil)); err != nil {
		t.Fatalf("SaveModel after migrating: %v", err)
	}
}
