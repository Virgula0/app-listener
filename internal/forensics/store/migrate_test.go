package store

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"slices"
	"testing"
)

// v2Copy writes a schema-v2 database at dst holding src's datasets, segments and records (the v2
// layout: text columns, a dataset column) with src's ids, MACs and record sequence.
func v2Copy(t *testing.T, src, dst string, seq int64) {
	t.Helper()
	ctx := context.Background()
	if err := preparePath(dst); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite3", "file:"+dst)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	for i, f := range []string{"schema/001_forensics.sql", "schema/002_phases.sql"} {
		if err := applyMigration(ctx, db, f, i+1); err != nil {
			t.Fatal(err)
		}
	}
	for _, q := range []string{
		fmt.Sprintf(`ATTACH DATABASE 'file:%s' AS a`, src),
		`INSERT INTO datasets SELECT * FROM a.datasets`,
		`INSERT INTO segments SELECT * FROM a.segments`,
		`INSERT INTO records SELECT r.id, r.segment, g.dataset, ` + recordCols[len("id, "):] + `
			FROM a.record_text r JOIN a.segments g ON g.id = r.segment ORDER BY r.id`,
		fmt.Sprintf(`UPDATE sqlite_sequence SET seq = %d WHERE name = 'records'`, seq),
		`DETACH DATABASE a`,
	} {
		if _, err := db.ExecContext(ctx, q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
}

func TestMigrateV3_KeepsSealedDataVerifiable(t *testing.T) {
	ctx := context.Background()
	s, src := openTest(t)
	ds := newDataset(t, s)
	collect(t, s, ds.ID, records(3))
	recs := records(2)
	recs[1].Path, recs[1].Resource = "", ""
	sealed := collectPhase(t, s, ds.ID, PhaseDetection, recs)
	want, err := s.Records(ctx, Query{Dataset: ds.ID})
	if err != nil {
		t.Fatal(err)
	}
	s.Close()

	dst := dbPath(t)
	v2Copy(t, src, dst, 1000)
	m := openAt(t, dst)
	if err := m.Verify(ctx, ds.ID); err != nil {
		t.Fatalf("Verify after the v3 migration: %v", err)
	}
	got, err := m.Records(ctx, Query{Dataset: ds.ID})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(got, want) {
		t.Fatalf("records after migrating:\n%+v\nwant\n%+v", got, want)
	}
	if back, _ := m.Dataset(ctx, ds.ID); back.Hash != sealed.Hash {
		t.Fatalf("head %s, want %s", back.Hash, sealed.Hash)
	}
	seg, err := m.OpenSegment(ctx, ds.ID, PhaseDetection)
	if err != nil {
		t.Fatal(err)
	}
	more := records(1)
	if err := m.Append(ctx, seg.ID, more); err != nil {
		t.Fatal(err)
	}
	if more[0].ID <= 1000 {
		t.Fatalf("new record id %d reuses an id at or below the v2 sequence 1000", more[0].ID)
	}
}

func TestDatasetSize_IsItsShareOfTheFile(t *testing.T) {
	ctx := context.Background()
	s, path := openTest(t)
	a, b := newDataset(t, s), newDataset(t, s)
	collect(t, s, a.ID, distinctRecords(3000, 0))
	collect(t, s, b.ID, distinctRecords(1000, 1))
	da, _ := s.Dataset(ctx, a.ID)
	db, _ := s.Dataset(ctx, b.ID)
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if sum := da.Size + db.Size; sum > fi.Size() || sum < fi.Size()*9/10 {
		t.Fatalf("sizes %d + %d, want the file's %d live bytes", da.Size, db.Size, fi.Size())
	}
	if da.Size < 2*db.Size || da.BaselineSize != da.Size {
		t.Fatalf("a %+v b %+v: want a about three times b, all baseline", da, db)
	}
}

func TestStrings_GoWithTheirSegment(t *testing.T) {
	ctx := context.Background()
	s, _ := openTest(t)
	count := func() (n int) {
		if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM strings`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	ds, err := s.CreateDataset(ctx, DatasetConfig{Name: "p", MaxSize: 1})
	if err != nil {
		t.Fatal(err)
	}
	first := collectPhase(t, s, ds.ID, PhaseDetection, distinctRecords(10, 0))
	one := count()
	second := collectPhase(t, s, ds.ID, PhaseDetection, distinctRecords(10, 1))
	if n, err := s.Prune(ctx, ds.ID, second.End); err != nil || n != 2 {
		t.Fatalf("prune: %d, %v", n, err)
	}
	if n := count(); n != 0 {
		t.Fatalf("%d strings left after pruning segments %d and %d (one held %d)", n, first.ID, second.ID, one)
	}
	other := newDataset(t, s)
	collect(t, s, other.ID, records(3))
	if err := s.RemoveDataset(ctx, other.ID, false); err != nil {
		t.Fatal(err)
	}
	if n := count(); n != 0 {
		t.Fatalf("%d strings left after rm", n)
	}
}

func TestMigrateV5_BackfillsActiveFromOpenSegment(t *testing.T) {
	ctx := context.Background()
	s, path := openTest(t)
	ds := newDataset(t, s)
	if _, err := s.OpenSegment(ctx, ds.ID, PhaseBaseline); err != nil {
		t.Fatal(err)
	}
	s.Close()

	db, err := sql.Open("sqlite3", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{`DROP TABLE active_dataset`, `DROP TABLE scoring`, `DROP TABLE finding_keys`, `PRAGMA user_version = 4`} {
		if _, err := db.ExecContext(ctx, q); err != nil {
			db.Close()
			t.Fatal(err)
		}
	}
	db.Close()

	migrated := openAt(t, path)
	got, err := migrated.ActiveDataset(ctx)
	if err != nil || got != ds.ID {
		t.Fatalf("ActiveDataset after v4->v5 migration = %q, %v; want %q", got, err, ds.ID)
	}
}
