package store

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/Virgula0/app-listener/internal/forensics"
	"github.com/Virgula0/app-listener/internal/forensics/doc"
)

func fakeKey(b byte) *bytes.Reader { return bytes.NewReader(bytes.Repeat([]byte{b}, 32)) }

func dbPath(t *testing.T) string {
	t.Helper()
	return filepath.Join(t.TempDir(), "forensics", "forensics.db")
}

func openAt(t *testing.T, path string) *DB {
	t.Helper()
	s, err := Open(path, fakeKey(0x11))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func openTest(t *testing.T) (*DB, string) {
	t.Helper()
	p := dbPath(t)
	return openAt(t, p), p
}

// rawExec edits the file behind the store's back, like an attacker with write access would.
func rawExec(t *testing.T, path, q string, args ...any) {
	t.Helper()
	db, err := sql.Open("sqlite3", "file:"+path+"?_busy_timeout=10000")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	res, err := db.ExecContext(context.Background(), q, args...)
	if err != nil {
		t.Fatal(err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		t.Fatalf("raw edit %q touched no row", q)
	}
}

func fullRecord(i int) forensics.Record {
	return forensics.Record{
		Kind:     forensics.KindGuard,
		Op:       "READ",
		Wall:     1_700_000_000_000_000_000 + int64(i),
		KTime:    uint64(1)<<63 + uint64(i), //nolint:gosec // test value with the high bit set
		Proc:     forensics.ProcKey{BootID: "boot-a", PID: uint32(100 + i), StartTime: 1<<63 + 7},
		Parent:   forensics.ProcKey{BootID: "boot-a", PID: 1, StartTime: 3},
		UID:      1000,
		Exe:      forensics.InodeKey{Dev: 0xFFFF_0000_0000_0103, Ino: 1838},
		ExePath:  "/usr/bin/node",
		Comm:     "node",
		File:     forensics.InodeKey{Dev: 259, Ino: uint64(4000 + i)}, //nolint:gosec // test value
		Path:     "/home/u/.ssh/id_ed25519",
		Dest:     "/tmp/x",
		Resource: "ssh",
		Endpoint: "1.2.3.4:443",
		Proto:    6,
		Domain:   "example.org",
		Bytes:    411,
		Outcome:  forensics.OutcomeDenied,
		Hook:     "file_open",
		Reason:   "BLOCKED",
		Count:    2,
	}
}

func records(n int) []forensics.Record {
	out := make([]forensics.Record, n)
	for i := range out {
		out[i] = fullRecord(i)
	}
	return out
}

func newDataset(t *testing.T, s *DB) Dataset {
	t.Helper()
	all, err := s.Datasets(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	ds, err := s.CreateDataset(context.Background(), DatasetConfig{Name: fmt.Sprintf("t%d", len(all))})
	if err != nil {
		t.Fatal(err)
	}
	return ds
}

// collect opens a baseline segment on ds, appends recs and seals it.
func collect(t *testing.T, s *DB, ds string, recs []forensics.Record) Segment {
	t.Helper()
	return collectPhase(t, s, ds, PhaseBaseline, recs)
}

func collectPhase(t *testing.T, s *DB, ds string, phase Phase, recs []forensics.Record) Segment {
	t.Helper()
	ctx := context.Background()
	seg, err := s.OpenSegment(ctx, ds, phase)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Append(ctx, seg.ID, recs); err != nil {
		t.Fatal(err)
	}
	sealed, err := s.Seal(ctx, seg.ID)
	if err != nil {
		t.Fatal(err)
	}
	return sealed
}

func TestStore_SchemaRoundTrip(t *testing.T) {
	ctx := context.Background()
	s, path := openTest(t)
	ds, err := s.CreateDataset(ctx, DatasetConfig{Name: "laptop", RetentionSec: 3600, MaxSize: 1 << 20, AlertBudget: 5})
	if err != nil {
		t.Fatal(err)
	}
	if ds.ID == "" || ds.Config.Name != "laptop" || ds.Config.RetentionSec != 3600 || ds.Config.MaxSize != 1<<20 ||
		ds.Config.AlertBudget != 5 {
		t.Fatalf("created dataset = %+v", ds)
	}
	seg, err := s.OpenSegment(ctx, ds.ID, PhaseBaseline)
	if err != nil {
		t.Fatal(err)
	}
	in := records(3)
	if err := s.Append(ctx, seg.ID, in); err != nil {
		t.Fatal(err)
	}
	if err := s.NoteDrops(ctx, seg.ID, 4); err != nil {
		t.Fatal(err)
	}
	if err := s.NoteDegraded(ctx, seg.ID, "kprobe/vfs_read"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Seal(ctx, seg.ID); err != nil {
		t.Fatal(err)
	}
	s.Close()

	s = openAt(t, path)
	got, err := s.Records(ctx, Query{Dataset: ds.ID})
	if err != nil {
		t.Fatal(err)
	}
	for i := range in {
		if in[i].ID == 0 {
			t.Fatalf("Append did not assign record %d an ID", i)
		}
	}
	if !reflect.DeepEqual(got, in) {
		t.Fatalf("records round trip:\n got %+v\nwant %+v", got, in)
	}
	segs, err := s.Segments(ctx, ds.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(segs) != 1 || !segs[0].Sealed || segs[0].Rows != 3 || segs[0].Drops != 4 ||
		!reflect.DeepEqual(segs[0].Degraded, []string{"kprobe/vfs_read"}) || segs[0].Hash == "" || segs[0].MAC == "" ||
		segs[0].End.IsZero() {
		t.Fatalf("segment = %+v", segs)
	}
	back, err := s.Dataset(ctx, ds.ID)
	if err != nil {
		t.Fatal(err)
	}
	if back.Segments != 1 || back.Rows != 3 || back.Size <= 0 || back.Hash != segs[0].Hash || back.Open != 0 ||
		!back.Created.Equal(ds.Created) || back.Config != ds.Config {
		t.Fatalf("dataset = %+v", back)
	}
	if err := s.Verify(ctx, ds.ID); err != nil {
		t.Fatal(err)
	}
	var v int
	if err := s.db.QueryRowContext(ctx, `PRAGMA user_version`).Scan(&v); err != nil || v != SchemaVersion {
		t.Fatalf("user_version = %d, %v", v, err)
	}
}

func TestStore_DatasetDefaults(t *testing.T) {
	s, _ := openTest(t)
	ds := newDataset(t, s)
	want := DatasetConfig{Name: "t0", RetentionSec: int64(forensics.DefaultRetention / time.Second),
		MaxSize: forensics.DefaultMaxDatasetSize, AlertBudget: forensics.DefaultAlertBudget,
		BaselineMaxSec: int64(forensics.DefaultBaselineMax / time.Second)}
	if ds.Config != want {
		t.Fatalf("config = %+v, want %+v", ds.Config, want)
	}
}

func TestStore_RefusesNewerSchema(t *testing.T) {
	s, path := openTest(t)
	s.Close()
	db, err := sql.Open("sqlite3", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(context.Background(), `PRAGMA user_version = 99`); err != nil {
		t.Fatal(err)
	}
	db.Close()
	if _, err := Open(path, fakeKey(0x11)); err == nil {
		t.Fatal("opened a database written by a newer schema")
	}
}

func TestStore_RefusesSymlinkedPath(t *testing.T) {
	dir := t.TempDir()
	realDir := filepath.Join(dir, "real")
	if err := os.Mkdir(realDir, 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(realDir, link); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(filepath.Join(link, "forensics.db"), fakeKey(1)); err == nil {
		t.Fatal("opened under a symlinked directory")
	}
	target := filepath.Join(realDir, "target.db")
	if err := os.WriteFile(target, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(realDir, "forensics.db")); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(filepath.Join(realDir, "forensics.db"), fakeKey(1)); err == nil {
		t.Fatal("opened a symlinked database file")
	}
}

func TestStore_ModesAndLooseDirRefused(t *testing.T) {
	s, path := openTest(t)
	s.Close()
	for p, want := range map[string]os.FileMode{filepath.Dir(path): 0o700, path: 0o600} {
		fi, err := os.Stat(p)
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != want {
			t.Fatalf("%s mode %04o, want %04o", p, fi.Mode().Perm(), want)
		}
	}
	if err := os.Chmod(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(path, fakeKey(0x11)); err == nil {
		t.Fatal("opened under a group/other-accessible directory")
	}
}

func TestSegment_AppendSealedAndOpenWhileActive(t *testing.T) {
	ctx := context.Background()
	s, _ := openTest(t)
	ds := newDataset(t, s)
	other := newDataset(t, s)
	seg, err := s.OpenSegment(ctx, ds.ID, PhaseBaseline)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.OpenSegment(ctx, ds.ID, PhaseBaseline); !errors.Is(err, ErrActive) {
		t.Fatalf("second OpenSegment: %v, want ErrActive", err)
	}
	if _, err := s.OpenSegment(ctx, other.ID, PhaseBaseline); !errors.Is(err, ErrActive) {
		t.Fatalf("OpenSegment on another dataset while one collects: %v, want ErrActive", err)
	}
	if err := s.RemoveDataset(ctx, ds.ID, false); !errors.Is(err, ErrActive) {
		t.Fatalf("RemoveDataset while collecting: %v, want ErrActive", err)
	}
	if _, err := s.Seal(ctx, seg.ID); err != nil {
		t.Fatal(err)
	}
	if err := s.Append(ctx, seg.ID, records(1)); !errors.Is(err, ErrSealed) {
		t.Fatalf("Append to sealed: %v, want ErrSealed", err)
	}
	if _, err := s.Seal(ctx, seg.ID); !errors.Is(err, ErrSealed) {
		t.Fatalf("Seal twice: %v, want ErrSealed", err)
	}
	if err := s.NoteDrops(ctx, seg.ID, 1); !errors.Is(err, ErrSealed) {
		t.Fatalf("NoteDrops on sealed: %v, want ErrSealed", err)
	}
	if err := s.Append(ctx, 9999, records(1)); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Append to missing segment: %v, want ErrNotFound", err)
	}
	if _, err := s.OpenSegment(ctx, "nope", PhaseBaseline); !errors.Is(err, ErrNotFound) {
		t.Fatalf("OpenSegment on missing dataset: %v, want ErrNotFound", err)
	}
}

func TestSegment_TamperedRowFailsVerify(t *testing.T) {
	ctx := context.Background()
	s, path := openTest(t)
	ds := newDataset(t, s)
	collect(t, s, ds.ID, records(3))
	if err := s.Verify(ctx, ds.ID); err != nil {
		t.Fatalf("untampered: %v", err)
	}
	rawExec(t, path, `UPDATE records SET bytes = 1 WHERE id = (SELECT MIN(id) FROM records)`)
	if err := s.Verify(ctx, ds.ID); !errors.Is(err, ErrIntegrity) {
		t.Fatalf("Verify after a row edit: %v, want ErrIntegrity", err)
	}
}

func TestSegment_TamperClassesFailVerify(t *testing.T) {
	cases := map[string]string{
		"row deleted":       `DELETE FROM records WHERE id = (SELECT MAX(id) FROM records)`,
		"drops hidden":      `UPDATE segments SET drops = 0 WHERE id = (SELECT MIN(id) FROM segments)`,
		"degraded hidden":   `UPDATE segments SET degraded = '[]' WHERE id = (SELECT MIN(id) FROM segments)`,
		"seal undone":       `UPDATE segments SET sealed = 0 WHERE id = (SELECT MAX(id) FROM segments)`,
		"newest dropped":    `DELETE FROM segments WHERE id = (SELECT MAX(id) FROM segments)`,
		"oldest dropped":    `DELETE FROM segments WHERE id = (SELECT MIN(id) FROM segments)`,
		"prune count faked": `UPDATE datasets SET pruned = pruned + 1`,
		"retention changed": `UPDATE datasets SET retention_sec = 1`,
		"string edited":     `UPDATE strings SET s = 'x' WHERE s = '/home/u/.ssh/id_ed25519'`,
		"string deleted":    `DELETE FROM strings WHERE s = 'node'`,
		"row re-pointed": `UPDATE records SET path = (SELECT id FROM strings WHERE s = '/tmp/x' LIMIT 1)
			WHERE id = (SELECT MIN(id) FROM records)`,
	}
	for name, q := range cases {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			s, path := openTest(t)
			ds := newDataset(t, s)
			seg, err := s.OpenSegment(ctx, ds.ID, PhaseBaseline)
			if err != nil {
				t.Fatal(err)
			}
			if err := s.Append(ctx, seg.ID, records(2)); err != nil {
				t.Fatal(err)
			}
			if err := s.NoteDrops(ctx, seg.ID, 3); err != nil {
				t.Fatal(err)
			}
			if err := s.NoteDegraded(ctx, seg.ID, "kprobe/vfs_read"); err != nil {
				t.Fatal(err)
			}
			if _, err := s.Seal(ctx, seg.ID); err != nil {
				t.Fatal(err)
			}
			collect(t, s, ds.ID, records(2))
			rawExec(t, path, q)
			if err := s.Verify(ctx, ds.ID); !errors.Is(err, ErrIntegrity) {
				t.Fatalf("Verify: %v, want ErrIntegrity", err)
			}
		})
	}
}

func TestVerify_WrongKeyFails(t *testing.T) {
	ctx := context.Background()
	s, path := openTest(t)
	ds := newDataset(t, s)
	collect(t, s, ds.ID, records(2))
	s.Close()
	other, err := Open(path, fakeKey(0x22))
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	if err := other.Verify(ctx, ds.ID); !errors.Is(err, ErrIntegrity) {
		t.Fatalf("Verify under another key: %v, want ErrIntegrity", err)
	}
}

func TestDataset_ResumeAppendsNeverRewrites(t *testing.T) {
	ctx := context.Background()
	s, _ := openTest(t)
	ds := newDataset(t, s)
	first := collect(t, s, ds.ID, records(2))
	before, err := s.Records(ctx, Query{Dataset: ds.ID})
	if err != nil {
		t.Fatal(err)
	}
	headBefore, err := s.Dataset(ctx, ds.ID)
	if err != nil {
		t.Fatal(err)
	}

	second := collect(t, s, ds.ID, records(3))
	if second.ID == first.ID {
		t.Fatal("resume reused the sealed segment")
	}
	segs, err := s.Segments(ctx, ds.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(segs) != 2 || !reflect.DeepEqual(segs[0], first) {
		t.Fatalf("sealed segment changed on resume:\n got %+v\nwant %+v", segs[0], first)
	}
	after, err := s.Records(ctx, Query{Dataset: ds.ID})
	if err != nil {
		t.Fatal(err)
	}
	if len(after) != 5 || !reflect.DeepEqual(after[:2], before) {
		t.Fatalf("first segment's records changed on resume")
	}
	ds2, err := s.Dataset(ctx, ds.ID)
	if err != nil {
		t.Fatal(err)
	}
	if ds2.Hash != second.Hash || ds2.Hash == headBefore.Hash || ds2.Segments != 2 || ds2.Rows != 5 {
		t.Fatalf("dataset after resume = %+v", ds2)
	}
	if err := s.Verify(ctx, ds.ID); err != nil {
		t.Fatal(err)
	}
	// The chain: the same rows under a different predecessor hash differently.
	alone := newDataset(t, s)
	if collect(t, s, alone.ID, records(3)).Hash == second.Hash {
		t.Fatal("segment hash is not chained to the previous segment")
	}
}

func TestPrune_Retention(t *testing.T) {
	ctx := context.Background()
	s, _ := openTest(t)
	clock := time.Unix(1_700_000_000, 0)
	s.now = func() time.Time { return clock }
	ds, err := s.CreateDataset(ctx, DatasetConfig{Name: "r", RetentionSec: 3600})
	if err != nil {
		t.Fatal(err)
	}
	old := collectPhase(t, s, ds.ID, PhaseDetection, records(2))
	clock = clock.Add(2 * time.Hour)
	kept := collectPhase(t, s, ds.ID, PhaseDetection, records(2))
	open, err := s.OpenSegment(ctx, ds.ID, PhaseDetection)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Append(ctx, open.ID, records(1)); err != nil {
		t.Fatal(err)
	}
	// Only old ended more than an hour before now; open never ended.
	n, err := s.Prune(ctx, ds.ID, clock.Add(30*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("removed %d, want 1 (%d)", n, old.ID)
	}
	segs, err := s.Segments(ctx, ds.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(segs) != 3 || segs[0].ID != old.ID || !segs[0].Pruned || segs[1].ID != kept.ID || segs[1].Pruned ||
		segs[2].ID != open.ID || segs[2].Pruned {
		t.Fatalf("segments after prune = %+v", segs)
	}
	back, err := s.Dataset(ctx, ds.ID)
	if err != nil {
		t.Fatal(err)
	}
	if back.Pruned != 1 || back.Hash != kept.Hash || back.Rows != 3 {
		t.Fatalf("dataset after prune = %+v", back)
	}
	if got, _ := s.Records(ctx, Query{Dataset: ds.ID}); len(got) != 3 {
		t.Fatalf("records after prune = %d, want 3", len(got))
	}
	if err := s.Verify(ctx, ds.ID); err != nil {
		t.Fatalf("Verify after prune: %v", err)
	}
	// Far in the future: every sealed segment expires, the open one stays.
	if n, err := s.Prune(ctx, ds.ID, clock.Add(1000*time.Hour)); err != nil || n != 1 {
		t.Fatalf("second prune: %d, %v", n, err)
	}
	if segs, _ := s.Segments(ctx, ds.ID); len(segs) != 3 || !segs[1].Pruned || segs[2].Pruned {
		t.Fatalf("open segment pruned: %+v", segs)
	}
	if back, _ := s.Dataset(ctx, ds.ID); back.Pruned != 2 || back.Hash != kept.Hash {
		t.Fatalf("dataset after full prune = %+v", back)
	}
	if err := s.Verify(ctx, ds.ID); err != nil {
		t.Fatalf("Verify after full prune: %v", err)
	}
}

func TestPrune_TamperedEndNotTrusted(t *testing.T) {
	ctx := context.Background()
	s, path := openTest(t)
	ds := newDataset(t, s)
	seg := collectPhase(t, s, ds.ID, PhaseDetection, records(2))
	rawExec(t, path, `UPDATE segments SET end_ns = 1 WHERE id = ?`, seg.ID)
	if _, err := s.Prune(ctx, ds.ID, time.Now()); !errors.Is(err, ErrIntegrity) {
		t.Fatalf("Prune on a back-dated segment: %v, want ErrIntegrity", err)
	}
	if segs, _ := s.Segments(ctx, ds.ID); len(segs) != 1 {
		t.Fatal("a back-dated segment was pruned")
	}
}

func TestPrune_SizeCapSealedOnly(t *testing.T) {
	ctx := context.Background()
	s, _ := openTest(t)
	ds, err := s.CreateDataset(ctx, DatasetConfig{Name: "c", MaxSize: 1})
	if err != nil {
		t.Fatal(err)
	}
	a := collectPhase(t, s, ds.ID, PhaseDetection, records(2))
	b := collectPhase(t, s, ds.ID, PhaseDetection, records(2))
	seg, err := s.OpenSegment(ctx, ds.ID, PhaseDetection)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Append(ctx, seg.ID, records(2)); err != nil {
		t.Fatal(err)
	}
	n, err := s.Prune(ctx, ds.ID, b.End)
	if err != nil {
		t.Fatal(err)
	}
	if n != 2 {
		t.Fatalf("removed %d, want both sealed segments", n)
	}
	segs, _ := s.Segments(ctx, ds.ID)
	if len(segs) != 3 || !segs[0].Pruned || !segs[1].Pruned || segs[2].ID != seg.ID || segs[2].Sealed || segs[2].Pruned {
		t.Fatalf("size cap touched the open segment: %+v", segs)
	}
	if back, _ := s.Dataset(ctx, ds.ID); back.Pruned != 2 || back.Hash != b.Hash {
		t.Fatalf("dataset = %+v (a=%s)", back, a.Hash)
	}

	// A cap of one and a half segments on disk keeps the newest and drops only the oldest. The
	// segments are big enough that rows, not the schema's fixed pages, decide the file's size.
	s2, _ := openTest(t)
	probe := newDataset(t, s2)
	collectPhase(t, s2, probe.ID, PhaseDetection, distinctRecords(2000, 0))
	one, err := s2.Dataset(ctx, probe.ID)
	if err != nil {
		t.Fatal(err)
	}
	s3, _ := openTest(t)
	fit, err := s3.CreateDataset(ctx, DatasetConfig{Name: "c2", MaxSize: one.Size * 3 / 2})
	if err != nil {
		t.Fatal(err)
	}
	first := collectPhase(t, s3, fit.ID, PhaseDetection, distinctRecords(2000, 0))
	second := collectPhase(t, s3, fit.ID, PhaseDetection, distinctRecords(2000, 1))
	if n, err := s3.Prune(ctx, fit.ID, second.End); err != nil || n != 1 {
		t.Fatalf("prune to fit: %d, %v", n, err)
	}
	if segs, _ := s3.Segments(ctx, fit.ID); len(segs) != 2 || !segs[0].Pruned || segs[1].ID != second.ID ||
		segs[1].Pruned {
		t.Fatalf("kept %+v, want only %d (dropped %d)", segs, second.ID, first.ID)
	}
	if err := s3.Verify(ctx, fit.ID); err != nil {
		t.Fatal(err)
	}
}

// distinctRecords is n records whose paths differ (batch keeps two calls' paths apart).
func distinctRecords(n, batch int) []forensics.Record {
	out := records(n)
	for i := range out {
		out[i].Path = fmt.Sprintf("/home/u/.ssh/%d/known_hosts.%d", batch, i)
	}
	return out
}

func TestDataset_ListAndRemove(t *testing.T) {
	ctx := context.Background()
	s, _ := openTest(t)
	a := newDataset(t, s)
	b := newDataset(t, s)
	collect(t, s, a.ID, records(2))
	if _, err := s.SaveFinding(ctx, &doc.Finding{Dataset: a.ID, Severity: doc.SeverityLow}); err != nil {
		t.Fatal(err)
	}
	list, err := s.Datasets(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 2 || list[0].ID != a.ID || list[1].ID != b.ID {
		t.Fatalf("Datasets = %+v", list)
	}
	if err := s.RemoveDataset(ctx, a.ID, false); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Dataset(ctx, a.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("removed dataset still there: %v", err)
	}
	if got, _ := s.Records(ctx, Query{Dataset: a.ID}); len(got) != 0 {
		t.Fatal("records survived RemoveDataset")
	}
	if got, _ := s.Findings(ctx, FindingFilter{}); len(got) != 0 {
		t.Fatal("findings survived RemoveDataset")
	}
	if err := s.RemoveDataset(ctx, a.ID, false); !errors.Is(err, ErrNotFound) {
		t.Fatalf("second remove: %v", err)
	}
}

func TestRecords_QueryFilters(t *testing.T) {
	ctx := context.Background()
	s, _ := openTest(t)
	ds := newDataset(t, s)
	recs := records(4)
	recs[1].Exe = forensics.InodeKey{Dev: 1, Ino: 2}
	recs[2].Outcome = forensics.OutcomeAllowed
	recs[3].Endpoint = "5.6.7.8:80"
	collect(t, s, ds.ID, recs)
	proc := recs[0].Proc
	cases := map[string]struct {
		q    Query
		want []int64
	}{
		"exe":      {Query{Dataset: ds.ID, Exe: forensics.InodeKey{Dev: 1, Ino: 2}}, []int64{recs[1].ID}},
		"file":     {Query{Dataset: ds.ID, File: recs[2].File}, []int64{recs[2].ID}},
		"proc":     {Query{Dataset: ds.ID, Proc: &proc}, []int64{recs[0].ID}},
		"outcome":  {Query{Dataset: ds.ID, Outcome: forensics.OutcomeAllowed}, []int64{recs[2].ID}},
		"endpoint": {Query{Dataset: ds.ID, Endpoint: "5.6.7.8:80"}, []int64{recs[3].ID}},
		"time":     {Query{Dataset: ds.ID, From: recs[1].Wall, To: recs[2].Wall}, []int64{recs[1].ID, recs[2].ID}},
		"ids":      {Query{IDs: []int64{recs[3].ID, recs[0].ID}}, []int64{recs[0].ID, recs[3].ID}},
		"limit":    {Query{Dataset: ds.ID, Limit: 2}, []int64{recs[0].ID, recs[1].ID}},
		"domain":   {Query{Dataset: ds.ID, Domain: "none"}, nil},
	}
	for name, c := range cases {
		got, err := s.Records(ctx, c.q)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		var ids []int64
		for _, r := range got {
			ids = append(ids, r.ID)
		}
		if !reflect.DeepEqual(ids, c.want) {
			t.Fatalf("%s: ids %v, want %v", name, ids, c.want)
		}
	}
}

func TestFindings_RoundTripFilterVerdict(t *testing.T) {
	ctx := context.Background()
	s, _ := openTest(t)
	ds := newDataset(t, s)
	recs := records(2)
	collect(t, s, ds.ID, recs)
	hi := &doc.Finding{
		Schema: doc.SchemaVersion, Dataset: ds.ID, Severity: doc.SeverityHigh, Score: 0.5,
		Sources: []doc.Source{doc.SourceRule}, Tags: []string{"exfiltration"}, Lineage: []string{"npm", "node"},
		Facts: []doc.Fact{{Text: "read 411 B", Outcome: forensics.OutcomeAllowed, Wall: recs[0].Wall, Evidence: []int64{recs[0].ID}}},
	}
	hi.Episode.Start = recs[0].Wall
	hi.Episode.Records = []int64{recs[0].ID, recs[1].ID}
	id, err := s.SaveFinding(ctx, hi)
	if err != nil {
		t.Fatal(err)
	}
	if id == 0 || hi.ID != id {
		t.Fatalf("SaveFinding id %d, finding.ID %d", id, hi.ID)
	}
	lo := &doc.Finding{Dataset: ds.ID, Severity: doc.SeverityLow, Sources: []doc.Source{doc.SourceModel}}
	lo.Episode.Start = recs[0].Wall + int64(time.Hour)
	if _, err := s.SaveFinding(ctx, lo); err != nil {
		t.Fatal(err)
	}

	got, err := s.Finding(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, hi) {
		t.Fatalf("finding round trip:\n got %+v\nwant %+v", got, hi)
	}
	if _, err := s.Finding(ctx, 9999); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing finding: %v", err)
	}

	check := func(name string, f FindingFilter, want ...int64) {
		t.Helper()
		list, err := s.Findings(ctx, f)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		var ids []int64
		for _, x := range list {
			ids = append(ids, x.ID)
		}
		if !reflect.DeepEqual(ids, want) {
			t.Fatalf("%s: %v, want %v", name, ids, want)
		}
	}
	none, mal := doc.VerdictNone, doc.VerdictMalicious
	check("all newest first", FindingFilter{}, lo.ID, hi.ID)
	check("severity at least medium", FindingFilter{Severity: doc.SeverityMedium}, hi.ID)
	check("source", FindingFilter{Source: doc.SourceModel}, lo.ID)
	check("since", FindingFilter{Since: time.Unix(0, recs[0].Wall+1)}, lo.ID)
	check("exe from episode records", FindingFilter{Exe: recs[0].Exe}, hi.ID)
	check("resource", FindingFilter{Resource: "ssh"}, hi.ID)
	check("limit", FindingFilter{Limit: 1}, lo.ID)
	check("unmarked", FindingFilter{Verdict: &none}, lo.ID, hi.ID)

	if err := s.SetVerdict(ctx, hi.ID, doc.VerdictMalicious); err != nil {
		t.Fatal(err)
	}
	check("malicious", FindingFilter{Verdict: &mal}, hi.ID)
	check("unmarked after verdict", FindingFilter{Verdict: &none}, lo.ID)
	if got, _ := s.Finding(ctx, hi.ID); got.Verdict != doc.VerdictMalicious {
		t.Fatalf("verdict = %q", got.Verdict)
	}
	if err := s.SetVerdict(ctx, hi.ID, "bogus"); err == nil {
		t.Fatal("accepted an unknown verdict")
	}
	if err := s.SetVerdict(ctx, 9999, doc.VerdictBenign); !errors.Is(err, ErrNotFound) {
		t.Fatalf("verdict on missing finding: %v", err)
	}
	if err := s.SetVerdict(ctx, hi.ID, doc.VerdictNone); err != nil {
		t.Fatal(err)
	}
	check("cleared", FindingFilter{Verdict: &none}, lo.ID, hi.ID)
}

func TestStore_RefusesOverflowingRetention(t *testing.T) {
	s, _ := openTest(t)
	if _, err := s.CreateDataset(context.Background(), DatasetConfig{Name: "long", RetentionSec: 1 << 62}); err == nil {
		t.Fatal("accepted a retention whose cutoff overflows int64 ns")
	}
}

func TestRecords_QueryKindPIDResource(t *testing.T) {
	ctx := context.Background()
	s, _ := openTest(t)
	ds := newDataset(t, s)
	recs := records(3)
	recs[1].Kind = forensics.KindNet
	recs[2].Resource = "gpg"
	collect(t, s, ds.ID, recs)
	cases := map[string]struct {
		q    Query
		want []int64
	}{
		"kind":     {Query{Dataset: ds.ID, Kind: forensics.KindNet}, []int64{recs[1].ID}},
		"pid":      {Query{Dataset: ds.ID, PID: recs[2].Proc.PID}, []int64{recs[2].ID}},
		"resource": {Query{Dataset: ds.ID, Resource: "gpg"}, []int64{recs[2].ID}},
	}
	for name, c := range cases {
		got, err := s.Records(ctx, c.q)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		var ids []int64
		for _, r := range got {
			ids = append(ids, r.ID)
		}
		if !reflect.DeepEqual(ids, c.want) {
			t.Fatalf("%s: ids %v, want %v", name, ids, c.want)
		}
	}
}

func TestFindings_FilterDatasetEpisode(t *testing.T) {
	ctx := context.Background()
	s, _ := openTest(t)
	a, b := newDataset(t, s), newDataset(t, s)
	save := func(ds, ep string) int64 {
		t.Helper()
		f := &doc.Finding{Dataset: ds, Severity: doc.SeverityLow, Sources: []doc.Source{doc.SourceRule}}
		f.Episode.ID = ep
		id, err := s.SaveFinding(ctx, f)
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	a1, a2, b1 := save(a.ID, "ep-1"), save(a.ID, "ep-2"), save(b.ID, "ep-1")
	check := func(name string, f FindingFilter, want ...int64) {
		t.Helper()
		list, err := s.Findings(ctx, f)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		var ids []int64
		for _, x := range list {
			ids = append(ids, x.ID)
		}
		if !reflect.DeepEqual(ids, want) {
			t.Fatalf("%s: %v, want %v", name, ids, want)
		}
	}
	check("dataset", FindingFilter{Dataset: a.ID}, a2, a1)
	check("episode across datasets", FindingFilter{Episode: "ep-1"}, b1, a1)
	check("dataset and episode", FindingFilter{Dataset: a.ID, Episode: "ep-1"}, a1)
	check("dataset limit applies after the filter", FindingFilter{Dataset: a.ID, Limit: 1}, a2)
}

// Seal hashes a big segment in chunks before its write transaction (ls and appends go on); a row
// appended meanwhile must still land under the sealed hash, never outside it.
func TestSeal_RowAppendedDuringWalkIsSealed(t *testing.T) {
	s, _ := openTest(t)
	ctx := context.Background()
	ds := newDataset(t, s)
	seg, err := s.OpenSegment(ctx, ds.ID, PhaseBaseline)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Append(ctx, seg.ID, records(digestBatch+5)); err != nil {
		t.Fatal(err)
	}
	var reports []forensics.Progress
	sealCtx := forensics.WithProgress(ctx, func(p forensics.Progress) {
		reports = append(reports, p)
		if len(reports) == 1 {
			if err := s.Append(ctx, seg.ID, records(1)); err != nil {
				t.Error(err)
			}
		}
	})
	sealed, err := s.Seal(sealCtx, seg.ID)
	if err != nil {
		t.Fatal(err)
	}
	if sealed.Rows != digestBatch+6 {
		t.Fatalf("sealed %d rows, want %d", sealed.Rows, digestBatch+6)
	}
	if err := s.Verify(ctx, ds.ID); err != nil {
		t.Fatalf("verify after a concurrent append: %v", err)
	}
	if len(reports) < 2 || reports[0].Stage != fmt.Sprintf("sealing segment %d", seg.ID) ||
		reports[0].Done != digestBatch || reports[0].Total != digestBatch+5 {
		t.Fatalf("progress %+v", reports)
	}
}

// Volume groups by the exe's dev:ino, not its name: two binaries named alike stay apart.
func TestVolume_GroupsByOpExeResource(t *testing.T) {
	s, _ := openTest(t)
	ctx := context.Background()
	ds := newDataset(t, s)
	mk := func(kind forensics.Kind, op string, ino uint64, res string) forensics.Record {
		return forensics.Record{Kind: kind, Op: op, Wall: 1, Exe: forensics.InodeKey{Dev: 1 << 40, Ino: ino},
			ExePath: "/usr/bin/firefox", Comm: "firefox", Resource: res}
	}
	var recs []forensics.Record
	for range 5 {
		recs = append(recs, mk(forensics.KindNet, "RECV", 7, ""))
	}
	recs = append(recs, mk(forensics.KindNet, "RECV", 8, ""), mk(forensics.KindGuard, "READ", 7, "firefox"),
		mk(forensics.KindGuard, "READ", 7, "firefox"))
	collect(t, s, ds.ID, recs)
	v, err := s.Volume(ctx, ds.ID, 10)
	if err != nil {
		t.Fatal(err)
	}
	if v.Rows != 8 || len(v.ByOp) != 2 || v.ByOp[0].Op != "RECV" || v.ByOp[0].Rows != 6 {
		t.Fatalf("by op %+v (rows %d)", v.ByOp, v.Rows)
	}
	if len(v.ByExe) != 3 || v.ByExe[0].Rows != 5 || v.ByExe[0].Exe.Ino != 7 || v.ByExe[0].Exe.Dev != 1<<40 ||
		v.ByExe[0].Comm != "firefox" {
		t.Fatalf("by exe %+v", v.ByExe)
	}
	if len(v.ByResource) != 1 || v.ByResource[0].Resource != "firefox" || v.ByResource[0].Rows != 2 {
		t.Fatalf("by resource %+v", v.ByResource)
	}
	if _, err := s.Volume(ctx, "nope", 10); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown dataset: %v", err)
	}
}

// A big dataset's records go in batches with progress (rows removed of its rows); a refused
// remove deletes nothing.
func TestRemoveDataset_BatchedWithProgress(t *testing.T) {
	s, _ := openTest(t)
	ctx := context.Background()
	ds := newDataset(t, s)
	seg, err := s.OpenSegment(ctx, ds.ID, PhaseBaseline)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Append(ctx, seg.ID, records(removeBatch+7)); err != nil {
		t.Fatal(err)
	}
	if err := s.RemoveDataset(ctx, ds.ID, false); !errors.Is(err, ErrActive) {
		t.Fatalf("remove with an open segment: %v, want ErrActive", err)
	}
	if recs, err := s.Records(ctx, Query{Dataset: ds.ID}); err != nil || len(recs) != removeBatch+7 {
		t.Fatalf("a refused remove deleted rows: %d left, %v", len(recs), err)
	}
	var reports []forensics.Progress
	rmCtx := forensics.WithProgress(ctx, func(p forensics.Progress) { reports = append(reports, p) })
	if err := s.RemoveDataset(rmCtx, ds.ID, true); err != nil {
		t.Fatal(err)
	}
	if len(reports) < 2 || reports[0].Done != removeBatch || reports[0].Total != removeBatch+7 ||
		reports[len(reports)-1].Done != removeBatch+7 {
		t.Fatalf("progress %+v", reports)
	}
	if recs, err := s.Records(ctx, Query{Dataset: ds.ID}); err != nil || len(recs) != 0 {
		t.Fatalf("%d records left, %v", len(recs), err)
	}
	if _, err := s.Dataset(ctx, ds.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("dataset still listed: %v", err)
	}
}

func TestDataset_NameIsRequiredAndUnique(t *testing.T) {
	ctx := context.Background()
	s, _ := openTest(t)
	create := func(name string) (Dataset, error) { return s.CreateDataset(ctx, DatasetConfig{Name: name}) }
	laptop, err := create("laptop")
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"", " \t", "a\x1b[2J", "a\nb", "a\u202eb", strings.Repeat("n", maxNameLen+1)} {
		if _, err := create(bad); err == nil {
			t.Errorf("name %q was accepted", bad)
		}
	}
	for _, used := range []string{"laptop", laptop.ID} {
		if _, err := create(used); !errors.Is(err, ErrExists) {
			t.Errorf("name %q: %v, want ErrExists", used, err)
		}
	}
	if all, err := s.Datasets(ctx); err != nil || len(all) != 1 {
		t.Fatalf("a refused name left a dataset: %+v, %v", all, err)
	}
	if err := s.RemoveDataset(ctx, laptop.ID, false); err != nil {
		t.Fatal(err)
	}
	if _, err := create("laptop"); err != nil {
		t.Errorf("the name of a removed dataset: %v", err)
	}
}

func TestResolveDataset(t *testing.T) {
	ctx := context.Background()
	s, _ := openTest(t)
	a := newDataset(t, s)
	// Datasets of versions that checked no names: rm by one of these must never pick another dataset.
	shadow, twin, unnamed := storeLegacy(t, s, a.ID), storeLegacy(t, s, a.Config.Name), storeLegacy(t, s, "")
	for ref, want := range map[string]string{a.ID: a.ID, shadow: shadow, twin: twin, unnamed: unnamed} {
		if got, err := s.ResolveDataset(ctx, ref); err != nil || got != want {
			t.Errorf("ResolveDataset(%q) = %q, %v; want %q", ref, got, err, want)
		}
	}
	if _, err := s.ResolveDataset(ctx, a.Config.Name); err == nil || !strings.Contains(err.Error(), twin) ||
		!strings.Contains(err.Error(), a.ID) {
		t.Errorf("a duplicate name: %v, want both ids", err)
	}
	if err := s.RemoveDataset(ctx, twin, false); err != nil {
		t.Fatal(err)
	}
	if got, err := s.ResolveDataset(ctx, a.Config.Name); err != nil || got != a.ID {
		t.Errorf("by name = %q, %v; want %q", got, err, a.ID)
	}
	for _, none := range []string{"", "nope", a.ID[:8], strings.ToUpper(a.Config.Name)} {
		if _, err := s.ResolveDataset(ctx, none); !errors.Is(err, ErrNotFound) {
			t.Errorf("ResolveDataset(%q) = %v, want ErrNotFound", none, err)
		}
	}
}
