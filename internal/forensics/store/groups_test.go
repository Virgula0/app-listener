package store

import (
	"context"
	"database/sql"
	"errors"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/Virgula0/app-listener/internal/forensics"
	"github.com/Virgula0/app-listener/internal/forensics/doc"
)

var (
	exeNode = forensics.InodeKey{Dev: 259, Ino: 1838}
	// exeBig has the top bit set: stored bit-cast, so it reads back negative without u64col.
	exeBig = forensics.InodeKey{Dev: 1 << 63, Ino: 1<<64 - 1}
)

// saveRule saves a finding detector raised about exe, i hours after the epoch.
func saveRule(t *testing.T, s *DB, dataset, detector string, exe forensics.InodeKey, i int, sev doc.Severity) *doc.Finding {
	t.Helper()
	f := &doc.Finding{Dataset: dataset, Severity: sev, Sources: []doc.Source{doc.SourceRule},
		Reasons:  []doc.Reason{{Source: doc.SourceRule, Detector: detector, Evidence: []int64{7}}},
		Timeline: []doc.TimelineEntry{{Record: forensics.Record{ID: 7, Exe: exe}}}}
	f.Episode.Start = int64(i+1) * int64(time.Hour)
	if _, err := s.SaveFinding(context.Background(), f); err != nil {
		t.Fatal(err)
	}
	return f
}

func pageIDs(t *testing.T, s *DB, f FindingFilter) []int64 { //nolint:gocritic // test helper
	t.Helper()
	fs, err := s.Findings(context.Background(), f)
	if err != nil {
		t.Fatal(err)
	}
	out := make([]int64, len(fs))
	for i := range fs {
		out[i] = fs[i].ID
	}
	return out
}

func TestFindings_PagesCoverTheListOnce(t *testing.T) {
	for _, byScore := range []bool{false, true} {
		s, _ := openTest(t)
		ds := newDataset(t, s)
		save := func(hour int, score float64) {
			t.Helper()
			f := &doc.Finding{Dataset: ds.ID, Severity: doc.SeverityLow, Sources: []doc.Source{doc.SourceModel}, Score: score}
			f.Episode.Start = int64(hour) * int64(time.Hour)
			if _, err := s.SaveFinding(context.Background(), f); err != nil {
				t.Fatal(err)
			}
		}
		for i, x := range []float64{0.5, 0, 0.9, 0.5, 0, 0.5, 0.1} {
			save(i/2+1, x) // pairs share a start: the id breaks the tie
		}
		want := pageIDs(t, s, FindingFilter{ByScore: byScore})
		var got []int64
		for page := pageIDs(t, s, FindingFilter{ByScore: byScore, Limit: 2}); len(page) > 0; {
			got = append(got, page...)
			save(100, 1) // on top of either order: it must not shift the pages below
			page = pageIDs(t, s, FindingFilter{ByScore: byScore, Before: got[len(got)-1], Limit: 2})
		}
		if len(want) != 7 || !slices.Equal(got, want) {
			t.Fatalf("by score %v: pages %v, want %v", byScore, got, want)
		}
		if _, err := s.Findings(context.Background(), FindingFilter{Before: 9999}); !errors.Is(err, ErrNotFound) {
			t.Fatalf("a page after a missing finding: %v", err)
		}
	}
}

func TestFindings_ByScoreFollowsAttachedModel(t *testing.T) {
	ctx := context.Background()
	s, _ := openTest(t)
	ds := newDataset(t, s)
	a := saveRule(t, s, ds.ID, "r", exeNode, 0, doc.SeverityHigh)
	b := saveRule(t, s, ds.ID, "r", exeNode, 1, doc.SeverityHigh)
	if err := s.AttachModel(ctx, a.ID, &doc.ModelScore{Name: "m", Hash: "h"}, 0.99, nil); err != nil {
		t.Fatal(err)
	}
	if got := pageIDs(t, s, FindingFilter{ByScore: true}); !slices.Equal(got, []int64{a.ID, b.ID}) {
		t.Fatalf("by score %v, want the scored finding first", got)
	}
	if gs, _, err := s.FindingGroups(ctx, FindingFilter{}, 10); err != nil || len(gs) != 1 || gs[0].Score != 0.99 {
		t.Fatalf("groups %+v, %v: a model's score must not move a rule's finding to another group", gs, err)
	}
}

func TestFindingGroups(t *testing.T) {
	ctx := context.Background()
	s, _ := openTest(t)
	ds, other := newDataset(t, s), newDataset(t, s)
	r1 := saveRule(t, s, ds.ID, "read", exeNode, 0, doc.SeverityMedium)
	big := saveRule(t, s, ds.ID, "read", exeBig, 1, doc.SeverityHigh)
	r2 := saveRule(t, s, other.ID, "read", exeNode, 2, doc.SeverityLow)
	del := saveRule(t, s, ds.ID, "self-delete", exeNode, 3, doc.SeverityMedium)
	u1 := saveRule(t, s, ds.ID, "read", forensics.InodeKey{}, 4, doc.SeverityLow)
	u2 := saveRule(t, s, ds.ID, "read", forensics.InodeKey{}, 5, doc.SeverityLow)
	if err := s.SetVerdict(ctx, r1.ID, doc.VerdictBenign); err != nil {
		t.Fatal(err)
	}
	last := int64(50 * time.Hour)
	if err := s.SaveRepeat(ctx, &Repeat{Finding: r1.ID, Episode: "e", Detector: "read", Wall: last}); err != nil {
		t.Fatal(err)
	}
	gs, total, err := s.FindingGroups(ctx, FindingFilter{}, 10)
	if err != nil || total != 5 {
		t.Fatalf("%d groups, %v", total, err)
	}
	var ids [][]int64
	for i := range gs {
		ids = append(ids, gs[i].IDs)
	}
	// Most severe, then largest, then newest; the two of an unknown exe stay apart.
	if want := [][]int64{{big.ID}, {r1.ID, r2.ID}, {del.ID}, {u2.ID}, {u1.ID}}; !reflect.DeepEqual(ids, want) {
		t.Fatalf("groups %v, want %v", ids, want)
	}
	if g := gs[1]; g.Key != (GroupKey{Detector: "read", Exe: exeNode}) || g.Unmarked != 1 || g.Similar != 1 ||
		g.Severity != doc.SeverityMedium || g.Last != last || g.Newest.ID != r2.ID || len(g.Newest.Timeline) != 0 {
		t.Fatalf("group %+v", g)
	}
	for i := range gs[:3] { // a group's key selects what it counts
		if got := pageIDs(t, s, FindingFilter{Group: &gs[i].Key}); len(got) != len(gs[i].IDs) {
			t.Fatalf("group %+v opens to %v", gs[i].Key, got)
		}
	}
	if gs, total, err := s.FindingGroups(ctx, FindingFilter{Dataset: ds.ID}, 1); err != nil || total != 5 || len(gs) != 1 {
		t.Fatalf("limited: %d of %d groups, %v", len(gs), total, err)
	}
	tally, err := s.TallyFindings(ctx, FindingFilter{Severity: doc.SeverityMedium})
	want := Tally{Total: 3, Severities: map[doc.Severity]int{doc.SeverityMedium: 2, doc.SeverityHigh: 1}, Datasets: []string{ds.ID}}
	if err != nil || !reflect.DeepEqual(tally, want) {
		t.Fatalf("tally %+v, %v; want %+v", tally, err, want)
	}
	if err := s.RemoveDataset(ctx, ds.ID, false); err != nil {
		t.Fatal(err)
	}
	var keys int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM finding_keys`).Scan(&keys); err != nil || keys != 1 {
		t.Fatalf("%d keys left after rm, %v; want the other dataset's", keys, err)
	}
}

func TestMigrateV7_KeysOldFindings(t *testing.T) {
	ctx := context.Background()
	s, path := openTest(t)
	ds := newDataset(t, s)
	a := saveRule(t, s, ds.ID, "read", exeBig, 0, doc.SeverityHigh)
	b := saveRule(t, s, ds.ID, "read", exeBig, 1, doc.SeverityHigh)
	bad := saveRule(t, s, ds.ID, "read", exeBig, 2, doc.SeverityHigh)
	s.Close()
	db, err := sql.Open("sqlite3", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{`DROP TABLE finding_keys`, `UPDATE findings SET body = 'x' WHERE wall = 10800000000000`,
		`PRAGMA user_version = 6`} {
		if _, err := db.ExecContext(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	db.Close()

	s = openAt(t, path)
	key := &GroupKey{Detector: "read", Exe: exeBig}
	if got := pageIDs(t, s, FindingFilter{Group: key}); !slices.Equal(got, []int64{b.ID, a.ID}) {
		t.Fatalf("group after migrating %v", got)
	}
	if tally, err := s.TallyFindings(ctx, FindingFilter{}); err != nil || tally.Total != 3 {
		t.Fatalf("tally %+v, %v: unreadable finding %d must still count", tally, err, bad.ID)
	}
}
