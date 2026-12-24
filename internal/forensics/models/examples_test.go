package models

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Virgula0/app-listener/internal/forensics"
	"github.com/Virgula0/app-listener/internal/forensics/attacks"
	"github.com/Virgula0/app-listener/internal/forensics/doc"
	"github.com/Virgula0/app-listener/internal/forensics/features"
	"github.com/Virgula0/app-listener/internal/forensics/graph"
	"github.com/Virgula0/app-listener/internal/forensics/model"
	"github.com/Virgula0/app-listener/internal/forensics/store"
	"github.com/Virgula0/app-listener/internal/forensics/wire"
)

// mark stores a finding on tree pid, stamped at, in a dataset of its own, and marks it v.
func (f *fixture) mark(t *testing.T, dataset string, at int64, pid uint32, v doc.Verdict) int64 {
	t.Helper()
	recs := tree(at, pid, "8.8.8.8:443")
	fd := doc.Finding{Schema: doc.SchemaVersion, Dataset: dataset, Severity: doc.SeverityMedium, Sources: []doc.Source{doc.SourceRule},
		Episode: graph.Episode{ID: "e", Root: recs[1].Proc, Start: at, End: recs[len(recs)-1].Wall}}
	for i := range recs {
		recs[i].ID = int64(pid)*1000 + int64(i)
		fd.Episode.Records = append(fd.Episode.Records, recs[i].ID)
		fd.Timeline = append(fd.Timeline, doc.TimelineEntry{Record: recs[i]})
	}
	id, err := f.st.SaveFinding(t.Context(), &fd)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.st.SetVerdict(t.Context(), id, v); err != nil {
		t.Fatal(err)
	}
	return id
}

// middle points f at a baseline whose trees are neither its youngest part nor the one that calibrates.
func (f *fixture) middle(t *testing.T) {
	t.Helper()
	ds, err := f.st.CreateDataset(t.Context(), store.DatasetConfig{Name: "middle", AlertBudget: 4})
	if err != nil {
		t.Fatal(err)
	}
	seg, err := f.st.OpenSegment(t.Context(), ds.ID, store.PhaseBaseline)
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(400 * time.Millisecond)
	now := time.Now().UnixNano()
	var recs []forensics.Record
	for i := range 6 {
		recs = append(recs, tree(now-int64(200*time.Millisecond)+int64(i)*10*tick, uint32(100+10*i), "1.2.3.4:443")...)
	}
	recs = append(recs, tree(now-10*tick, 200, "1.2.3.4:443")...)
	if err = f.st.Append(t.Context(), seg.ID, recs); err != nil {
		t.Fatal(err)
	}
	if seg, err = f.st.Seal(t.Context(), seg.ID); err != nil {
		t.Fatal(err)
	}
	f.ds, f.hash = ds, seg.Hash
}

func (f *fixture) other(t *testing.T) string {
	t.Helper()
	ds, err := f.st.CreateDataset(t.Context(), store.DatasetConfig{Name: "other"})
	if err != nil {
		t.Fatal(err)
	}
	return ds.ID
}

func TestTrain_AttackSourcesChosen(t *testing.T) {
	f := newFixture(t)
	f.middle(t)
	f.mark(t, f.other(t), 1e9, 500, doc.VerdictMalicious)
	for source, want := range map[string]struct{ scripted, own, classify bool }{
		"": {true, true, true}, wire.AttacksBoth: {true, true, true}, wire.AttacksScripted: {true, false, true},
		wire.AttacksVerdicts: {false, true, true}, wire.AttacksNone: {},
	} {
		if _, err := f.train(t.Context(), func(r *wire.Request) { r.Name, r.Attacks = "m-"+source, source }); err != nil {
			t.Fatal(err)
		}
		has := func(own bool) bool {
			return slices.ContainsFunc(f.tr.examples, func(s model.Sample) bool { return s.Label.Own == own })
		}
		if has(false) != want.scripted || has(true) != want.own || f.tr.params.Classify != want.classify {
			t.Errorf("%q: scripted %v, verdicts %v, classify %v", source, has(false), has(true), f.tr.params.Classify)
		}
	}
	if _, err := f.train(t.Context(), func(r *wire.Request) { r.Name, r.Attacks = "x", "all" }); err == nil {
		t.Error("an unknown source was accepted")
	}
	if _, err := f.Handle(t.Context(), &wire.Request{Op: wire.OpModelReview, Snapshot: f.hash}); err != nil || len(f.tr.examples) != 0 {
		t.Errorf("a review made %d examples, %v", len(f.tr.examples), err)
	}
}

func TestTrain_CardCountsTheExamples(t *testing.T) {
	f := newFixture(t)
	f.middle(t)
	ds := f.other(t)
	bad := f.mark(t, ds, 1e9, 500, doc.VerdictMalicious)
	f.mark(t, ds, 2e9, 510, doc.VerdictBenign)
	f.mark(t, ds, 3e9, 520, doc.VerdictBenign)
	f.mark(t, ds, 4e9, 530, doc.VerdictIgnoreExe)
	f.mark(t, ds, 5e9, 540, doc.VerdictNone)
	resp, err := f.train(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	c := &resp.Model.Card
	var scripted, harmless int
	for i := range f.tr.examples {
		switch l := f.tr.examples[i].Label; {
		case l.Own:
		case l.Malicious:
			scripted++
		default:
			harmless++
		}
	}
	if want := (model.Examples{Scripted: scripted, Harmless: harmless, Malicious: 1, Benign: 2}); c.Examples == nil || *c.Examples != want || scripted == 0 {
		t.Errorf("card has %+v, want %+v", c.Examples, want)
	}
	i := slices.IndexFunc(f.tr.examples, func(s model.Sample) bool { return s.Label.Own && s.Label.Malicious })
	if i < 0 {
		t.Fatal("the marked finding was not sent")
	}
	own := &f.tr.examples[i]
	if name := c.Attacks[own.Label.Group]; !strings.Contains(name, "finding ") || !strings.Contains(name, "marked malicious") || bad == 0 {
		t.Errorf("group %d is %q", own.Label.Group, name)
	}
	if c.Attacks[0] != attacks.Names()[0] {
		t.Errorf("group 0 is %q", c.Attacks[0])
	}
	// Older than the baseline, it is still judged against all of it.
	if own.Vector.Values[features.Index("has_baseline")] == 0 {
		t.Error("a finding from before the baseline was judged against nothing")
	}
}

func TestTrain_NotesALearnedAttack(t *testing.T) {
	f := newFixture(t)
	if _, err := f.train(t.Context(), func(r *wire.Request) { r.Name = "a" }); err != nil {
		t.Fatal(err)
	}
	learned := f.tr.got[0]
	// A finding that holds a record of the first episode.
	recs, err := f.st.Records(t.Context(), store.Query{Dataset: f.ds.ID, From: learned.Start, To: learned.End})
	if err != nil {
		t.Fatal(err)
	}
	fd := doc.Finding{Schema: doc.SchemaVersion, Dataset: f.ds.ID, Severity: doc.SeverityHigh, Sources: []doc.Source{doc.SourceRule},
		Verdict: doc.VerdictMalicious, Episode: graph.Episode{ID: "e", Start: learned.Start, End: learned.End, Records: []int64{recs[0].ID}},
		Timeline: []doc.TimelineEntry{{Record: recs[0]}}}
	if _, err = f.st.SaveFinding(t.Context(), &fd); err != nil {
		t.Fatal(err)
	}
	noted := func(name string, exclude ...string) bool {
		resp, err := f.train(t.Context(), func(r *wire.Request) { r.Name, r.Exclude, r.Attacks = name, exclude, wire.AttacksNone })
		if err != nil {
			t.Fatal(err)
		}
		return slices.ContainsFunc(resp.Notes, func(n string) bool {
			return strings.Contains(n, "marked malicious") && strings.Contains(n, learned.Episode)
		})
	}
	if !noted("b") {
		t.Error("an attack learned as normal is not mentioned")
	}
	if noted("c", learned.Episode) {
		t.Error("still mentioned once left out")
	}
}
