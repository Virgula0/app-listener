package models

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"maps"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Virgula0/app-listener/internal/forensics"
	"github.com/Virgula0/app-listener/internal/forensics/features"
	"github.com/Virgula0/app-listener/internal/forensics/model"
	"github.com/Virgula0/app-listener/internal/forensics/model/assoc"
	"github.com/Virgula0/app-listener/internal/forensics/model/fusion"
	"github.com/Virgula0/app-listener/internal/forensics/model/iforest"
	"github.com/Virgula0/app-listener/internal/forensics/model/rarity"
	"github.com/Virgula0/app-listener/internal/forensics/scorer"
	"github.com/Virgula0/app-listener/internal/forensics/store"
	"github.com/Virgula0/app-listener/internal/forensics/trainer"
	"github.com/Virgula0/app-listener/internal/forensics/wire"
)

// tick spaces a tree's records.
const tick = int64(100 * time.Microsecond)

// baselineSpan is so long that what is stored now is in its newest fifth, however slow the sealing.
const baselineSpan = time.Hour

// fakeTrainer takes the feed like the jailed one, then answers.
type fakeTrainer struct {
	calls    atomic.Int32
	params   trainer.Params
	got      []model.Sample // without the examples
	examples []model.Sample
	// answer edits the outcome; nil keeps it.
	answer func(ctx context.Context, out *trainer.Outcome) error
}

func (f *fakeTrainer) Run(ctx context.Context, p *trainer.Params, feed trainer.Feed) (*trainer.Outcome, error) {
	f.calls.Add(1)
	f.params, f.got = *p, nil
	if err := feed(func(s *model.Sample) error { f.got = append(f.got, *s); return nil }); err != nil {
		return nil, err
	}
	f.examples = slices.DeleteFunc(slices.Clone(f.got), func(s model.Sample) bool { return s.Label == nil })
	f.got = slices.DeleteFunc(f.got, func(s model.Sample) bool { return s.Label != nil })
	var ms []model.Model
	raw := map[model.Kind][]float64{}
	for _, fit := range []model.Fitter{rarity.Fit, iforest.Fit} {
		m, err := fit(ctx, f.got, model.FitOptions{Seed: 1, Workers: 1})
		if err != nil {
			return nil, err
		}
		for i := range f.got {
			x, _ := m.Score(&f.got[i])
			raw[m.Kind()] = append(raw[m.Kind()], x)
		}
		ms = append(ms, m)
	}
	fu, err := fusion.Fit(raw)
	if err != nil {
		return nil, err
	}
	last := len(f.got) - 1
	out := &trainer.Outcome{Sent: len(f.got), Fitted: len(f.got) - 1, HeldOut: 1, Threshold: 0.5, ExpectedPerDay: 2,
		Rare: []trainer.Rare{{Ordinal: last, Verdict: scorer.Judge(ms, fu, &f.got[last])}}}
	if !p.Review {
		out.Container = &model.Container{Header: model.Header{Schema: features.SchemaVersion,
			SchemaHash: features.SchemaHash(), SampleVersion: model.SampleVersion, Card: []byte(`{"name":"forged"}`)},
			Sections: slices.Concat(ms[0].Sections(), ms[1].Sections(), fu.Sections())}
	}
	if f.answer != nil {
		if err := f.answer(ctx, out); err != nil {
			return nil, err
		}
	}
	return out, nil
}

type fixture struct {
	*Handler
	st   *store.DB
	path string
	ds   store.Dataset
	hash string
	tr   *fakeTrainer
}

// newFixture is a sealed baseline of 6 trees (sh runs node, which reads a key and connects out), the last one to an endpoint of its own; then detection rows no snapshot may show.
func newFixture(t *testing.T) *fixture {
	t.Helper()
	ctx := t.Context()
	f := &fixture{path: filepath.Join(t.TempDir(), "f", "forensics.db"), tr: &fakeTrainer{}}
	var err error
	if f.st, err = store.Open(f.path, bytes.NewReader(bytes.Repeat([]byte{7}, 32))); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.st.Close() })
	if f.ds, err = f.st.CreateDataset(ctx, store.DatasetConfig{Name: "base", AlertBudget: 4}); err != nil {
		t.Fatal(err)
	}
	seal := func(seg store.Segment, recs []forensics.Record) string {
		if err := f.st.Append(ctx, seg.ID, recs); err != nil {
			t.Fatal(err)
		}
		if seg, err = f.st.Seal(ctx, seg.ID); err != nil {
			t.Fatal(err)
		}
		return seg.Hash
	}
	seg := f.openBaseline(t, f.ds.ID)
	now := time.Now().UnixNano()
	var recs []forensics.Record
	for i := range 6 {
		ep := "1.2.3.4:443"
		if i == 5 {
			ep = "6.6.6.6:443"
		}
		recs = append(recs, tree(now-int64(6-i)*10*tick, uint32(100+10*i), ep)...)
	}
	f.hash = seal(seg, recs)
	if seg, err = f.st.OpenSegment(ctx, f.ds.ID, store.PhaseDetection); err != nil {
		t.Fatal(err)
	}
	seal(seg, tree(seg.Start.UnixNano(), 900, "7.7.7.7:443"))
	f.Handler = New(&Config{Store: f.st})
	f.trainer = f.tr
	f.score = func(_ context.Context, _ *model.Container, s []model.Sample) []scorer.Result {
		return make([]scorer.Result, len(s))
	}
	return f
}

// openBaseline opens a baseline segment that began baselineSpan ago; its start is only MACed at the seal.
func (f *fixture) openBaseline(t *testing.T, dataset string) store.Segment {
	t.Helper()
	seg, err := f.st.OpenSegment(t.Context(), dataset, store.PhaseBaseline)
	if err != nil {
		t.Fatal(err)
	}
	f.exec(t, `UPDATE segments SET start_ns = start_ns - ? WHERE id = ?`, int64(baselineSpan), seg.ID)
	seg.Start = seg.Start.Add(-baselineSpan)
	return seg
}

func (f *fixture) exec(t *testing.T, q string, args ...any) {
	t.Helper()
	db, err := sql.Open("sqlite3", f.path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.ExecContext(t.Context(), q, args...); err != nil {
		t.Fatal(err)
	}
}

func tree(at int64, pid uint32, endpoint string) []forensics.Record {
	key := func(p uint32) forensics.ProcKey { return forensics.ProcKey{BootID: "b", PID: p, StartTime: uint64(p)} }
	sh, node, shExe, nodeExe := key(pid), key(pid+1), forensics.InodeKey{Dev: 1, Ino: 2}, forensics.InodeKey{Dev: 1, Ino: 3}
	line := func(op string, dt int64, p, parent forensics.ProcKey, exe forensics.InodeKey, path string) forensics.Record {
		return forensics.Record{Kind: forensics.KindLineage, Op: op, Wall: at + dt*tick, Proc: p, Parent: parent, Exe: exe,
			ExePath: path, Outcome: forensics.OutcomeAllowed}
	}
	return []forensics.Record{
		line("EXEC", 0, sh, key(1), shExe, "/bin/sh"),
		line("FORK", 1, node, sh, shExe, "/bin/sh"),
		line("EXEC", 1, node, sh, nodeExe, "/usr/bin/node"),
		{Kind: forensics.KindGuard, Op: "READ", Wall: at + 2*tick, Proc: node, Exe: nodeExe, ExePath: "/usr/bin/node",
			File: forensics.InodeKey{Dev: 1, Ino: 9}, Path: "/home/u/.ssh/id_ed25519", Resource: "ssh", Bytes: 400,
			Outcome: forensics.OutcomeAllowed},
		{Kind: forensics.KindNet, Op: "CONNECT", Wall: at + 3*tick, Proc: node, Exe: nodeExe, ExePath: "/usr/bin/node",
			Endpoint: endpoint, Proto: 6, Outcome: forensics.OutcomeAllowed},
		line("EXIT", 5, node, sh, nodeExe, ""),
		line("EXIT", 6, sh, key(1), shExe, ""),
	}
}

func (f *fixture) train(ctx context.Context, edit func(*wire.Request)) (*wire.Response, error) {
	req := &wire.Request{Op: wire.OpModelTrain, Snapshot: f.hash[:12]}
	if edit != nil {
		edit(req)
	}
	return f.Handle(ctx, req)
}

func (f *fixture) stored(t *testing.T) []store.ModelInfo {
	t.Helper()
	ms, err := f.st.Models(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return ms
}

func (f *fixture) wantNothingStored(t *testing.T) {
	t.Helper()
	if ms := f.stored(t); len(ms) != 0 {
		t.Errorf("a model was stored: %+v", ms)
	}
}

func episodes(s []model.Sample) []string {
	var out []string
	for i := range s {
		out = append(out, s[i].Episode)
	}
	return out
}

func TestReview_NamesTheRarest(t *testing.T) {
	f := newFixture(t)
	resp, err := f.Handle(t.Context(), &wire.Request{Op: wire.OpModelReview, Snapshot: f.hash, Top: 3})
	if err != nil {
		t.Fatal(err)
	}
	sn := resp.Snapshot
	if sn == nil || sn.Hash != f.hash || sn.Dataset != f.ds.ID || sn.Episodes != len(f.tr.got) || sn.Window.To <= sn.Window.From {
		t.Fatalf("snapshot = %+v", sn)
	}
	if !f.tr.params.Review || f.tr.params.Top != 3 || resp.Model != nil || len(resp.Rare) != 1 {
		t.Fatalf("params %+v, response %+v", f.tr.params, resp)
	}
	r := resp.Rare[0]
	last := f.tr.got[len(f.tr.got)-1]
	if r.Episode != last.Episode || r.Start != last.Start || r.Score <= 0 {
		t.Errorf("rare = %+v, want episode %s", r, last.Episode)
	}
	if len(r.Lineage) == 0 || r.Lineage[0] != "sh" {
		t.Errorf("lineage = %q", r.Lineage)
	}
	if len(r.Reasons) == 0 || !strings.Contains(strings.Join(r.Reasons, "\n"), "the snapshot's other episodes") {
		t.Errorf("reasons = %q", r.Reasons)
	}
	for i := range f.tr.got {
		if strings.Contains(strings.Join(names(&f.tr.got[i]), " "), "7.7.7") {
			t.Error("a detection record reached the training data")
		}
	}
	f.wantNothingStored(t)
}

func names(s *model.Sample) []string {
	var out []string
	for _, n := range s.Names {
		out = append(out, n)
	}
	return out
}

func TestTrain_StoresTheModelWithItsCard(t *testing.T) {
	f := newFixture(t)
	resp, err := f.train(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	want := "base-" + f.hash[:8]
	info, c, err := f.st.OpenModel(t.Context(), want)
	if err != nil || resp.Model == nil || resp.Model.Hash != info.Hash {
		t.Fatalf("stored %+v, %v; answered %+v", info, err, resp.Model)
	}
	card := info.Card
	if card.Name != want || card.Dataset != f.ds.ID || card.Snapshot != f.hash || card.Threshold != 0.5 ||
		card.ExpectedPerDay != 2 || card.Episodes != len(f.tr.got) || card.HeldOut != 1 || card.Seed == 0 ||
		card.Seed != f.tr.params.Seed || card.Workers != f.tr.params.Workers || card.Binary == "" || len(card.Kinds) != 2 {
		t.Errorf("card = %+v", card)
	}
	if info.Loaded || len(c.Sections) == 0 {
		t.Errorf("info = %+v, %d sections", info, len(c.Sections))
	}
	p := f.tr.params
	if p.Review || p.PerDay != 4 || p.Split <= p.Warm || p.Warm <= 0 || p.HeldOutDays <= 0 {
		t.Errorf("params = %+v", p)
	}
	if !slices.ContainsFunc(resp.Notes, func(n string) bool { return strings.Contains(n, "little will be raised") }) {
		t.Errorf("notes %q do not say that the budget allows nothing in the held-out time", resp.Notes)
	}
	if !slices.ContainsFunc(resp.Notes, func(n string) bool { return strings.Contains(n, "under a day") }) {
		t.Errorf("no note on the short baseline: %q", resp.Notes)
	}
	if _, err = f.train(t.Context(), func(r *wire.Request) { r.Name = "forged" }); err != nil {
		t.Errorf("the worker's own card reserved a name: %v", err)
	}
}

// Neither the models nor the history later episodes are judged against may hold it.
func TestTrain_ExcludedEpisodeNotLearned(t *testing.T) {
	f := newFixture(t)
	if _, err := f.train(t.Context(), func(r *wire.Request) { r.Name = "all" }); err != nil {
		t.Fatal(err)
	}
	all := slices.Clone(f.tr.got)
	drop := episodes(all)[:3] // the first tree's
	if _, err := f.train(t.Context(), func(r *wire.Request) { r.Name, r.Exclude = "some", drop }); err != nil {
		t.Fatal(err)
	}
	kept := f.tr.got
	if len(kept) != len(all)-3 || slices.ContainsFunc(episodes(kept), func(id string) bool { return slices.Contains(drop, id) }) {
		t.Fatalf("trained on %q", episodes(kept))
	}
	if slices.Equal(kept[0].Vector.Values, all[3].Vector.Values) {
		t.Error("the excluded episodes still count as seen before")
	}
	info, _, err := f.st.OpenModel(t.Context(), "some")
	if err != nil || !slices.Equal(info.Card.Excluded, drop) {
		t.Errorf("card excludes %q, %v", info.Card.Excluded, err)
	}
}

// A typo must not train on the malware it meant to leave out.
func TestTrain_UnknownExcludeRefused(t *testing.T) {
	f := newFixture(t)
	_, err := f.train(t.Context(), func(r *wire.Request) { r.Exclude = []string{"b:1:1#99"} })
	if err == nil || !strings.Contains(err.Error(), "b:1:1#99") {
		t.Errorf("err = %v", err)
	}
	f.wantNothingStored(t)
}

func TestTrain_OneAtATime(t *testing.T) {
	f := newFixture(t)
	in, release := make(chan struct{}), make(chan struct{})
	f.tr.answer = func(context.Context, *trainer.Outcome) error { close(in); <-release; return nil }
	first := make(chan error, 1)
	go func() { _, err := f.train(context.Background(), nil); first <- err }()
	<-in
	for _, op := range []string{wire.OpModelTrain, wire.OpModelReview} {
		if _, err := f.Handle(t.Context(), &wire.Request{Op: op, Snapshot: f.hash}); err == nil || !strings.Contains(err.Error(), "running") {
			t.Errorf("%s during a training: %v", op, err)
		}
	}
	close(release)
	if err := <-first; err != nil {
		t.Fatal(err)
	}
	f.tr.answer = nil
	if _, err := f.train(t.Context(), func(r *wire.Request) { r.Name = "second" }); err != nil {
		t.Errorf("after the first ended: %v", err)
	}
}

func TestTrain_RefusedBeforeTraining(t *testing.T) {
	f := newFixture(t)
	if _, err := f.train(t.Context(), func(r *wire.Request) { r.Name = "taken" }); err != nil {
		t.Fatal(err)
	}
	f.tr.calls.Store(0)
	for name, edit := range map[string]func(*wire.Request){
		"name in use":  func(r *wire.Request) { r.Name = "taken" },
		"control name": func(r *wire.Request) { r.Name = "a\nb" },
		"long name":    func(r *wire.Request) { r.Name = strings.Repeat("x", 500) },
		"no snapshot":  func(r *wire.Request) { r.Snapshot = "" },
		"unknown":      func(r *wire.Request) { r.Snapshot = "0123456789" },
		"long excludes": func(r *wire.Request) {
			r.Exclude = slices.Repeat([]string{strings.Repeat("x", 60)}, 2000) // past the card's size
		},
		"top": func(r *wire.Request) { r.Top = trainer.MaxTop + 1 },
		"op":  func(r *wire.Request) { r.Op = "model_x" },
	} {
		if _, err := f.train(t.Context(), edit); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if n := f.tr.calls.Load(); n != 0 {
		t.Errorf("%d trainings were started", n)
	}
}

func TestTrain_FailuresStoreNothing(t *testing.T) {
	boom := errors.New("boom")
	for name, set := range map[string]func(*testing.T, *fixture){
		"trainer": func(_ *testing.T, f *fixture) {
			f.tr.answer = func(context.Context, *trainer.Outcome) error { return boom }
		},
		"model that can't score": func(_ *testing.T, f *fixture) {
			f.score = func(context.Context, *model.Container, []model.Sample) []scorer.Result {
				return []scorer.Result{{Unscored: "the worker refused the model"}}
			}
		},
		"reason of no episode": func(_ *testing.T, f *fixture) {
			f.tr.answer = func(_ context.Context, out *trainer.Outcome) error {
				out.Rare[0].Scores[0].Why = []model.Reason{{Kind: model.ReasonTuple, Weight: 1, Tuple: model.Tuple{Exe: 1, Object: 2}}}
				return nil
			}
		},
		"tampered snapshot": func(t *testing.T, f *fixture) {
			db, err := sql.Open("sqlite3", f.path)
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			res, err := db.ExecContext(t.Context(), `UPDATE records SET bytes = bytes + 1 WHERE bytes > 0`)
			if err != nil {
				t.Fatal(err)
			}
			if n, _ := res.RowsAffected(); n == 0 {
				t.Fatal("nothing was tampered")
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			set(t, f)
			if _, err := f.train(t.Context(), nil); err == nil {
				t.Error("no error")
			}
			f.wantNothingStored(t)
		})
	}
}

// The daemon's shutdown ends a run; so does the client's cancel (serveForensics).
func TestTrain_StopCancels(t *testing.T) {
	f := newFixture(t)
	stop, cancel := context.WithCancel(context.Background())
	defer cancel()
	f.stop = stop
	f.tr.answer = func(ctx context.Context, _ *trainer.Outcome) error {
		cancel()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(5 * time.Second):
			return errors.New("still running")
		}
	}
	if _, err := f.train(t.Context(), nil); !errors.Is(err, context.Canceled) {
		t.Errorf("err = %v", err)
	}
	f.wantNothingStored(t)
}

// A long fit says nothing for minutes: the last stage is repeated so that the client's deadline is kept
// and a client that went away is noticed.
func TestTrain_RepeatsProgress(t *testing.T) {
	f := newFixture(t)
	f.heartbeat = 5 * time.Millisecond
	f.tr.answer = func(ctx context.Context, _ *trainer.Outcome) error {
		forensics.ReportProgress(ctx, "fitting ae", 0, 0)
		time.Sleep(200 * time.Millisecond)
		return nil
	}
	var n atomic.Int32
	ctx := forensics.WithProgress(t.Context(), func(p forensics.Progress) {
		if p.Stage == "fitting ae" {
			n.Add(1)
		}
	})
	if _, err := f.train(ctx, nil); err != nil {
		t.Fatal(err)
	}
	got := n.Load()
	if got < 5 {
		t.Errorf("%d reports in 200 ms at one per 5 ms", got)
	}
	time.Sleep(30 * time.Millisecond)
	if n.Load() != got {
		t.Error("progress was reported after the answer")
	}
}

// A dataset's name is its newest sealed segment; the answer and the card carry that hash.
func TestTrain_ByDatasetName(t *testing.T) {
	f := newFixture(t)
	ds, err := f.st.Dataset(t.Context(), f.ds.ID)
	if err != nil || ds.Hash == f.hash {
		t.Fatalf("dataset head %s, %v: want the detection segment's", ds.Hash, err)
	}
	for _, op := range []string{wire.OpModelReview, wire.OpModelTrain} {
		resp, err := f.train(t.Context(), func(r *wire.Request) { r.Op, r.Snapshot = op, f.ds.Config.Name })
		if err != nil {
			t.Fatalf("%s: %v", op, err)
		}
		if resp.Snapshot.Hash != ds.Hash {
			t.Errorf("%s: answered snapshot %s, want %s", op, resp.Snapshot.Hash, ds.Hash)
		}
	}
	if ms := f.stored(t); len(ms) != 1 || ms[0].Card.Snapshot != ds.Hash {
		t.Errorf("stored %+v, want one model of snapshot %s", ms, ds.Hash)
	}
}

// node reads a key in every tree of the fixture: the rule expects a connection only some have.
func ruleOf(t *testing.T, got []model.Sample) (r assoc.Rule, names map[uint64]string) {
	t.Helper()
	for i := range got {
		for _, tp := range got[i].Tuples {
			tp.Count = 0
			switch {
			case tp.Op() == "CONNECT" && got[i].Names[tp.Object] == "1.2.3.0/24:443":
				r.Then, names = tp, got[i].Names
			case tp.Op() == "READ":
				r.If = []model.Tuple{tp}
			}
		}
	}
	if len(r.If) == 0 || names == nil {
		t.Fatal("the fixture has no such rule")
	}
	r.Of, r.Held = 30, 30
	return r, names
}

func (f *fixture) learnRule(t *testing.T) {
	t.Helper()
	f.tr.answer = func(_ context.Context, out *trainer.Outcome) error {
		r, _ := ruleOf(t, f.tr.got)
		out.Rules = assoc.Rules{r}
		out.Container.Sections = append(out.Container.Sections, out.Rules.Sections()...)
		return nil
	}
}

// The jail knows no names, and the thing a broken rule misses isn't in the episode: the card has it.
func TestTrain_CardNamesTheRules(t *testing.T) {
	f := newFixture(t)
	f.learnRule(t)
	if _, err := f.train(t.Context(), func(r *wire.Request) { r.Name = "m" }); err != nil {
		t.Fatal(err)
	}
	info, _, err := f.st.OpenModel(t.Context(), "m")
	if err != nil {
		t.Fatal(err)
	}
	r, names := ruleOf(t, f.tr.got)
	want := map[uint64]string{r.Then.Exe: names[r.Then.Exe], r.Then.Object: "1.2.3.0/24:443"}
	if info.Card.Rules != 1 || !maps.Equal(info.Card.RuleNames, want) || want[r.Then.Exe] == "" {
		t.Errorf("%d rules, names %v, want %v", info.Card.Rules, info.Card.RuleNames, want)
	}
}

// Names come from what programs do: long ones must not make the card too big to store.
func TestRuleNames_Bounded(t *testing.T) {
	names, rs := map[uint64]string{}, assoc.Rules{}
	for i := range uint64(assoc.MaxRules) {
		names[2*i+1], names[2*i+2] = strings.Repeat("\x01", 4000), "/bin/x"
		if i == 0 {
			names[1] = "/bin/first"
		}
		rs = append(rs, assoc.Rule{Then: model.Tuple{Exe: 2*i + 1, Object: 2*i + 2}})
	}
	got := ruleNames(rs, names)
	b, err := json.Marshal(got)
	if err != nil || len(b) > maxRuleNames || got[1] != "/bin/first" || got[2] != "/bin/x" {
		t.Errorf("%d bytes, %v, first %q", len(b), err, got[1])
	}
	if got := ruleNames(rs[:1], nil); len(got) != 0 {
		t.Errorf("unknown ids are named: %v", got)
	}
}
