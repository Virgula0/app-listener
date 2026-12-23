package models

import (
	"context"
	"database/sql"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Virgula0/app-listener/internal/forensics"
	"github.com/Virgula0/app-listener/internal/forensics/doc"
	"github.com/Virgula0/app-listener/internal/forensics/model"
	"github.com/Virgula0/app-listener/internal/forensics/model/assoc"
	"github.com/Virgula0/app-listener/internal/forensics/scorer"
	"github.com/Virgula0/app-listener/internal/forensics/store"
	"github.com/Virgula0/app-listener/internal/forensics/wire"
)

// fakeScorer answers with judge; nil finds everything usual.
type fakeScorer struct {
	mu    sync.Mutex
	judge func(s *model.Sample) scorer.Result
	got   []model.Sample
	bad   error // Check's answer
}

func (f *fakeScorer) Score(_ context.Context, _ *model.Container, s []model.Sample) []scorer.Result {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]scorer.Result, len(s))
	for i := range s {
		if f.judge != nil {
			out[i] = f.judge(&s[i])
		}
		if !out[i].Retry {
			f.got = append(f.got, s[i])
		}
	}
	return out
}

func (f *fakeScorer) Check(context.Context, *model.Container) error { return f.bad }

func (f *fakeScorer) set(judge func(s *model.Sample) scorer.Result) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.judge = judge
}

// connects is what s did on the network, by display name.
func connects(s *model.Sample) (out []string) {
	for _, tp := range s.Tuples {
		if tp.Op() == "CONNECT" {
			out = append(out, s.Names[tp.Object])
		}
	}
	return out
}

func unusual(s *model.Sample) scorer.Result {
	v := scorer.Verdict{Fused: 0.99, By: model.KindRarity, Scores: []scorer.Score{{Kind: model.KindRarity, Raw: 9, Percentile: 0.99}}}
	for _, tp := range s.Tuples {
		v.Scores[0].Why = append(v.Scores[0].Why, model.Reason{Kind: model.ReasonTuple, Tuple: tp, Weight: 1, Exe: tp.Exe})
	}
	return scorer.Result{Verdict: v}
}

type liveFixture struct {
	*fixture
	sc   *fakeScorer
	seg  store.Segment
	from int64
	now  int64
}

// newLiveFixture has a model trained on the fixture's baseline and a detection segment collecting.
func newLiveFixture(t *testing.T, exclude ...string) *liveFixture {
	t.Helper()
	f := &liveFixture{fixture: newFixture(t), sc: &fakeScorer{}}
	if _, err := f.train(t.Context(), func(r *wire.Request) { r.Name, r.Exclude = "m", exclude }); err != nil {
		t.Fatal(err)
	}
	var err error
	if f.seg, err = f.st.OpenSegment(t.Context(), f.ds.ID, store.PhaseDetection); err != nil {
		t.Fatal(err)
	}
	f.from = f.seg.Start.UnixNano()
	f.now = time.Now().UnixNano()
	f.serve(t)
	return f
}

// serve starts the handler anew, like a daemon.
func (f *liveFixture) serve(t *testing.T) {
	t.Helper()
	ctx, stop := context.WithCancel(t.Context())
	t.Cleanup(stop)
	f.Handler = New(&Config{Store: f.st, Scorer: f.sc, Stop: ctx})
	f.trainer, f.check = f.tr, f.sc.Check
	f.live.now = func() int64 { return f.now }
	f.Restore()
	f.waitReady(t)
}

func (f *liveFixture) exec(t *testing.T, q string) {
	t.Helper()
	db, err := sql.Open("sqlite3", f.path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.ExecContext(t.Context(), q); err != nil {
		t.Fatal(err)
	}
}

func (f *liveFixture) waitReady(t *testing.T) {
	t.Helper()
	if m := f.live.model.Load(); m != nil {
		select {
		case <-m.ready:
		case <-time.After(10 * time.Second):
			t.Fatal("the baseline is still being read")
		}
	}
}

func (f *liveFixture) op(t *testing.T, op, ref string) *wire.Response {
	t.Helper()
	resp, err := f.Handle(t.Context(), &wire.Request{Op: op, Model: ref})
	if err != nil {
		t.Fatalf("%s %s: %v", op, ref, err)
	}
	return resp
}

func (f *liveFixture) load(t *testing.T) {
	t.Helper()
	f.op(t, wire.OpModelLoad, "m")
	f.waitReady(t)
}

// happen stores a tree that starts now, contacting endpoint, and lets d pass.
func (f *liveFixture) happen(t *testing.T, pid uint32, endpoint string, d time.Duration) {
	t.Helper()
	if err := f.st.Append(t.Context(), f.seg.ID, tree(f.now, pid, endpoint)); err != nil {
		t.Fatal(err)
	}
	f.now += int64(d)
}

func (f *liveFixture) tick(t *testing.T) []*doc.Finding {
	t.Helper()
	return f.Score(t.Context(), f.ds.ID, f.from, false)
}

func (f *liveFixture) state(t *testing.T) wire.ModelRow {
	t.Helper()
	rows := f.op(t, wire.OpModelLs, "").Models
	if len(rows) != 1 {
		t.Fatalf("%d models", len(rows))
	}
	return rows[0]
}

// A broken rule is told with its names; one broken by an episode under the threshold raises nothing.
func TestLive_NamesBrokenRule(t *testing.T) {
	f := newLiveFixture(t)
	f.learnRule(t)
	f.score = f.sc.Score
	if _, err := f.train(t.Context(), func(r *wire.Request) { r.Name = "rules" }); err != nil {
		t.Fatal(err)
	}
	rule, _ := ruleOf(t, f.tr.got)
	f.op(t, wire.OpModelLoad, "rules")
	f.waitReady(t)
	f.sc.set(func(s *model.Sample) scorer.Result {
		r := scorer.Result{Verdict: scorer.Verdict{Fused: 0.5}}
		if slices.Contains(connects(s), "8.8.8.0/24:443") {
			r = unusual(s)
		}
		r.Broken = []assoc.Rule{rule}
		return r
	})
	f.happen(t, 600, "9.9.9.9:443", time.Minute)
	f.happen(t, 700, "8.8.8.8:443", time.Minute)
	got := f.tick(t)
	if len(got) != 1 {
		t.Fatalf("%d findings", len(got))
	}
	last := got[0].Reasons[len(got[0].Reasons)-1]
	if last.Detector != "assoc" || !strings.Contains(last.Text, "but no /usr/bin/node CONNECT 1.2.3.0/24:443: they came together in 30 of 30") {
		t.Errorf("reason %+v", last)
	}
}

func TestLive_AboveThresholdRaisesFinding(t *testing.T) {
	f := newLiveFixture(t)
	f.happen(t, 500, "5.5.5.5:443", time.Minute)
	if got := f.tick(t); len(got) != 0 || len(f.sc.got) != 0 {
		t.Fatalf("scored without a loaded model: %d findings, %d episodes", len(got), len(f.sc.got))
	}
	f.load(t)
	f.sc.set(func(s *model.Sample) scorer.Result {
		if slices.Contains(connects(s), "8.8.8.0/24:443") {
			return unusual(s)
		}
		return scorer.Result{Verdict: scorer.Verdict{Fused: 0.5}} // the threshold itself is not above it
	})
	f.happen(t, 600, "1.2.3.4:443", time.Minute)
	f.happen(t, 700, "8.8.8.8:443", time.Minute)
	got := f.tick(t)
	if len(got) != 1 || got[0].Severity != doc.SeverityMedium || got[0].Score != 0.99 || got[0].Model == nil ||
		got[0].Model.Name != "m" || got[0].Model.Threshold != 0.5 || got[0].Model.Scores[0].Kind != "rarity" ||
		len(got[0].Reasons) == 0 || got[0].Dataset != f.ds.ID {
		t.Fatalf("findings = %+v", got)
	}
	for i := range f.sc.got {
		if slices.Contains(connects(&f.sc.got[i]), "5.5.5.0/24:443") {
			t.Error("activity from before the load was scored")
		}
	}
	n := len(f.sc.got)
	f.now += int64(time.Minute)
	if again := f.tick(t); len(again) != 0 || len(f.sc.got) != n {
		t.Errorf("the next tick scored %d episodes again", len(f.sc.got)-n)
	}
	row := f.state(t)
	if row.State != wire.ModelScoring || row.Alerts != 1 || !row.Loaded {
		t.Errorf("model ls = %+v", row)
	}
}

func TestLive_BaselineNotScored(t *testing.T) {
	f := newLiveFixture(t)
	f.load(t)
	if _, err := f.st.Seal(t.Context(), f.seg.ID); err != nil {
		t.Fatal(err)
	}
	var err error
	if f.seg, err = f.st.OpenSegment(t.Context(), f.ds.ID, store.PhaseBaseline); err != nil {
		t.Fatal(err)
	}
	f.sc.set(unusual)
	f.happen(t, 600, "8.8.8.8:443", time.Minute)
	if got := f.tick(t); len(got) != 0 || len(f.sc.got) != 0 {
		t.Errorf("%d baseline episodes scored", len(f.sc.got))
	}
}

// seenBefore: the feature vectors of what contacted endpoint say it is in the history.
func (f *liveFixture) seenBefore(t *testing.T, endpoint string) bool {
	t.Helper()
	view := f.live.model.Load().hist.Before(1 << 62)
	return view != nil && view.SeenEndpoint(forensics.InodeKey{Dev: 1, Ino: 3}, endpoint)
}

// What training left out as suspicious must stay new to the loaded model.
func TestLive_ExcludedStayNew(t *testing.T) {
	probe := newFixture(t)
	resp, err := probe.Handle(t.Context(), &wire.Request{Op: wire.OpModelReview, Snapshot: probe.hash})
	if err != nil || len(resp.Rare) == 0 {
		t.Fatal(err)
	}
	var bad []string
	for i := range probe.tr.got {
		s := &probe.tr.got[i]
		if slices.Contains(connects(s), "6.6.6.0/24:443") {
			bad = append(bad, s.Episode)
		}
	}
	f := newLiveFixture(t, bad...)
	f.load(t)
	if !f.seenBefore(t, "1.2.3.4:443") {
		t.Error("the baseline is not in the history")
	}
	if f.seenBefore(t, "6.6.6.6:443") {
		t.Error("an excluded episode is in the history")
	}
	if f.seenBefore(t, "7.7.7.7:443") {
		t.Error("detection data is in the history")
	}
}

// Crashing the scorer must not hide an episode, nor cost the others their score.
func TestLive_CrashingEpisodeReported(t *testing.T) {
	f := newLiveFixture(t)
	f.load(t)
	f.sc.set(func(s *model.Sample) scorer.Result {
		if slices.Contains(connects(s), "8.8.8.0/24:443") {
			return scorer.Result{Unscored: "it crashed"}
		}
		return scorer.Result{}
	})
	f.happen(t, 600, "8.8.8.8:443", time.Minute)
	f.happen(t, 700, "1.2.3.4:443", time.Minute)
	got := f.tick(t)
	if len(got) != 1 || got[0].Severity != doc.SeverityLow || got[0].Reasons[0].Detector != doc.DetectorUnscored {
		t.Fatalf("findings = %+v", got)
	}
	if row := f.state(t); row.State != wire.ModelScoring || row.Alerts != 0 {
		t.Errorf("model ls = %+v", row)
	}
}

// Without a worker nothing is reported per episode, and nothing is skipped.
func TestLive_DeadWorkerRetries(t *testing.T) {
	f := newLiveFixture(t)
	f.load(t)
	f.sc.set(func(*model.Sample) scorer.Result { return scorer.Result{Unscored: "no Landlock", Retry: true} })
	f.happen(t, 600, "8.8.8.8:443", time.Minute)
	for range 3 {
		f.now += int64(30 * time.Minute)
		if got := f.tick(t); len(got) != 0 {
			t.Fatalf("%d findings without a worker", len(got))
		}
	}
	if row := f.state(t); row.State != wire.ModelStalled || !strings.Contains(row.Detail, "no Landlock") {
		t.Errorf("model ls = %+v", row)
	}
	// Not even across a daemon restart.
	f.serve(t)
	f.sc.set(unusual)
	if got := f.tick(t); len(got) == 0 {
		t.Error("the episode was never scored")
	}
	if row := f.state(t); row.State != wire.ModelScoring {
		t.Errorf("after the recovery: %+v", row)
	}
}

func TestLive_RestartKeepsPosition(t *testing.T) {
	f := newLiveFixture(t)
	f.load(t)
	f.happen(t, 600, "1.2.3.4:443", 5*time.Second)
	f.tick(t) // too early to be final
	if len(f.sc.got) != 0 {
		t.Fatal("scored before its last rows could arrive")
	}
	f.serve(t)
	f.now += int64(time.Hour)
	f.from = f.now // a restart opens a new segment
	f.tick(t)
	if len(f.sc.got) == 0 {
		t.Error("the episode from before the restart was skipped")
	}
	n := len(f.sc.got)
	f.serve(t)
	if f.tick(t); len(f.sc.got) != n {
		t.Errorf("%d episodes scored again after a restart", len(f.sc.got)-n)
	}
}

// Stopping the dataset scores what is still open.
func TestLive_LastTickFlushes(t *testing.T) {
	f := newLiveFixture(t)
	f.load(t)
	recs := tree(f.now, 600, "1.2.3.4:443")
	if err := f.st.Append(t.Context(), f.seg.ID, recs[:len(recs)-2]); err != nil { // no exits
		t.Fatal(err)
	}
	f.tick(t)
	n := len(f.sc.got)
	f.Score(t.Context(), f.ds.ID, f.from, true)
	if len(f.sc.got) <= n {
		t.Error("the open episode was not scored")
	}
}

func TestLive_TamperedModelNotUsed(t *testing.T) {
	f := newLiveFixture(t)
	f.load(t)
	f.exec(t, `UPDATE models SET blob = substr(blob, 1, length(blob)-1) || x'00'`)
	f.serve(t)
	f.sc.set(unusual)
	f.happen(t, 600, "8.8.8.8:443", time.Minute)
	if got := f.tick(t); len(got) != 0 || len(f.sc.got) != 0 {
		t.Fatal("scored with a tampered model")
	}
	if row := f.state(t); row.State != wire.ModelFailed || row.Detail == "" {
		t.Errorf("model ls = %+v", row)
	}
	if _, err := f.Handle(t.Context(), &wire.Request{Op: wire.OpModelLoad, Model: "m"}); err == nil {
		t.Error("loaded a tampered model")
	}
	// It must still be possible to get rid of it.
	f.op(t, wire.OpModelUnload, "m")
	f.op(t, wire.OpModelRm, "m")
	f.wantNothingStored(t)
}

func TestLoad_Refusals(t *testing.T) {
	f := newLiveFixture(t)
	refused := func(op, ref, want string) {
		t.Helper()
		if _, err := f.Handle(t.Context(), &wire.Request{Op: op, Model: ref}); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s %q: %v, want %q", op, ref, err, want)
		}
	}
	refused(wire.OpModelLoad, "nope", "not found")
	refused(wire.OpModelLoad, "", "which model")
	refused(wire.OpModelUnload, "m", "not loaded")
	f.sc.bad = errors.New("the unit's OOMPolicy is stop")
	refused(wire.OpModelLoad, "m", "OOMPolicy")
	if row := f.state(t); row.Loaded {
		t.Error("a refused model is loaded")
	}
	f.sc.bad = nil
	f.load(t)
	refused(wire.OpModelRm, "m", "unload it first")
	if err := f.st.RemoveDataset(t.Context(), f.ds.ID, true); !errors.Is(err, store.ErrLoaded) {
		t.Errorf("dataset rm: %v", err)
	}
	f.op(t, wire.OpModelUnload, "m")
	if err := f.st.RemoveDataset(t.Context(), f.ds.ID, true); err != nil {
		t.Fatal(err)
	}
	refused(wire.OpModelLoad, "m", "dataset")
}

// A load, unload or shutdown must not wait for a batch in progress.
func TestLive_UnloadEndsTheBatch(t *testing.T) {
	f := newLiveFixture(t)
	f.load(t)
	entered := make(chan struct{})
	f.live.score = func(ctx context.Context, _ *model.Container, s []model.Sample) []scorer.Result {
		close(entered)
		<-ctx.Done()
		out := make([]scorer.Result, len(s))
		for i := range out {
			out[i] = scorer.Result{Unscored: "canceled", Retry: true}
		}
		return out
	}
	f.happen(t, 600, "8.8.8.8:443", time.Minute)
	done := make(chan struct{})
	go func() { defer close(done); f.tick(t) }()
	select {
	case <-entered:
	case <-done:
		t.Fatal("nothing was scored")
	}
	f.op(t, wire.OpModelUnload, "m")
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("the batch outlived its model")
	}
}

// After days without a worker the old activity is given up on, and model ls says so.
func TestLive_OldBacklogGivenUp(t *testing.T) {
	f := newLiveFixture(t)
	f.load(t)
	f.sc.set(func(*model.Sample) scorer.Result { return scorer.Result{Unscored: "no Landlock", Retry: true} })
	f.happen(t, 600, "8.8.8.8:443", time.Minute)
	f.tick(t)
	f.now += int64(3 * 24 * time.Hour)
	f.happen(t, 700, "1.2.3.4:443", time.Minute)
	f.sc.set(nil)
	f.tick(t)
	if len(f.sc.got) == 0 {
		t.Fatal("the new activity was not scored")
	}
	for i := range f.sc.got {
		if slices.Contains(connects(&f.sc.got[i]), "8.8.8.0/24:443") {
			t.Error("three days old activity was scored")
		}
	}
	if row := f.state(t); row.State != wire.ModelScoring || !strings.Contains(row.Detail, "never scored") {
		t.Errorf("model ls = %+v", row)
	}
}

// The deciding model's reasons come first; one that found the episode usual gives none.
func TestOpinion_StrongestFirst(t *testing.T) {
	why := func(n int, w float64) (out []model.Reason) {
		for range n {
			out = append(out, model.Reason{Weight: w})
		}
		return out
	}
	m := &loaded{info: store.ModelInfo{Card: model.Card{Threshold: 0.9}}}
	o := m.opinion(&scorer.Result{Verdict: scorer.Verdict{Fused: 0.99, By: model.KindAE, Scores: []scorer.Score{
		{Kind: model.KindRarity, Percentile: 0.95, Why: why(1, 1)}, {Kind: model.KindMarkov, Percentile: 0.5, Why: why(2, 2)},
		{Kind: model.KindIForest, Percentile: 0.99, Why: why(1, 3)}, {Kind: model.KindAE, Percentile: 0.99, Why: why(5, 4)}}}})
	var kinds []string
	for _, c := range o.Causes {
		kinds = append(kinds, c.Kind)
	}
	ae := model.KindAE.String()
	if want := []string{ae, ae, ae, model.KindIForest.String(), model.KindRarity.String()}; !slices.Equal(kinds, want) {
		t.Errorf("causes %q, want %q", kinds, want)
	}
}
