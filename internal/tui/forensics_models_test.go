package tui

import (
	"context"
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/Virgula0/app-listener/internal/forensics"
	fmodel "github.com/Virgula0/app-listener/internal/forensics/model"
	"github.com/Virgula0/app-listener/internal/forensics/store"
	"github.com/Virgula0/app-listener/internal/forensics/view"
	"github.com/Virgula0/app-listener/internal/forensics/wire"
)

// modelsDaemon is stealerDaemon with two stored models (laptop-1 loaded) and two datasets.
func modelsDaemon() *fakeForensics {
	c := stealerDaemon()
	findings := c.reply
	c.reply = func(req *wire.Request) (*wire.Response, error) {
		switch req.Op {
		case wire.OpModelLs:
			card := fmodel.Card{Dataset: "ds1", Threshold: 0.99123, ExpectedPerDay: 3}
			return &wire.Response{Models: []wire.ModelRow{
				{ModelInfo: store.ModelInfo{Name: "laptop-1", Hash: "aabbccddeeff0011", Card: card, Loaded: true}, State: wire.ModelScoring, Alerts: 4},
				{ModelInfo: store.ModelInfo{Name: "old\x1b[2J", Hash: "0011223344556677", Card: card}}}}, nil
		case wire.OpModelLoad, wire.OpModelUnload, wire.OpModelRm:
			return &wire.Response{Model: &store.ModelInfo{Name: "x", Hash: req.Model}}, nil
		case wire.OpDatasetLs:
			return &wire.Response{Datasets: []store.Dataset{
				{ID: "ds1", Config: store.DatasetConfig{Name: "laptop"}, Hash: "feedc0de", BaselineSec: 7 * 86400},
				{ID: "ds2"}}}, nil
		}
		return findings(req)
	}
	return c
}

// fakeJobs answers reviews and trainings; with block set a job runs until it is canceled.
type fakeJobs struct {
	reqs  []*wire.Request
	block bool
	fail  error
}

func (f *fakeJobs) run(ctx context.Context, req *wire.Request, onProgress func(forensics.Progress)) (*wire.Response, error) {
	f.reqs = append(f.reqs, req)
	onProgress(forensics.Progress{Stage: "fitting", Done: 1, Total: 4})
	if f.block {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	if f.fail != nil {
		return nil, f.fail
	}
	resp := &wire.Response{Snapshot: &wire.Snapshot{Hash: "feedc0de", Dataset: "ds1", Episodes: 900, CollectedSec: 86400},
		Notes: []string{"short baseline"},
		Rare: []wire.Rare{
			{Episode: "ep-A", Score: 0.99, Lineage: []string{"bash", "no\x1b[2Jde"}, Reasons: []string{"never seen"}},
			{Episode: "ep-B", Score: 0.98, Lineage: []string{"cron"}, Reasons: []string{"rare"}}}}
	if req.Op == wire.OpModelTrain {
		resp.Model = &store.ModelInfo{Name: "laptop-2", Hash: "2222222222222222", Card: fmodel.Card{Fitted: 700}}
	}
	return resp, nil
}

func modelsTUI(t *testing.T, c *fakeForensics, jobs *fakeJobs, opts ForensicsOptions) tea.Model {
	t.Helper()
	s := view.NewSession(c, opts.Mirror).WithJobs(jobs.run)
	m := NewForensicsModel(s, opts)
	m = runCmds(t, m, m.Init())
	return drive(t, m, tea.WindowSizeMsg{Width: 160, Height: 60}, key("m"))
}

func wantView(t *testing.T, m tea.Model, parts ...string) {
	t.Helper()
	for _, p := range parts {
		if !strings.Contains(viewOf(m), p) {
			t.Fatalf("the view lacks %q:\n%s", p, viewOf(m))
		}
	}
}

func lastReq(c *fakeForensics, op string) *wire.Request {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, r := range slices.Backward(c.reqs) {
		if r.Op == op {
			return r
		}
	}
	return nil
}

func TestForensicsModel_ModelsListLoadUnloadRemove(t *testing.T) {
	c := modelsDaemon()
	m := modelsTUI(t, c, &fakeJobs{}, ForensicsOptions{})
	wantView(t, m, "laptop-1", "aabbccddeeff", "scoring", "4 findings in 7 days, 21 expected", "old?[2J", "not loaded")

	m = drive(t, m, key("enter"))
	wantView(t, m, "hash aabbccddeeff0011", "threshold 0.99123")
	m = drive(t, m, key("esc"))

	m = drive(t, selectLine(t, m, "old?[2J"), key("l"))
	if r := lastReq(c, wire.OpModelLoad); r == nil || r.Model != "0011223344556677" {
		t.Fatalf("load sent %+v", r)
	}
	wantView(t, m, "loaded model", "scored from now on")
	if ops := c.ops(); ops[len(ops)-1] != wire.OpModelLs {
		t.Fatalf("the list was not read again: %v", ops)
	}
	m = drive(t, m, key("u"))
	if r := lastReq(c, wire.OpModelUnload); r == nil || r.Model != "0011223344556677" {
		t.Fatalf("unload sent %+v", r)
	}

	m = drive(t, m, key("d"))
	wantView(t, m, "remove model old")
	for _, k := range []string{"n", "enter", "esc"} {
		m = drive(t, m, key(k))
	}
	if lastReq(c, wire.OpModelRm) != nil {
		t.Fatal("removed without a yes")
	}
	if m = drive(t, m, key("m")); m.(*forensicsModel).page() == nil {
		m = drive(t, m, key("m"))
	}
	m = drive(t, selectLine(t, m, "old?[2J"), key("d"), key("y"))
	if r := lastReq(c, wire.OpModelRm); r == nil || r.Model != "0011223344556677" {
		t.Fatalf("rm sent %+v", r)
	}
	wantView(t, m, "removed model")
}

func TestForensicsModel_ReviewExcludeTrainLoad(t *testing.T) {
	c, jobs := modelsDaemon(), &fakeJobs{}
	m := modelsTUI(t, c, jobs, ForensicsOptions{})
	m = drive(t, m, key("t"))
	wantView(t, m, "laptop (ds1)", "7d of baseline", "ds2", "no sealed segment")
	m = drive(t, selectLine(t, m, "ds2"), key("enter"))
	if len(jobs.reqs) != 0 {
		t.Fatal("reviewed a dataset without a snapshot")
	}
	m = drive(t, selectLine(t, m, "laptop"), key("enter"))
	if len(jobs.reqs) != 1 || jobs.reqs[0].Op != wire.OpModelReview || jobs.reqs[0].Snapshot != "ds1" {
		t.Fatalf("review sent %+v", jobs.reqs)
	}
	wantView(t, m, "900 episodes", "short baseline", "bash > no?[2Jde", "never seen", "[ ] 0.9900", "[ ] 0.9800")

	// Any line of an episode ticks it; the finished review opens again without another run.
	m = drive(t, selectLine(t, m, "never seen"), key("space"))
	wantView(t, m, "[x] 0.9900", "[ ] 0.9800", "1 left out")
	m = drive(t, m, key("esc"), key("enter"))
	if len(jobs.reqs) != 1 {
		t.Fatal("reviewed the same snapshot again")
	}
	wantView(t, m, "[x] 0.9900")

	m = drive(t, m, key("t"))
	m = drive(t, m, append(typed("laptop-2"), key("enter"))...)
	want := &wire.Request{Op: wire.OpModelTrain, Snapshot: "feedc0de", Name: "laptop-2",
		Attacks: wire.AttacksBoth, Exclude: []string{"ep-A"}}
	if len(jobs.reqs) != 2 || !reflect.DeepEqual(jobs.reqs[1], want) {
		t.Fatalf("train sent %+v, want %+v", jobs.reqs[len(jobs.reqs)-1], want)
	}
	wantView(t, m, "trained model laptop-2", "fitted on 700 episodes", "short baseline", "learned as normal", "l load")
	m = drive(t, m, key("l"))
	if r := lastReq(c, wire.OpModelLoad); r == nil || r.Model != "2222222222222222" {
		t.Fatalf("load sent %+v", r)
	}
	if m = drive(t, m, key("esc")); m.(*forensicsModel).page().panes[0] != paneModels {
		t.Fatal("back from the trained model is not the models list")
	}
}

func TestForensicsModel_JobInBackgroundAndStopped(t *testing.T) {
	c, jobs := modelsDaemon(), &fakeJobs{block: true}
	m := modelsTUI(t, c, jobs, ForensicsOptions{})
	m = selectLine(t, drive(t, m, key("t")), "laptop")
	m, wait := m.Update(key("enter"))
	fm := m.(*forensicsModel)
	for deadline := time.Now().Add(5 * time.Second); fm.job.Progress().Stage != "fitting"; time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("no progress")
		}
	}
	wantView(t, m, "reviewing laptop: fitting", "25%", "c stop")

	m = drive(t, m, key("esc"), key("esc"))
	m = drive(t, selectLine(t, m, "node: read 411 B"), key("enter"))
	wantView(t, m, "finding 4821", "reviewing laptop: fitting")
	m, quit := m.Update(key("q"))
	if quit != nil {
		t.Fatal("quit during a job without asking")
	}
	wantView(t, m, "stops if you quit")
	m = drive(t, m, key("n"))
	if m.(*forensicsModel).prompt != promptNone {
		t.Fatal("any other key does not keep the job")
	}

	m, _ = m.Update(key("c"))
	m = runCmds(t, m, wait)
	wantView(t, m, "stopped reviewing laptop")
	if m.(*forensicsModel).job != nil || strings.Contains(viewOf(m), "fitting") {
		t.Fatal("the stopped job is still shown")
	}

	jobs.block, jobs.fail = false, errors.New("daemon refused: too few\x1b[2J episodes")
	m = drive(t, m, key("esc"), key("m"), key("t"))
	m = drive(t, selectLine(t, m, "laptop"), key("enter"))
	wantView(t, m, "too few?[2J episodes")
}

// Going back to an earlier review and training there uses that one, not the newest.
func TestForensicsModel_TrainsTheReviewOnScreen(t *testing.T) {
	jobs := &fakeJobs{}
	m := modelsTUI(t, modelsDaemon(), jobs, ForensicsOptions{})
	m = selectLine(t, drive(t, m, key("t")), "laptop")
	m, wait := m.Update(key("r"))
	m = drive(t, runCmds(t, m, wait), key("space")) // ep-A left out
	first := m.(*forensicsModel).page().review
	m.(*forensicsModel).onReviewed(&wire.Response{Snapshot: &wire.Snapshot{Hash: "0badcafe", Dataset: "ds1"}})
	m = drive(t, m, key("esc"))
	if m.(*forensicsModel).page().review != first {
		t.Fatal("not back on the first review")
	}
	_ = drive(t, m, key("a"), key("a"), key("t"), key("enter"))
	if r := jobs.reqs[len(jobs.reqs)-1]; r.Attacks != wire.AttacksVerdicts || r.Op != wire.OpModelTrain || r.Snapshot != "feedc0de" || !slices.Equal(r.Exclude, []string{"ep-A"}) {
		t.Fatalf("trained on %+v", r)
	}
}

// A review that ends while a finding is open doesn't take the page: it waits on the models page.
func TestForensicsModel_ReviewEndsElsewhere(t *testing.T) {
	jobs := &fakeJobs{}
	m := modelsTUI(t, modelsDaemon(), jobs, ForensicsOptions{})
	m = selectLine(t, drive(t, m, key("t")), "laptop")
	m, wait := m.Update(key("enter"))
	m = drive(t, m, key("esc"), key("esc"))
	m = runCmds(t, m, wait)
	if m.(*forensicsModel).page() != nil {
		t.Fatal("the review took over the findings list")
	}
	wantView(t, m, "review of laptop is ready")
	m = drive(t, m, key("m"), key("t"))
	m = drive(t, selectLine(t, m, "reviewed"), key("enter"))
	wantView(t, m, "never seen")
	if len(jobs.reqs) != 1 {
		t.Fatal("reviewed again")
	}
}

func TestForensicsModel_MirrorListsModelsOnly(t *testing.T) {
	c, jobs := modelsDaemon(), &fakeJobs{}
	m := modelsTUI(t, c, jobs, ForensicsOptions{Mirror: true})
	wantView(t, m, "laptop-1", "scoring")
	for _, k := range []string{"l", "u", "d", "y", "t", "enter", "l", "t", "c"} {
		m = drive(t, m, key(k))
	}
	for _, op := range c.ops() {
		if !slices.Contains([]string{wire.OpFindingsLs, wire.OpModelLs}, op) {
			t.Errorf("the mirror sent %s", op)
		}
	}
	if len(jobs.reqs) != 0 || strings.Contains(viewOf(m), "l load") {
		t.Fatalf("the mirror offers or runs model changes: %+v\n%s", jobs.reqs, viewOf(m))
	}
}
