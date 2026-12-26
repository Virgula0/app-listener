package view

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/Virgula0/app-listener/internal/forensics"
	"github.com/Virgula0/app-listener/internal/forensics/doc"
	"github.com/Virgula0/app-listener/internal/forensics/model"
	"github.com/Virgula0/app-listener/internal/forensics/store"
	"github.com/Virgula0/app-listener/internal/forensics/wire"
)

// blockingRunner reports one stage, then runs until release is closed or the job is canceled.
func blockingRunner(reqs chan<- *wire.Request, release <-chan struct{}) JobRunner {
	return func(ctx context.Context, req *wire.Request, onProgress func(forensics.Progress)) (*wire.Response, error) {
		onProgress(forensics.Progress{Stage: "fitting", Done: 3, Total: 10})
		reqs <- req
		select {
		case <-ctx.Done():
			return nil, errors.New("use of closed network connection")
		case <-release:
			return &wire.Response{Notes: []string{"done"}}, nil
		}
	}
}

func waitJob(t *testing.T, j *Job) {
	t.Helper()
	select {
	case <-j.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("the job did not end")
	}
}

func TestJob_FindingsUsableMeanwhile(t *testing.T) {
	c := &fakeClient{}
	reqs, release := make(chan *wire.Request, 1), make(chan struct{})
	s := NewSession(c, false).WithJobs(blockingRunner(reqs, release))
	j, err := s.Train("feedc0de", " laptop-1 ", wire.AttacksVerdicts, []string{"b:1:2#3"})
	if err != nil {
		t.Fatal(err)
	}
	want := &wire.Request{Op: wire.OpModelTrain, Snapshot: "feedc0de", Name: "laptop-1", Attacks: wire.AttacksVerdicts, Exclude: []string{"b:1:2#3"}}
	if got := <-reqs; !reflect.DeepEqual(got, want) {
		t.Fatalf("job sent %+v, want %+v", got, want)
	}
	if p := j.Progress(); p.Stage != "fitting" || p.Done != 3 || s.Job() != j {
		t.Fatalf("progress %+v, job %p", p, s.Job())
	}
	if _, err := s.List(Filter{}, Fetch{}); err != nil || len(c.reqs) != 1 || c.reqs[0].Op != wire.OpFindingsLs {
		t.Fatalf("listing findings during a training: %v, sent %+v", err, c.reqs)
	}
	if _, err := s.Review("ds1", "laptop"); !errors.Is(err, ErrJobRunning) {
		t.Fatalf("a second job: %v", err)
	}
	close(release)
	waitJob(t, j)
	if resp, err := j.Result(); err != nil || len(resp.Notes) != 1 || s.Job() != nil {
		t.Fatalf("result %+v, %v; job still %v", resp, err, s.Job())
	}
	if len(c.reqs) != 1 {
		t.Fatalf("the job used the session's own connection: %+v", c.reqs)
	}
}

func TestJob_CancelStopsTraining(t *testing.T) {
	reqs := make(chan *wire.Request, 2)
	s := NewSession(&fakeClient{}, false).WithJobs(blockingRunner(reqs, nil))
	j, err := s.Review("ds1", "laptop")
	if err != nil {
		t.Fatal(err)
	}
	if got := <-reqs; got.Op != wire.OpModelReview || got.Snapshot != "ds1" || got.Top != ReviewTop {
		t.Fatalf("review sent %+v", got)
	}
	j.Cancel()
	waitJob(t, j)
	if _, err := j.Result(); !errors.Is(err, ErrStopped) {
		t.Fatalf("a canceled job ended with %v", err)
	}
	if _, err := s.Review("ds1", "laptop"); err != nil {
		t.Fatalf("no new job after a canceled one: %v", err)
	}
	s.Job().Cancel()
}

func TestSession_ModelOps(t *testing.T) {
	c := &fakeClient{reply: func(req *wire.Request) (*wire.Response, error) {
		if req.Op == wire.OpModelUnload {
			return &wire.Response{}, nil
		}
		return &wire.Response{Model: &store.ModelInfo{Name: "m"}, Notes: []string{"n"}}, nil
	}}
	s := NewSession(c, false)
	if m, notes, err := s.LoadModel("aa"); err != nil || m.Name != "m" || len(notes) != 1 {
		t.Fatalf("load: %+v %v %v", m, notes, err)
	}
	if err := s.RemoveModel("bb"); err != nil {
		t.Fatal(err)
	}
	if err := s.UnloadModel("cc"); err == nil {
		t.Fatal("an answer without the model passed for an unload")
	}
	for i, want := range []wire.Request{{Op: wire.OpModelLoad, Model: "aa"}, {Op: wire.OpModelRm, Model: "bb"},
		{Op: wire.OpModelUnload, Model: "cc"}} {
		if !reflect.DeepEqual(*c.reqs[i], want) {
			t.Errorf("sent %+v, want %+v", *c.reqs[i], want)
		}
	}
	if _, err := s.Review("ds1", "laptop"); err == nil {
		t.Fatal("a session without a job connection started a review")
	}
}

func TestReadOnlyClient_ModelsListOnly(t *testing.T) {
	c := &fakeClient{}
	run := func(context.Context, *wire.Request, func(forensics.Progress)) (*wire.Response, error) {
		t.Error("a read-only session ran a job")
		return nil, nil
	}
	s := NewSession(ReadOnlyClient(c), true).WithJobs(run)
	if _, err := s.Models(); err != nil {
		t.Fatalf("listing models: %v", err)
	}
	_, _, loadErr := s.LoadModel("aa")
	_, dsErr := s.Datasets()
	_, reviewErr := s.Review("ds1", "laptop")
	_, trainErr := s.Train("feedc0de", "", "", nil)
	for what, err := range map[string]error{"load": loadErr, "unload": s.UnloadModel("aa"), "rm": s.RemoveModel("aa"),
		"datasets": dsErr, "review": reviewErr, "train": trainErr} {
		if !errors.Is(err, ErrReadOnly) {
			t.Errorf("%s: %v, want ErrReadOnly", what, err)
		}
	}
	// The client refuses on its own too, whatever the session above it does.
	for _, op := range []string{wire.OpModelLoad, wire.OpModelUnload, wire.OpModelRm, wire.OpModelReview, wire.OpModelTrain,
		wire.OpDatasetLs} {
		if _, err := ReadOnlyClient(c).Do(&wire.Request{Op: op}); !errors.Is(err, ErrReadOnly) {
			t.Errorf("%s: %v, want ErrReadOnly", op, err)
		}
	}
	if len(c.reqs) != 1 || c.reqs[0].Op != wire.OpModelLs {
		t.Fatalf("sent %+v, want model_ls alone", c.reqs)
	}
}

func TestDatasetChoices(t *testing.T) {
	got := DatasetChoices([]store.Dataset{
		{ID: "a1", Config: store.DatasetConfig{Name: "laptop"}, Hash: "ff", BaselineSec: 2*86400 + 3600},
		{ID: "b2", BaselineSec: 60},
		{ID: "c3", Hash: "ee"},
	})
	if len(got) != 3 || got[0].Label != "laptop (a1)" || got[0].Baseline != "2d1h" || got[0].Problem != "" {
		t.Fatalf("choices %+v", got)
	}
	if got[1].Label != "b2" || !strings.Contains(got[1].Problem, "no sealed segment") || !strings.Contains(got[2].Problem, "no baseline") {
		t.Fatalf("an unusable dataset is offered: %+v", got[1:])
	}
}

func TestModelTexts(t *testing.T) {
	at := time.Date(2026, 12, 1, 10, 0, 0, 0, time.Local)
	m := &wire.ModelRow{ModelInfo: store.ModelInfo{Name: "laptop-1", Hash: "aabbccddeeff00112233", Created: at,
		Card: model.Card{Dataset: "d1", Snapshot: "feed", Threshold: 0.99123, ExpectedPerDay: 2.96, Episodes: 900,
			Fitted: 700, HeldOut: 180, Excluded: []string{"b:1:2#3"}, Window: doc.Window{From: at.UnixNano(), To: at.UnixNano()}}},
		Alerts: 4, State: wire.ModelScoring, Detail: "note"}
	want := ModelRow{Name: "laptop-1", Hash: "aabbccddeeff", Dataset: "d1", Trained: "2026-12-01 10:00:00", Threshold: "p99.123",
		Status: "not loaded", Findings: "4", Expected: "-"}
	if got := ModelRowOf(m); got != want {
		t.Fatalf("stored: %+v", got)
	}
	m.Loaded = true
	want.Status, want.Expected, want.Detail = wire.ModelScoring, "21", "note"
	if got := ModelRowOf(m); got != want {
		t.Fatalf("loaded: %+v", got)
	}
	details := strings.Join(ModelDetails(&m.ModelInfo), "\n")
	for _, part := range []string{"aabbccddeeff00112233", "700 episodes", "newest 180", "1 excluded", "b:1:2#3", "3.0 findings a day"} {
		if !strings.Contains(details, part) {
			t.Errorf("details lack %q:\n%s", part, details)
		}
	}
	r := RareRowOf(&wire.Rare{Episode: "b:1:2#3", Start: at.UnixNano(), Score: 0.99876, Lineage: []string{"sh", "node"}, Reasons: []string{"x"}})
	if !reflect.DeepEqual(r, RareRow{Episode: "b:1:2#3", Time: "2026-12-01 10:00:00", Score: "0.9988", Lineage: "sh > node", Reasons: []string{"x"}}) {
		t.Fatalf("rare %+v", r)
	}
}
