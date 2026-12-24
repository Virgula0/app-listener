package trainer

import (
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"os"
	"slices"
	"sync"
	"time"

	"github.com/Virgula0/app-listener/internal/forensics"
	"github.com/Virgula0/app-listener/internal/forensics/model"
	"github.com/Virgula0/app-listener/internal/forensics/model/assoc"
	"github.com/Virgula0/app-listener/internal/forensics/model/fusion"
	"github.com/Virgula0/app-listener/internal/forensics/sandbox"
	"github.com/Virgula0/app-listener/internal/forensics/scorer"
)

// maxRun bounds a whole run: RLIMIT_CPU doesn't end a worker that sleeps.
const maxRun = 3 * time.Hour

// Feed calls send for every sample; one with a Label is an example, no episode of the snapshot. An error
// of its own ends the run with that error.
type Feed func(send func(*model.Sample) error) error

// Outcome is a finished run. Container (nil for a review) has no card yet.
type Outcome struct {
	Rare           []Rare
	Container      *model.Container
	Threshold      float64
	ExpectedPerDay float64
	Metrics        map[string]float64
	Rules          assoc.Rules // Container's
	// NoClassifier is why the container has none though one was asked for.
	NoClassifier string
	// Sent episodes, and how many of them were fitted and held out.
	Sent, Fitted, HeldOut int
}

type worker struct {
	in, out *os.File
	stop    func() error
}

// Client runs trainings, each in a fresh jailed worker.
type Client struct {
	start func() (*worker, error)
}

func New() *Client {
	return &Client{start: func() (*worker, error) {
		w, err := sandbox.Start(sandbox.RoleTrain)
		if err != nil {
			return nil, err
		}
		return &worker{in: w.In, out: w.Out, stop: w.Stop}, nil
	}}
}

// Run trains (or reviews) on what feed sends. It reports the worker's stages to ctx's progress
// reporter, and kills the worker when ctx ends.
func (c *Client) Run(ctx context.Context, p *Params, feed Feed) (*Outcome, error) {
	ctx, cancel := context.WithTimeout(ctx, maxRun)
	defer cancel()
	w, err := c.start()
	if err != nil {
		return nil, err
	}
	stop := sync.OnceValue(w.stop)
	defer func() { _ = stop() }()
	defer context.AfterFunc(ctx, func() { _ = stop() })() // its closed pipes end any pending I/O

	r := &run{w: w, p: p}
	out, err := r.do(ctx, feed)
	switch {
	case ctx.Err() != nil:
		return nil, ctx.Err()
	case r.feedErr != nil:
		return nil, r.feedErr
	case err != nil:
		return nil, &runError{scorer.WorkerText(errors.Join(err, stop()).Error()), err}
	}
	return out, nil
}

// runError carries the worker's words only as bounded, printable text.
type runError struct {
	text string
	err  error
}

func (e *runError) Error() string { return "training failed: " + e.text }
func (e *runError) Unwrap() error { return e.err }

type run struct {
	w       *worker
	p       *Params
	n, held int
	feedErr error
}

func (r *run) do(ctx context.Context, feed Feed) (*Outcome, error) {
	if err := r.send(r.p); err != nil {
		return nil, err
	}
	var sendErr error
	err := feed(func(s *model.Sample) error {
		// Ids and raw values are for wording: the models read neither.
		anon := *s
		anon.Episode, anon.Vector.Raw = "", nil
		if err := r.send(&anon); err != nil {
			sendErr = err
			return err
		}
		if s.Label != nil {
			return nil
		}
		r.n++
		if !r.p.Review && s.Start >= r.p.Split {
			r.held++
		}
		return nil
	})
	if sendErr != nil {
		return nil, sendErr
	}
	if r.feedErr = err; err != nil {
		return nil, err
	}
	if err := sandbox.WriteFrame(r.w.in, nil, 0); err != nil {
		return nil, err
	}
	return r.answers(ctx)
}

func (r *run) send(v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return sandbox.WriteFrame(r.w.in, b, maxSample)
}

func (r *run) answers(ctx context.Context) (*Outcome, error) {
	for range maxStages {
		body, err := sandbox.ReadFrame(r.w.out, maxAnswer)
		if err != nil {
			return nil, err
		}
		var a answer
		if err := json.Unmarshal(body, &a, json.RejectUnknownMembers(true)); err != nil {
			return nil, fmt.Errorf("%w: %w", errAnswer, err)
		}
		switch {
		case a.Result != nil:
			return r.outcome(a.Result)
		case a.Refused != "":
			return nil, errors.New(scorer.WorkerText(a.Refused))
		case a.Stage == "":
			return nil, fmt.Errorf("%w: it says nothing", errAnswer)
		}
		forensics.ReportProgress(ctx, scorer.WorkerText(a.Stage), 0, 0)
	}
	return nil, fmt.Errorf("%w: more than %d stages", errAnswer, maxStages)
}

func (r *run) outcome(res *result) (*Outcome, error) {
	if err := res.check(r.p, r.n); err != nil {
		return nil, err
	}
	out := &Outcome{Rare: res.Rare, ExpectedPerDay: res.ExpectedPerDay, Metrics: res.Metrics, Sent: r.n,
		Fitted: min(r.n-r.held, defaultCaps.fit), HeldOut: min(r.held, defaultCaps.held)}
	if r.p.Review {
		return out, nil
	}
	blob, err := sandbox.ReadFrame(r.w.out, model.MaxContainer)
	if err != nil {
		return nil, err
	}
	c, err := model.Decode(blob)
	if err == nil {
		err = model.CheckSchema(&c.Header)
	}
	if err != nil {
		return nil, err
	}
	if got := scorer.KindsOf(c); !slices.Equal(got, kindsFor(r.p, res)) {
		return nil, fmt.Errorf("%w: a container of %v", errAnswer, got)
	}
	f, err := fusion.Decode(c.Of(model.KindFusion))
	if err != nil {
		return nil, err
	}
	if out.Rules, err = assoc.Decode(c.Of(model.KindAssoc)); err != nil {
		return nil, err
	}
	out.Container, out.Threshold = c, f.Threshold()
	if r.p.Classify && res.NoClassifier != "" {
		out.NoClassifier = scorer.WorkerText(res.NoClassifier)
	}
	return out, nil
}
