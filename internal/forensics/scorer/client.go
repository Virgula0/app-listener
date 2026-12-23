package scorer

import (
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"os"
	"sync"
	"time"

	"github.com/Virgula0/app-listener/internal/forensics/model"
	"github.com/Virgula0/app-listener/internal/forensics/sandbox"
	"github.com/Virgula0/app-listener/internal/logging"
)

const (
	loadTimeout   = 30 * time.Second
	sampleTimeout = 10 * time.Second
	// maxFailures is how many workers one batch may lose before the rest stays unscored.
	maxFailures = 3
)

// Result is one sample's outcome. Unscored, when set, is why there are no scores.
type Result struct {
	Scores []Score
	// Fused is the highest percentile and By the model that gave it.
	Fused    float64
	By       model.Kind
	Unscored string
}

// Status is the last batch's health: zero when every sample was scored.
type Status struct {
	// Degraded is why the batch's first unscored sample was not scored.
	Degraded string
	Unscored int
}

// worker is a running scorer; stop kills it and reports how it had ended.
type worker struct {
	in, out *os.File
	stop    func() error
}

// Client scores batches, each in fresh workers: nothing a compromised worker did outlives its
// batch. It never affects the guards or collection: every failure is a Result and a Status.
type Client struct {
	start         func() (*worker, error)
	notify        func(degraded string)
	sampleTimeout time.Duration

	batch sync.Mutex // one batch at a time
	mu    sync.Mutex
	st    Status
}

// New returns a client that calls notify (may be nil) when scoring degrades, with the reason, and
// when it recovers, with "".
func New(notify func(degraded string)) *Client {
	return &Client{start: startJailed, notify: notify, sampleTimeout: sampleTimeout}
}

func startJailed() (*worker, error) {
	w, err := sandbox.Start(sandbox.RoleScore)
	if err != nil {
		return nil, err
	}
	return &worker{in: w.In, out: w.Out, stop: w.Stop}, nil
}

// Status is the last completed batch's.
func (c *Client) Status() Status {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.st
}

// Score scores samples with m, one Result each. A canceled ctx kills the worker and leaves the
// rest unscored without degrading the status.
func (c *Client) Score(ctx context.Context, m *model.Container, samples []model.Sample) []Result {
	if len(samples) == 0 {
		return nil
	}
	c.batch.Lock()
	defer c.batch.Unlock()
	out := make([]Result, len(samples))
	b := &batch{c: c, kinds: kindsOf(m)}
	defer b.close()
	var st Status
	// The card names the model and its dataset: the worker needs neither.
	anon := *m
	anon.Header.Card = nil
	blob, err := model.Encode(&anon)
	for i := range samples {
		switch {
		case ctx.Err() != nil:
			out[i].Unscored = "canceled"
			continue
		case err != nil:
			out[i].Unscored = "the model can't be sent: " + err.Error()
		case b.failures == maxFailures:
			out[i].Unscored = fmt.Sprintf("the worker failed %d times in this batch", maxFailures)
		default:
			out[i] = b.score(ctx, blob, &samples[i])
		}
		if out[i].Unscored != "" && ctx.Err() == nil {
			st.Unscored++
			if st.Degraded == "" {
				st.Degraded = out[i].Unscored
			}
		}
	}
	if ctx.Err() == nil {
		c.setStatus(st)
	}
	return out
}

func (c *Client) setStatus(st Status) {
	c.mu.Lock()
	changed := (c.st.Degraded == "") != (st.Degraded == "")
	c.st = st
	c.mu.Unlock()
	if changed && c.notify != nil {
		c.notify(st.Degraded)
	}
}

type batch struct {
	c        *Client
	kinds    []model.Kind
	w        *worker // nil: start one for the next sample
	failures int
}

func (b *batch) close() error {
	if b.w == nil {
		return nil
	}
	err := b.w.stop()
	b.w = nil
	return err
}

func (b *batch) score(ctx context.Context, blob []byte, s *model.Sample) Result {
	// Names and the raw values are for wording findings: the models don't read them.
	send := *s
	send.Vector.Raw = nil
	body, err := json.Marshal(&send)
	switch {
	case err != nil:
		return Result{Unscored: "the episode can't be encoded: " + err.Error()}
	case len(body) > maxSample:
		return Result{Unscored: fmt.Sprintf("the episode is too large to score (%d bytes)", len(body))}
	}
	r, err := b.exchange(ctx, blob, body, s)
	if err != nil {
		b.failures++
		return Result{Unscored: workerText(errors.Join(err, b.close()).Error())}
	}
	if r.Refused != "" {
		return Result{Unscored: "the worker refused it: " + workerText(r.Refused)}
	}
	return Result{Scores: r.Scores, Fused: r.Fused, By: r.By}
}

// workerText makes the worker's own words fit for a log line.
func workerText(s string) string { return logging.SanitizeText(fmt.Sprintf("%.300s", s)) }

// exchange sends body to the running worker, or to a new one loaded with blob. On an error the
// caller closes the worker: its stream may be out of step.
func (b *batch) exchange(ctx context.Context, blob, body []byte, s *model.Sample) (*reply, error) {
	if b.w == nil {
		w, err := b.c.start()
		if err != nil {
			return nil, err
		}
		b.w = w
		hello, err := b.roundTrip(ctx, blob, model.MaxContainer, loadTimeout)
		if err != nil {
			return nil, fmt.Errorf("loading the model: %w", err)
		}
		if string(hello) != helloOK {
			return nil, fmt.Errorf("the worker refused the model: %.200s", hello)
		}
	}
	ans, err := b.roundTrip(ctx, body, maxSample, b.c.sampleTimeout)
	if err != nil {
		return nil, fmt.Errorf("scoring: %w", err)
	}
	return parseReply(ans, s, b.kinds)
}

// roundTrip sends one frame and reads its answer within d; ctx cuts it short.
func (b *batch) roundTrip(ctx context.Context, body []byte, limit int, d time.Duration) ([]byte, error) {
	w := b.w
	deadline := time.Now().Add(d)
	if err := errors.Join(w.in.SetWriteDeadline(deadline), w.out.SetReadDeadline(deadline)); err != nil {
		return nil, err
	}
	// Registered after the deadlines are set, so it can't be overwritten by them.
	defer context.AfterFunc(ctx, func() {
		past := time.Unix(1, 0)
		_ = w.in.SetWriteDeadline(past)
		_ = w.out.SetReadDeadline(past)
	})()
	if err := writeFrame(w.in, body, limit); err != nil {
		return nil, err
	}
	return readFrame(w.out, maxReply)
}
