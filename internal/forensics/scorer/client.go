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
	"github.com/Virgula0/app-listener/internal/forensics/model/assoc"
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
	Verdict
	// Broken are the model's association rules the sample breaks.
	Broken   []assoc.Rule
	Unscored string
	// Retry: the episode is not to blame. No worker had the model loaded to try it, or the batch
	// ended first.
	Retry bool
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
	b, blob, err := c.newBatch(m)
	defer b.close()
	var st Status
	for i := range samples {
		switch {
		case ctx.Err() != nil:
			out[i] = Result{Unscored: "canceled", Retry: true}
			continue
		case err != nil:
			out[i] = Result{Unscored: "the model can't be sent: " + err.Error(), Retry: true}
		case b.failures == maxFailures:
			out[i] = Result{Unscored: fmt.Sprintf("the worker failed %d times in this batch", maxFailures), Retry: true}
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

// Check starts a worker and loads m into it: an error is why m can't score on this host.
func (c *Client) Check(ctx context.Context, m *model.Container) error {
	b, blob, err := c.newBatch(m)
	if err != nil {
		return err
	}
	c.batch.Lock()
	defer c.batch.Unlock()
	if err = b.load(ctx, blob); err != nil {
		return errors.New(WorkerText(errors.Join(err, b.close()).Error()))
	}
	_ = b.close() // killed: it answered
	return nil
}

// newBatch also returns what a worker is sent of m. The batch is never nil.
func (c *Client) newBatch(m *model.Container) (*batch, []byte, error) {
	b := &batch{c: c, kinds: KindsOf(m)}
	var err error
	if b.rules, err = assoc.Decode(m.Of(model.KindAssoc)); err != nil {
		return b, nil, err
	}
	blob, err := anonymous(m)
	return b, blob, err
}

// anonymous is m as the worker gets it, without the card: that names the model and its dataset.
func anonymous(m *model.Container) ([]byte, error) {
	anon := *m
	anon.Header.Card = nil
	return model.Encode(&anon)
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
	rules    assoc.Rules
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
	if err = b.load(ctx, blob); err != nil {
		b.failures++
		return Result{Unscored: WorkerText(errors.Join(err, b.close()).Error()), Retry: true}
	}
	r, err := b.exchange(ctx, body, s)
	if err != nil {
		b.failures++
		return Result{Unscored: WorkerText(errors.Join(err, b.close()).Error()), Retry: ctx.Err() != nil}
	}
	if r.Refused != "" {
		return Result{Unscored: "the worker refused it: " + WorkerText(r.Refused)}
	}
	res := Result{Verdict: r.Verdict}
	for _, i := range r.Broken {
		res.Broken = append(res.Broken, b.rules[i])
	}
	return res
}

// WorkerText makes the worker's own words fit for a log line.
func WorkerText(s string) string { return logging.SanitizeText(fmt.Sprintf("%.300s", s)) }

// load starts a worker with blob unless one runs. On an error the caller closes it.
func (b *batch) load(ctx context.Context, blob []byte) error {
	if b.w != nil {
		return nil
	}
	w, err := b.c.start()
	if err != nil {
		return err
	}
	b.w = w
	hello, err := b.roundTrip(ctx, blob, model.MaxContainer, loadTimeout)
	if err != nil {
		return fmt.Errorf("loading the model: %w", err)
	}
	if string(hello) != helloOK {
		return fmt.Errorf("the worker refused the model: %.200s", hello)
	}
	return nil
}

// exchange has the running worker score body. On an error the caller closes it: its stream may be
// out of step.
func (b *batch) exchange(ctx context.Context, body []byte, s *model.Sample) (*reply, error) {
	ans, err := b.roundTrip(ctx, body, maxSample, b.c.sampleTimeout)
	if err != nil {
		return nil, fmt.Errorf("scoring: %w", err)
	}
	return parseReply(ans, s, b.kinds, b.rules)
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
	if err := sandbox.WriteFrame(w.in, body, limit); err != nil {
		return nil, err
	}
	return sandbox.ReadFrame(w.out, maxReply)
}
