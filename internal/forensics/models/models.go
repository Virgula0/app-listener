// Package models serves the control socket's model ops: it streams a sealed snapshot's episodes to
// the jailed trainer, and words, checks and stores what comes back. With a stored model loaded it
// scores the collecting dataset's new episodes (live.go).
package models

import (
	"cmp"
	"context"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"runtime"
	"runtime/debug"
	"slices"
	"strings"
	"sync"
	"time"

	log "github.com/sirupsen/logrus"

	"github.com/Virgula0/app-listener/internal/constants"
	"github.com/Virgula0/app-listener/internal/forensics"
	"github.com/Virgula0/app-listener/internal/forensics/analyze"
	"github.com/Virgula0/app-listener/internal/forensics/doc"
	"github.com/Virgula0/app-listener/internal/forensics/episode"
	"github.com/Virgula0/app-listener/internal/forensics/explain"
	"github.com/Virgula0/app-listener/internal/forensics/features"
	"github.com/Virgula0/app-listener/internal/forensics/model"
	"github.com/Virgula0/app-listener/internal/forensics/model/assoc"
	"github.com/Virgula0/app-listener/internal/forensics/scorer"
	"github.com/Virgula0/app-listener/internal/forensics/store"
	"github.com/Virgula0/app-listener/internal/forensics/trainer"
	"github.com/Virgula0/app-listener/internal/forensics/wire"
	"github.com/Virgula0/app-listener/internal/logging"
)

const (
	// The first warmShare of the collected time doesn't train the vector models; the newest
	// heldOutShare calibrates instead of training (trainer.Params).
	warmShare    = 0.1
	heldOutShare = 0.2
	defaultTop   = 10
	maxName      = 128
	// maxFitWorkers leaves the host's other CPUs alone.
	maxFitWorkers = 8
	day           = 24 * time.Hour
)

// others is what a rare episode's reasons compare it with.
const others = "the snapshot's other episodes"

// Store is what training and scoring read and write.
type Store interface {
	analyze.ModelStore
	store.SnapshotStore
	store.ModelStore
}

// Scorer runs a model in a jailed worker (*scorer.Client).
type Scorer interface {
	Score(ctx context.Context, m *model.Container, s []model.Sample) []scorer.Result
	// Check is why m can't score on this host.
	Check(ctx context.Context, m *model.Container) error
}

type Config struct {
	Store Store
	// ExeContext, one per run, may be nil (see features.Input.Context).
	ExeContext func() features.ExeContext
	// Scorer scores live episodes; nil: a new client.
	Scorer Scorer
	// Stop ends the running op and live scoring when done (the daemon shuts down); nil: never.
	Stop context.Context //nolint:containedctx // the service's lifetime, not a request's
}

// Handler serves the model ops, a review or training one at a time: each takes minutes and
// gigabytes.
type Handler struct {
	st      Store
	exeCtx  func() features.ExeContext
	stop    context.Context //nolint:containedctx // see Config.Stop
	trainer interface {
		Run(ctx context.Context, p *trainer.Params, feed trainer.Feed) (*trainer.Outcome, error)
	}
	score     func(ctx context.Context, m *model.Container, s []model.Sample) []scorer.Result
	check     func(ctx context.Context, m *model.Container) error
	heartbeat time.Duration
	busy      sync.Mutex
	live      *live
}

var _ wire.Handler = (*Handler)(nil)

func New(cfg *Config) *Handler {
	h := &Handler{st: cfg.Store, exeCtx: cfg.ExeContext, stop: cfg.Stop, trainer: trainer.New(),
		score: scorer.New(nil).Score, heartbeat: 2 * time.Second}
	if h.stop == nil {
		h.stop = context.Background()
	}
	sc := cfg.Scorer
	if sc == nil {
		sc = scorer.New(nil)
	}
	h.check = sc.Check
	h.live = &live{st: h.st, exeCtx: h.exeCtx, stop: h.stop, score: sc.Score,
		now: func() int64 { return time.Now().UnixNano() }}
	return h
}

func (h *Handler) Handle(ctx context.Context, req *wire.Request) (*wire.Response, error) {
	switch req.Op {
	case wire.OpModelReview, wire.OpModelTrain:
		return h.fit(ctx, req)
	case wire.OpModelLs:
		return h.list(ctx)
	}
	op, ok := map[string]func(context.Context, string) (*wire.Response, error){
		wire.OpModelLoad: h.load, wire.OpModelUnload: h.unload, wire.OpModelRm: h.remove}[req.Op]
	switch {
	case !ok:
		return nil, fmt.Errorf("unknown model op %q", req.Op)
	case req.Model == "":
		return nil, errors.New("which model? give its name or 8 or more digits of its hash")
	}
	return op(ctx, req.Model)
}

func (h *Handler) fit(ctx context.Context, req *wire.Request) (*wire.Response, error) {
	if req.Top < 0 || req.Top > trainer.MaxTop {
		return nil, fmt.Errorf("can't list %d episodes (at most %d)", req.Top, trainer.MaxTop)
	}
	if !h.busy.TryLock() {
		return nil, errors.New("another training or review is running")
	}
	defer h.busy.Unlock()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	defer context.AfterFunc(h.stop, cancel)()
	ctx, quiet := h.repeatProgress(ctx, "starting")
	defer quiet()

	r := &run{Handler: h, req: req}
	if err := r.prepare(ctx); err != nil {
		return nil, err
	}
	out, err := h.trainer.Run(ctx, &r.params, func(send func(*model.Sample) error) error { return r.feed(ctx, send) })
	if err != nil {
		return nil, err
	}
	resp := &wire.Response{Notes: r.notes(out), Snapshot: &wire.Snapshot{Hash: r.snap.Hash, Dataset: r.snap.Dataset,
		Window: r.window(), CollectedSec: int64(r.snap.Collected() / time.Second), Episodes: out.Sent}}
	if resp.Rare, err = r.rare(ctx, out.Rare); err != nil {
		return nil, err
	}
	if req.Op == wire.OpModelTrain {
		if resp.Model, err = r.save(ctx, out); err != nil {
			return nil, err
		}
	}
	return resp, nil
}

// repeatProgress repeats ctx's last progress report every heartbeat until quiet returns: a fit is
// silent for minutes, and only a write shows that the client is still there.
func (h *Handler) repeatProgress(outer context.Context, first string) (ctx context.Context, quiet func()) {
	var mu sync.Mutex
	last := forensics.Progress{Stage: first}
	ctx = forensics.WithProgress(outer, func(p forensics.Progress) {
		mu.Lock()
		last = p
		mu.Unlock()
	})
	stop, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		t := time.NewTicker(h.heartbeat)
		defer t.Stop()
		for {
			select {
			case <-stop:
				return
			case <-t.C:
				mu.Lock()
				p := last
				mu.Unlock()
				forensics.ReportProgress(outer, p.Stage, p.Done, p.Total)
			}
		}
	}()
	return ctx, func() { close(stop); <-done }
}

type run struct {
	*Handler
	req    *wire.Request
	name   string
	snap   *store.Snapshot
	params trainer.Params

	refs    []model.Ref // by sample ordinal
	names   map[uint64]string
	newest  model.Sample // the newest held-out one
	hasHeld bool
	late    int

	examples model.Examples
	attacks  map[int]string // by model.Label.Group
	// learnedBad are episodes learned as normal that hold a finding marked malicious.
	learnedBad []string
}

func (r *run) prepare(ctx context.Context) error {
	var err error
	if r.snap, err = r.st.FindSnapshot(ctx, r.req.Snapshot); err != nil {
		return err
	}
	collected := r.snap.Collected()
	if collected <= 0 {
		return errors.New("the snapshot's baseline covers no time")
	}
	// From the snapshot, so that training on it again gives the same model.
	sum, err := hex.DecodeString(r.snap.Hash)
	if err != nil || len(sum) < 8 {
		return fmt.Errorf("snapshot hash %q", r.snap.Hash)
	}
	r.params = trainer.Params{Review: r.req.Op == wire.OpModelReview, Seed: binary.BigEndian.Uint64(sum),
		Workers: min(runtime.NumCPU(), maxFitWorkers), Warm: r.snap.At(warmShare), Split: r.snap.At(1 - heldOutShare),
		HeldOutDays: heldOutShare * collected.Hours() / 24, PerDay: float64(r.snap.Config.AlertBudget),
		Top: cmp.Or(r.req.Top, defaultTop)}
	if r.params.Review {
		return nil
	}
	switch r.req.Attacks {
	case "", wire.AttacksBoth, wire.AttacksScripted, wire.AttacksVerdicts:
		r.params.Classify = true
	case wire.AttacksNone:
	default:
		return fmt.Errorf("attacks %.40q: want %s, %s, %s or %s", r.req.Attacks, wire.AttacksBoth, wire.AttacksScripted,
			wire.AttacksVerdicts, wire.AttacksNone)
	}
	// The card lists them: found too long only after the fit, the training would be lost.
	if ids, err := json.Marshal(r.req.Exclude); err != nil || len(ids) > model.MaxCard/2 {
		return fmt.Errorf("%d excluded episodes are too many for one model: collect a cleaner baseline", len(r.req.Exclude))
	}
	return r.pickName(ctx)
}

func (r *run) pickName(ctx context.Context) error {
	r.name = r.req.Name
	if r.name == "" {
		r.name = fmt.Sprintf("%.100s-%.8s", logging.SanitizeText(cmp.Or(r.snap.Config.Name, "model")), r.snap.Hash)
	}
	if len(r.name) > maxName || r.name != logging.SanitizeText(r.name) {
		return fmt.Errorf("model name %.40q: want at most %d bytes, no control characters", r.name, maxName)
	}
	stored, err := r.st.Models(ctx)
	if err != nil {
		return err
	}
	if slices.ContainsFunc(stored, func(m store.ModelInfo) bool { return m.Name == r.name }) {
		return fmt.Errorf("model %q: %w: pick another with --name", r.name, store.ErrExists)
	}
	return nil
}

// feed sends every episode of the snapshot. Its error (a row that isn't what was sealed, an
// unknown --exclude) ends the training, so nothing learned from bad rows survives.
func (r *run) feed(ctx context.Context, send func(*model.Sample) error) error {
	var exes features.ExeContext
	if r.exeCtx != nil {
		exes = r.exeCtx()
	}
	r.names = map[uint64]string{}
	st := model.NewStream(r.st.Hasher(), exes, r.req.Exclude, func(ref model.Ref, s *model.Sample) error {
		r.refs = append(r.refs, ref)
		if !r.params.Review && len(r.names) < maxNames {
			maps.Copy(r.names, s.Names)
		}
		if s.Start >= r.params.Split {
			r.newest, r.hasHeld = *s, true
		}
		return send(s)
	})
	var own []*doc.Finding
	if !r.params.Review {
		var err error
		if own, err = r.verdicts(ctx); err != nil {
			return err
		}
		st.Observe = r.observer(own, send)
	}
	err := r.st.SnapshotRecords(ctx, r.snap, func(recs []forensics.Record) error {
		return st.Add(ctx, recs)
	})
	if err != nil {
		return err
	}
	if err := st.Flush(ctx); err != nil {
		return err
	}
	if missing := st.Unmatched(); len(missing) > 0 {
		return fmt.Errorf("the snapshot has no episode %s: copy the ids to exclude from `forensics model review`",
			logging.SanitizeText(strings.Join(missing, ", ")))
	}
	r.late = st.Late
	if r.uses(wire.AttacksVerdicts) {
		return r.sendVerdicts(own, st.Index(), exes, send)
	}
	return nil
}

func (r *run) window() doc.Window {
	segs := r.snap.Segments
	return doc.Window{From: segs[0].Start.UnixNano(), To: segs[len(segs)-1].End.UnixNano()}
}

// rare rebuilds the listed episodes from the store: the worker only knows ordinals and hashes. An
// answer whose reasons don't fit its episode fails the whole run.
func (r *run) rare(ctx context.Context, list []trainer.Rare) ([]wire.Rare, error) {
	phase := store.PhaseBaseline
	var out []wire.Rare
	for i := range list {
		ref := r.refs[list[i].Ordinal]
		from, to := ref.Window()
		recs, err := r.st.Records(ctx, store.Query{Dataset: r.snap.Dataset, Phase: &phase, From: from, To: to})
		if err != nil {
			return nil, err
		}
		ep, ok := model.Rebuild(recs, ref, nil, r.st.Hasher())
		if !ok {
			return nil, fmt.Errorf("%w: a rare episode is no longer in the dataset", store.ErrIntegrity)
		}
		if err := list[i].Check(&ep.Sample); err != nil {
			return nil, fmt.Errorf("the trainer's answer: %w", err)
		}
		w := wire.Rare{Episode: ep.Episode.ID, Start: ep.Episode.Start, End: ep.Episode.End, Score: list[i].Fused,
			Lineage: explain.Lineage(&ep.Episode, ep.Around, episode.Opening(&ep.Episode))}
		// Its vector was not judged against the baseline (model.Rebuilt), so no value is stated.
		named := model.Sample{Names: ep.Sample.Names}
		for j := range list[i].Scores {
			if s := &list[i].Scores[j]; s.Percentile > 0 {
				for k := range s.Why[:min(len(s.Why), maxReasons)] {
					w.Reasons = append(w.Reasons, explain.ModelReason(&s.Why[k], &named, others))
				}
			}
		}
		out = append(out, w)
	}
	return out, nil
}

// maxReasons per model and episode are worded; they come largest weight first.
const maxReasons = 3

// save stores the model once a scoring worker, in the jail it will run in, scored an episode with it.
func (r *run) save(ctx context.Context, out *trainer.Outcome) (*store.ModelInfo, error) {
	card := model.Card{Name: r.name, Dataset: r.snap.Dataset, Snapshot: r.snap.Hash, Window: r.window(),
		Created: time.Now().UnixNano(), Binary: constants.Version, Libraries: libraries(), Kinds: scorer.KindsOf(out.Container),
		Episodes: out.Sent, Fitted: out.Fitted, HeldOut: out.HeldOut, Excluded: r.req.Exclude, Seed: r.params.Seed,
		Workers: r.params.Workers, Threshold: out.Threshold, ExpectedPerDay: out.ExpectedPerDay, Metrics: out.Metrics}
	card.Rules, card.RuleNames = len(out.Rules), ruleNames(out.Rules, r.names)
	if r.params.Classify {
		card.Examples, card.Attacks, card.NoClassifier = &r.examples, r.attacks, out.NoClassifier
	}
	raw, err := json.Marshal(&card)
	if err != nil {
		return nil, err
	}
	// The worker's own header is dropped: only its sections are the model.
	c := &model.Container{Header: model.Header{Schema: features.SchemaVersion, SchemaHash: features.SchemaHash(),
		SampleVersion: model.SampleVersion, Card: raw}, Sections: out.Container.Sections}
	if !r.hasHeld {
		return nil, errors.New("no held-out episode to try the model on")
	}
	forensics.ReportProgress(ctx, "trying the model", 0, 0)
	res := r.score(ctx, c, []model.Sample{r.newest})
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if len(res) != 1 || res[0].Unscored != "" {
		return nil, fmt.Errorf("the trained model can't score, so it was not stored: %s", res[0].Unscored)
	}
	blob, err := model.Encode(c)
	if err != nil {
		return nil, err
	}
	info, err := r.st.SaveModel(ctx, blob)
	if err != nil {
		return nil, err
	}
	log.Infof("forensics: trained model %s (%.12s) on snapshot %.12s", logging.SanitizeText(info.Name), info.Hash, r.snap.Hash)
	return &info, nil
}

const (
	// maxNames bounds what is remembered to name the rules: whoever makes up domains must not cost the
	// daemon its memory. A rule rests on 20 episodes or more, so its names come up early.
	maxNames = 1 << 17
	// maxRuleNames bounds the names' share of the card (as JSON), maxRuleName each one.
	maxRuleNames = 16 << 10
	maxRuleName  = 512
)

// ruleNames names what rs expect, strongest first while they fit. A rule left without is not told.
func ruleNames(rs assoc.Rules, names map[uint64]string) map[uint64]string {
	out, left := map[uint64]string{}, maxRuleNames-2 // {}
	for i := range rs {
		for _, id := range []uint64{rs[i].Then.Exe, rs[i].Then.Object} {
			name, ok := names[id]
			if _, dup := out[id]; dup || !ok || len(name) > maxRuleName {
				continue
			}
			b, err := json.Marshal(map[uint64]string{id: name})
			if err != nil || len(b) > left {
				continue
			}
			left -= len(b)
			out[id] = name
		}
	}
	return out
}

// notes are what makes this training data worse than it looks.
func (r *run) notes(out *trainer.Outcome) []string {
	var notes []string
	add := func(format string, args ...any) { notes = append(notes, fmt.Sprintf(format, args...)) }
	if c := r.snap.Collected(); c < day {
		add("the baseline covers %s, under a day: what it hasn't seen yet will look unusual, and the expected rate is a guess",
			c.Round(time.Second))
	}
	if p := &r.params; !p.Review && p.PerDay*p.HeldOutDays < 1 {
		add("the newest fifth of the baseline sets the threshold and is too short to allow even one of the %.0f findings a day: "+
			"little will be raised; with this alert budget collect at least %.1f days", p.PerDay, 1/(p.PerDay*heldOutShare))
	}
	if kept := out.Fitted + out.HeldOut; !r.params.Review && kept < out.Sent {
		add("only %d of the %d episodes were used (a random subset)", kept, out.Sent)
	}
	var drops int64
	var degraded []string
	for i := range r.snap.Segments {
		drops += r.snap.Segments[i].Drops
		degraded = append(degraded, r.snap.Segments[i].Degraded...)
	}
	if drops > 0 {
		add("%d events were dropped while the baseline was collected", drops)
	}
	slices.Sort(degraded)
	if len(degraded) > 0 {
		add("probes missing during the baseline: %s", strings.Join(slices.Compact(degraded), ", "))
	}
	if len(r.learnedBad) > 0 {
		add("learned as normal though a finding marked malicious is in them: %s: train again and leave these episodes out",
			strings.Join(r.learnedBad, ", "))
	}
	if r.uses(wire.AttacksScripted) && r.examples.Scripted == 0 {
		add("no scripted attacks: no program is seen reading a protected file in the part of the baseline they are made from")
	}
	if r.late > 0 {
		add("%d records are stamped before their neighbors (the clock was set back) and are in no episode", r.late)
	}
	return notes
}

// libraries are the versions of the modules that fit the models.
func libraries() map[string]string {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return nil
	}
	out := map[string]string{"go": info.GoVersion}
	for _, d := range info.Deps {
		if strings.HasPrefix(d.Path, "github.com/gomlx/") {
			out[d.Path] = d.Version
		}
	}
	return out
}
