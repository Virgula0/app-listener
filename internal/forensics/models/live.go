package models

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	log "github.com/sirupsen/logrus"

	"github.com/Virgula0/app-listener/internal/forensics"
	"github.com/Virgula0/app-listener/internal/forensics/analyze"
	"github.com/Virgula0/app-listener/internal/forensics/doc"
	"github.com/Virgula0/app-listener/internal/forensics/explain"
	"github.com/Virgula0/app-listener/internal/forensics/features"
	"github.com/Virgula0/app-listener/internal/forensics/model"
	"github.com/Virgula0/app-listener/internal/forensics/rules"
	"github.com/Virgula0/app-listener/internal/forensics/scorer"
	"github.com/Virgula0/app-listener/internal/forensics/store"
	"github.com/Virgula0/app-listener/internal/forensics/wire"
	"github.com/Virgula0/app-listener/internal/logging"
)

const (
	// batchLimit bounds one tick's scoring: the next analysis waits for it.
	batchLimit = 2 * time.Minute
	// maxLag is how old activity may get before it is given up on.
	maxLag = 24 * time.Hour
	// fetchLimit bounds the records read at once while catching up.
	fetchLimit = 100_000
	// idleAfter this long without detection records the model is shown as idle.
	idleAfter = 3 * time.Minute
)

// live scores new detection episodes with the loaded model. It only reads records and writes
// findings: no failure here reaches the guards, the collection or the rules.
type live struct {
	st     Store
	exeCtx func() features.ExeContext
	stop   context.Context //nolint:containedctx // see Config.Stop
	score  func(ctx context.Context, m *model.Container, s []model.Sample) []scorer.Result
	now    func() int64

	ops  sync.Mutex // one load, unload or Restore at a time
	tick sync.Mutex // one batch at a time; also held while the loaded model changes
	// model is nil when none is loaded or the loaded one can't be used (broken says why).
	model  atomic.Pointer[loaded]
	broken atomic.Value // string
}

// loaded is the model in use.
type loaded struct {
	info   store.ModelInfo
	c      *model.Container
	since  int64           // when it was loaded, wall ns
	ctx    context.Context //nolint:containedctx // ends with the model's use
	cancel context.CancelFunc

	// ready closes once hist, the training baseline, is read; hist stays nil if that failed.
	ready chan struct{}
	hist  *rules.HistoryIndex

	run *liveRun // under live.tick

	mu       sync.Mutex
	problem  string // why it isn't scoring now
	failed   string // why it never will
	skipped  string
	lastData int64
}

// liveRun is the scoring of one dataset.
type liveRun struct {
	dataset string
	live    *model.Live
	pos     store.Scoring
	after   int64 // the newest record id read
	// pending episodes were not judged yet. Nothing more is read, and pos stays, until they are.
	pending []model.LiveEpisode
}

// Restore resumes scoring with the model that was loaded when the daemon last ran. A model that no
// longer verifies is not used, and `model ls` says so.
func (h *Handler) Restore() {
	l := h.live
	l.ops.Lock()
	defer l.ops.Unlock()
	info, c, err := l.st.LoadedModel(l.stop)
	switch {
	case errors.Is(err, store.ErrNotFound):
	case err != nil:
		l.broken.Store(err.Error())
		log.Errorf("forensics: the loaded model is not used, no activity is scored: %v", err)
	default:
		l.use(&info, c)
	}
}

// use starts scoring with c.
func (l *live) use(info *store.ModelInfo, c *model.Container) {
	m := &loaded{info: *info, c: c, since: l.now(), ready: make(chan struct{})}
	m.ctx, m.cancel = context.WithCancel(l.stop)
	l.broken.Store("")
	l.model.Store(m)
	log.Infof("forensics: scoring with model %s (%.12s)", logging.SanitizeText(info.Name), info.Hash)
	go func() {
		defer close(m.ready)
		hist, err := l.history(m.ctx, &info.Card)
		if err == nil {
			m.hist = hist
			return
		}
		if m.ctx.Err() == nil {
			m.fail("reading its baseline: " + err.Error())
			log.Errorf("forensics: model %s is not used: reading its baseline: %v", logging.SanitizeText(info.Name), err)
		}
	}()
}

// history is what the model's episodes were judged against. Every row is verified: a row slipped in
// would make its activity look known.
func (l *live) history(ctx context.Context, card *model.Card) (*rules.HistoryIndex, error) {
	snap, err := l.baseline(ctx, card)
	if err != nil {
		return nil, err
	}
	s := model.NewHistory(card.Excluded)
	if err := l.st.SnapshotRecords(ctx, snap, func(recs []forensics.Record) error { return s.Add(ctx, recs) }); err != nil {
		return nil, err
	}
	if err := s.Flush(ctx); err != nil {
		return nil, err
	}
	// An excluded episode not found again would silently count as known activity.
	if missing := s.Unmatched(); len(missing) > 0 {
		return nil, fmt.Errorf("%w: %d excluded episodes are not in the snapshot", store.ErrIntegrity, len(missing))
	}
	return s.Index(), nil
}

func (l *live) baseline(ctx context.Context, card *model.Card) (*store.Snapshot, error) {
	snap, err := l.st.Snapshot(ctx, card.Snapshot)
	if errors.Is(err, store.ErrNotFound) {
		return nil, fmt.Errorf("the dataset it was trained on (%.12s) is gone, and it judges against that baseline: %w",
			card.Dataset, err)
	}
	if err == nil && snap.Dataset != card.Dataset {
		err = fmt.Errorf("%w: its snapshot is in another dataset", store.ErrIntegrity)
	}
	return snap, err
}

func (h *Handler) load(ctx context.Context, ref string) (*wire.Response, error) {
	l := h.live
	l.ops.Lock()
	defer l.ops.Unlock()
	info, c, err := l.st.OpenModel(ctx, ref)
	if err != nil {
		return nil, err
	}
	if m := l.model.Load(); m != nil && m.info.ID == info.ID && !m.unusable() {
		return &wire.Response{Model: &m.info, Notes: []string{"it was loaded already"}}, nil
	}
	if _, err = l.baseline(ctx, &info.Card); err != nil {
		return nil, err
	}
	if err = h.check(ctx, c); err != nil {
		return nil, fmt.Errorf("the model can't score on this host: %w", err)
	}
	err = l.change(func() error {
		if e := l.st.SetLoaded(ctx, info.ID, true); e != nil {
			return e
		}
		info.Loaded = true
		l.use(&info, c)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &wire.Response{Model: &info}, nil
}

func (h *Handler) unload(ctx context.Context, ref string) (*wire.Response, error) {
	l := h.live
	l.ops.Lock()
	defer l.ops.Unlock()
	// Not verified: a model that no longer verifies must be possible to unload.
	info, err := l.st.FindModel(ctx, ref)
	if err != nil {
		return nil, err
	}
	if !info.Loaded {
		return nil, fmt.Errorf("model %q is not loaded", info.Name)
	}
	err = l.change(func() error {
		if e := l.st.SetLoaded(ctx, info.ID, false); e != nil {
			return e
		}
		l.broken.Store("")
		return nil
	})
	if err != nil {
		return nil, err
	}
	log.Infof("forensics: model %s unloaded, no activity is scored", logging.SanitizeText(info.Name))
	info.Loaded = false
	return &wire.Response{Model: &info}, nil
}

// change ends the current model's batch, then runs fn with no batch running. If fn fails the
// current model stays in use.
func (l *live) change(fn func() error) error {
	old := l.model.Swap(nil)
	if old != nil {
		old.cancel()
	}
	l.tick.Lock()
	defer l.tick.Unlock()
	err := fn()
	if err != nil && old != nil {
		l.use(&old.info, old.c)
	}
	return err
}

func (h *Handler) remove(ctx context.Context, ref string) (*wire.Response, error) {
	info, err := h.st.FindModel(ctx, ref)
	if err != nil {
		return nil, err
	}
	if err := h.st.RemoveModel(ctx, info.ID); err != nil {
		return nil, err
	}
	log.Infof("forensics: removed model %s (%.12s)", logging.SanitizeText(info.Name), info.Hash)
	return &wire.Response{Model: &info}, nil
}

func (h *Handler) list(ctx context.Context) (*wire.Response, error) {
	ms, err := h.st.Models(ctx)
	if err != nil {
		return nil, err
	}
	resp := &wire.Response{Models: make([]wire.ModelRow, len(ms))}
	since := time.Unix(0, h.live.now()).AddDate(0, 0, -wire.AlertDays)
	for i := range ms {
		row := &resp.Models[i]
		row.ModelInfo = ms[i]
		if row.Alerts, err = h.st.ModelAlerts(ctx, ms[i].Hash, since); err != nil {
			return nil, err
		}
		if ms[i].Loaded {
			row.State, row.Detail = h.live.state(ms[i].ID)
		}
	}
	return resp, nil
}

func (l *live) state(id int64) (state, detail string) {
	m := l.model.Load()
	if m == nil || m.info.ID != id {
		why, _ := l.broken.Load().(string)
		return wire.ModelFailed, why
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	reading := false
	select {
	case <-m.ready:
	default:
		reading = true
	}
	switch {
	case m.failed != "":
		return wire.ModelFailed, m.failed
	case reading:
		return wire.ModelReading, ""
	case m.problem != "":
		return wire.ModelStalled, m.problem
	case l.now()-m.lastData > int64(idleAfter):
		return wire.ModelIdle, "no detection data is coming in"
	}
	return wire.ModelScoring, m.skipped
}

func (m *loaded) fail(why string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.failed = why
}

func (m *loaded) unusable() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.failed != ""
}

// stall records why no episode is scored now ("": they are); it reports whether that is news.
func (m *loaded) stall(why string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	news := m.problem == ""
	m.problem = why
	return news && why != ""
}

// Score judges dataset's detection episodes that became final since the last call and returns the
// new findings. from is when the collection started; last also judges the episodes still open.
func (h *Handler) Score(ctx context.Context, dataset string, from int64, last bool) []*doc.Finding {
	l := h.live
	l.tick.Lock()
	defer l.tick.Unlock()
	m := l.model.Load()
	if m == nil || m.ctx.Err() != nil {
		return nil
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	defer context.AfterFunc(m.ctx, cancel)()
	if last {
		forensics.ReportProgress(ctx, "scoring the last episodes", 0, 0)
		var quiet func()
		ctx, quiet = h.repeatProgress(ctx, "scoring the last episodes")
		defer quiet()
		defer func() { m.run = nil }() // what comes next is read anew, from the saved position
	}
	out, err := l.scoreNew(ctx, m, dataset, from, last)
	if err != nil && ctx.Err() == nil && m.stall(err.Error()) {
		log.Warnf("forensics: scoring dataset %s: %v", dataset, err)
	}
	return out
}

func (l *live) scoreNew(ctx context.Context, m *loaded, dataset string, from int64, last bool) ([]*doc.Finding, error) {
	// Before the baseline is read: a restart must find where to begin.
	r, err := l.runOf(ctx, m, dataset, from)
	if err != nil {
		return nil, err
	}
	select {
	case <-m.ready:
	default:
		return nil, nil
	}
	if m.hist == nil {
		return nil, nil
	}
	if r.live == nil {
		r.live = model.NewLive(l.st.Hasher(), m.hist, r.pos.Since)
		r.live.Resume(r.pos.Next)
	}
	limit, cancel := context.WithTimeout(ctx, batchLimit)
	defer cancel()
	var out []*doc.Finding
	for more := true; more && limit.Err() == nil; {
		if len(r.pending) == 0 {
			if more, err = l.fetch(ctx, m, r, last); err != nil {
				return out, err
			}
		}
		found, err := l.judge(ctx, limit, m, r)
		out = append(out, found...)
		if err != nil || len(r.pending) > 0 {
			return out, err
		}
	}
	return out, nil
}

// runOf is m's scoring of dataset, resumed where it was saved.
func (l *live) runOf(ctx context.Context, m *loaded, dataset string, from int64) (*liveRun, error) {
	oldest := l.now() - int64(maxLag)
	if m.run != nil && m.run.dataset == dataset && m.run.pos.Next >= oldest {
		return m.run, nil
	}
	pos, err := l.st.Scoring(ctx, dataset)
	saved := err == nil
	if errors.Is(err, store.ErrNotFound) {
		start := max(m.since, from)
		pos, err = store.Scoring{Dataset: dataset, Since: start, Next: start}, nil
	}
	if err != nil {
		return nil, err
	}
	if pos.Next < oldest {
		if err := l.giveUp(ctx, m, &pos, oldest); err != nil {
			return nil, err
		}
		saved = false
	}
	if !saved {
		if err := l.st.SaveScoring(ctx, pos); err != nil {
			return nil, err
		}
	}
	m.run = &liveRun{dataset: dataset, pos: pos}
	return m.run, nil
}

// giveUp moves pos to oldest and says so if there was activity in between.
func (l *live) giveUp(ctx context.Context, m *loaded, pos *store.Scoring, oldest int64) error {
	phase := store.PhaseDetection
	lost, err := l.st.Records(ctx, store.Query{Dataset: pos.Dataset, Phase: &phase, From: pos.Next, To: oldest - 1, Limit: 1})
	if err != nil {
		return err
	}
	if len(lost) > 0 {
		text := fmt.Sprintf("activity from %s to %s was never scored: it was over %d hours old",
			time.Unix(0, pos.Next).Format(time.DateTime), time.Unix(0, oldest).Format(time.DateTime), int(maxLag.Hours()))
		m.mu.Lock()
		m.skipped = text
		m.mu.Unlock()
		log.Warnf("forensics: dataset %s: %s", pos.Dataset, text)
	}
	pos.Since, pos.Next = oldest, oldest
	return nil
}

// fetch reads r's next records and leaves the episodes they complete in r.pending; more: there are
// further records.
func (l *live) fetch(ctx context.Context, m *loaded, r *liveRun, last bool) (more bool, err error) {
	phase := store.PhaseDetection
	recs, err := l.st.Records(ctx, store.Query{Dataset: r.dataset, Phase: &phase, AfterID: r.after, From: r.live.Oldest(),
		Limit: fetchLimit})
	if err != nil {
		return false, err
	}
	now := l.now()
	more = len(recs) == fetchLimit
	if len(recs) > 0 {
		r.after = recs[len(recs)-1].ID
		m.mu.Lock()
		m.lastData = now
		m.mu.Unlock()
	}
	if more { // what comes after them isn't known yet
		newest := slices.MaxFunc(recs, func(a, b forensics.Record) int { return cmp.Compare(a.Wall, b.Wall) })
		now = min(now, newest.Wall)
	}
	r.live.Add(recs)
	var exes features.ExeContext
	if l.exeCtx != nil {
		exes = l.exeCtx()
	}
	r.pending = r.live.Ready(exes, now, last && !more)
	return more, nil
}

// judge scores r.pending within limit, saves the findings, then the position. What the worker
// didn't get to stays pending.
func (l *live) judge(ctx, limit context.Context, m *loaded, r *liveRun) ([]*doc.Finding, error) {
	samples := make([]model.Sample, len(r.pending))
	for i := range r.pending {
		samples[i] = r.pending[i].Sample
	}
	var res []scorer.Result
	if len(samples) > 0 {
		res = l.score(limit, m.c, samples)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	var js []analyze.Judged
	var left []model.LiveEpisode
	why, highest := "", 0.0
	for i := range res {
		highest = max(highest, res[i].Fused)
		e := &r.pending[i]
		switch {
		case res[i].Retry:
			left, why = append(left, *e), cmp.Or(why, res[i].Unscored)
		case res[i].Unscored != "":
			js = append(js, analyze.Judged{Episode: e, Unscored: m.scoreDoc(&res[i])})
		case res[i].Fused > m.info.Card.Threshold:
			js = append(js, analyze.Judged{Episode: e, Opinion: m.opinion(&res[i])})
		}
	}
	if len(res) > 0 {
		log.Debugf("forensics: dataset %s: %d episodes scored, %d unusual or unscored, %d waiting, highest %.6f, threshold %.6f",
			r.dataset, len(res), len(js), len(left), highest, m.info.Card.Threshold)
	}
	// On an error everything is judged again: what was saved is recognized.
	found, err := analyze.SaveJudged(ctx, l.st, r.dataset, js)
	if err != nil {
		return found, err
	}
	r.pending = left
	if len(left) > 0 {
		if limit.Err() != nil {
			why = "the scorer is too slow"
		}
		if why = fmt.Sprintf("%s (%d episodes waiting)", why, len(left)); m.stall(why) {
			log.Warnf("forensics: scoring dataset %s: %s", r.dataset, why)
		}
		return found, nil
	}
	m.stall("")
	if next := r.live.Next(); next != r.pos.Next {
		r.pos.Next = next
		return found, l.st.SaveScoring(ctx, r.pos)
	}
	return found, nil
}

func (m *loaded) scoreDoc(r *scorer.Result) *doc.ModelScore {
	d := &doc.ModelScore{Name: m.info.Name, Hash: m.info.Hash, Threshold: m.info.Card.Threshold, Unscored: r.Unscored}
	for i := range r.Scores {
		s := &r.Scores[i]
		d.Scores = append(d.Scores, doc.KindScore{Kind: s.Kind.String(), Raw: s.Raw, Percentile: s.Percentile})
	}
	return d
}

// opinion words r: the deciding model's reasons first, then those of the others above the threshold,
// then the broken rules.
func (m *loaded) opinion(r *scorer.Result) *explain.ModelOpinion {
	card := &m.info.Card
	o := &explain.ModelOpinion{Model: *m.scoreDoc(r), Score: r.Fused, Window: card.Window, Episodes: card.Episodes,
		Broken: r.Broken, Names: card.RuleNames, Attacks: card.Attacks}
	over := slices.DeleteFunc(slices.Clone(r.Scores), func(s scorer.Score) bool {
		return s.Kind != r.By && s.Percentile <= card.Threshold
	})
	slices.SortStableFunc(over, func(a, b scorer.Score) int {
		if (a.Kind == r.By) != (b.Kind == r.By) {
			if a.Kind == r.By {
				return -1
			}
			return 1
		}
		return cmp.Compare(b.Percentile, a.Percentile)
	})
	for i := range over {
		for _, why := range over[i].Why[:min(len(over[i].Why), maxReasons)] {
			o.Causes = append(o.Causes, explain.Cause{Kind: over[i].Kind.String(), Reason: why})
		}
	}
	return o
}
