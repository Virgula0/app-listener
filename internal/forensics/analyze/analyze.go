// Package analyze is the forensics analysis service: Run turns a dataset's stored records into
// rule findings (episode -> rules -> explain -> store), and Service answers the control socket's
// read-only finding, pivot, record and report ops plus verdict. It only ever sees the store: it
// never reads or writes guard state.
package analyze

import (
	"context"
	"reflect"
	"slices"
	"sync"
	"time"

	"github.com/Virgula0/app-listener/internal/forensics"
	"github.com/Virgula0/app-listener/internal/forensics/doc"
	"github.com/Virgula0/app-listener/internal/forensics/episode"
	"github.com/Virgula0/app-listener/internal/forensics/explain"
	"github.com/Virgula0/app-listener/internal/forensics/graph"
	"github.com/Virgula0/app-listener/internal/forensics/rules"
	"github.com/Virgula0/app-listener/internal/forensics/store"
)

const (
	// lookback widens every window by one episode span, so an episode open at from is rebuilt with
	// its earlier records and reads (episode IDs stay stable across overlapping ticks).
	lookback = episode.DefaultMaxWindow
	// historyBatch bounds one load of baseline rows into the history index.
	historyBatch = 50_000
	// groupWindow: a hit within this long of a finding of the same detector and acting exe is
	// counted on that finding (store.Repeat) instead of raising its own.
	groupWindow = time.Hour
)

// analyzer serializes runs (dedup is check-then-save) and caches each dataset's history index and
// what its benign findings vouch for.
type analyzer struct {
	mu     sync.Mutex
	hist   map[histKey]*histState
	benign map[histKey]*benignSet
}

type histKey struct {
	st      store.Store
	dataset string
}

// keyOf is dataset's cache key; ok is false when st can't be one.
func keyOf(st store.Store, dataset string) (k histKey, ok bool) {
	if !reflect.TypeOf(st).Comparable() {
		return histKey{dataset: dataset}, false
	}
	return histKey{st: st, dataset: dataset}, true
}

// histState indexes the dataset's baseline: "known" means contacted while the baseline recorded,
// never in detection, so detection data can't quietly become normal.
type histState struct {
	idx *rules.HistoryIndex
	// after is the last baseline record id added to idx (records are append-only, ids increase).
	after int64
}

var shared = analyzer{hist: map[histKey]*histState{}, benign: map[histKey]*benignSet{}}

// Run evaluates the deterministic rules over dataset's records in [from, to] (wall ns) and saves
// and returns only findings not saved before: safe on every tick and again at seal. A hit grouped
// into an earlier finding is saved as its repeat and not returned.
func Run(ctx context.Context, st store.Store, dataset string, from, to int64) ([]*doc.Finding, error) {
	a := &shared
	a.mu.Lock()
	defer a.mu.Unlock()
	loadFrom := from - int64(lookback)
	recs, err := st.Records(ctx, store.Query{Dataset: dataset, From: loadFrom, To: to})
	if err != nil {
		return nil, err
	}
	h, err := a.history(ctx, st, dataset)
	if err != nil {
		return nil, err
	}
	if len(recs) == 0 {
		return nil, nil
	}
	// After the records: a row appended in between is still inside its segment's range.
	segs, err := st.Segments(ctx, dataset)
	if err != nil {
		return nil, err
	}
	past, err := a.loadPast(ctx, st, dataset, loadFrom)
	if err != nil {
		return nil, err
	}
	resolved := graph.ResolveProcs(recs)
	ev := evaluation{st: st, dataset: dataset, past: past, hist: h.idx, detection: detectionIDs(segs),
		marks: markRecords(resolved), sel: graph.NewSelector(resolved)}
	var out []*doc.Finding
	eps := episode.Build(resolved, episode.Options{})
	for i := range eps {
		// A stopping collector cancels: its own final run covers what this one skips.
		if err := ctx.Err(); err != nil {
			return out, err
		}
		forensics.ReportProgress(ctx, "analyzing episodes", int64(i), int64(len(eps)))
		f, err := ev.episode(ctx, &eps[i])
		if err != nil {
			return out, err
		}
		if f != nil {
			out = append(out, f)
		}
	}
	return out, nil
}

// past is what earlier runs left that this one must respect.
type past struct {
	seen    *saved
	groups  groups
	ignored map[forensics.InodeKey]bool
	benign  *benignSet
	// counted is what already counts on a benign finding: its own evidence and its repeats'.
	counted map[int64]*saved
}

func (a *analyzer) loadPast(ctx context.Context, st store.Store, dataset string, loadFrom int64) (*past, error) {
	since := min(loadFrom-2*int64(episode.DefaultMaxWindow), loadFrom-int64(groupWindow))
	fs, err := st.Findings(ctx, store.FindingFilter{Dataset: dataset, Since: time.Unix(0, since), Source: doc.SourceRule})
	if err != nil {
		return nil, err
	}
	reps, err := st.Repeats(ctx, dataset, since)
	if err != nil {
		return nil, err
	}
	ignored, err := ignoredExes(ctx, st, dataset)
	if err != nil {
		return nil, err
	}
	benign, err := a.benigns(ctx, st, dataset)
	if err != nil {
		return nil, err
	}
	p := &past{seen: newSaved(), groups: groups{}, ignored: ignored, benign: benign, counted: map[int64]*saved{}}
	for _, f := range slices.Backward(fs) { // oldest first: a later finding opens the newer group
		if benign.has(f.ID) {
			p.on(f.ID).note(f)
			continue
		}
		p.seen.note(f)
		p.groups.note(f)
	}
	for i := range reps {
		if r := &reps[i]; benign.has(r.Finding) {
			p.on(r.Finding).noteRepeat(r)
		} else {
			p.seen.noteRepeat(r)
		}
	}
	return p, nil
}

// on is what counts on benign finding id. It is kept apart from seen: an episode silenced a tick ago
// is judged again, since it may have done more by now.
func (p *past) on(id int64) *saved {
	if p.counted[id] == nil {
		p.counted[id] = newSaved()
	}
	return p.counted[id]
}

// evaluation is one Run's state across its episodes.
type evaluation struct {
	st        store.Store
	dataset   string
	past      *past
	hist      *rules.HistoryIndex
	detection func(id int64) bool
	marks     marks
	sel       *graph.Selector
}

// episode evaluates one episode and saves its finding (nil when none, or when every hit grouped).
func (e *evaluation) episode(ctx context.Context, ep *graph.Episode) (*doc.Finding, error) {
	if !e.marks.relevant(ep) {
		return nil, nil
	}
	hist := e.hist.Before(ep.Start)
	ev := e.sel.Select(ep)
	hits := rules.EvaluateEvidence(ev, rules.Options{History: hist})
	hits = slices.DeleteFunc(hits, func(h rules.Hit) bool { return !e.claimable(&h, hist) })
	hits = e.past.seen.fresh(ep, hits, e.marks)
	if len(hits) == 0 {
		return nil, nil
	}
	if len(e.past.ignored) > 0 {
		hits = unignored(hits, ev, e.past.ignored)
	}
	hits, err := e.dropBenign(ctx, ep, hits, ev)
	if err != nil {
		return nil, err
	}
	hits, err = e.groupRepeats(ctx, ep, hits, ev)
	if err != nil || len(hits) == 0 {
		return nil, err
	}
	f := explain.BuildEvidence(ep, ev, hits, explain.Options{Dataset: e.dataset})
	if _, err := e.st.SaveFinding(ctx, &f); err != nil {
		return nil, err
	}
	e.past.seen.note(&f)
	e.past.groups.note(&f)
	return &f, nil
}

// claimable: a "new endpoint" needs a baseline before the episode and a contact made in
// detection (the baseline is assumed clean: it teaches, it isn't judged). Rules that need no
// history fire in either phase.
func (e *evaluation) claimable(h *rules.Hit, hist rules.History) bool {
	if h.Detector != rules.DetectorSecretThenNewEndpoint {
		return true
	}
	return hist != nil && len(h.Evidence) > 0 && e.detection(h.Evidence[len(h.Evidence)-1])
}

// dropBenign saves each hit that is one more of a finding marked benign as its repeat and returns
// the rest.
func (e *evaluation) dropBenign(ctx context.Context, ep *graph.Episode, hits []rules.Hit,
	ev []forensics.Record,
) ([]rules.Hit, error) {
	did := sync.OnceValue(func() *behavior { return behaviorOf(ev) })
	var rest []rules.Hit
	for i := range hits {
		h := &hits[i]
		id, err := e.past.benign.covering(ctx, h.Detector, doc.ActingExe(h.Evidence, ev), h.Severity.Rank(), did)
		if err != nil {
			return nil, err
		}
		if id == 0 {
			rest = append(rest, *h)
			continue
		}
		if len(e.past.on(id).fresh(ep, []rules.Hit{*h}, e.marks)) == 0 {
			continue
		}
		if err := e.saveRepeat(ctx, id, ep, h, e.past.on(id)); err != nil {
			return nil, err
		}
	}
	return rest, nil
}

func (e *evaluation) saveRepeat(ctx context.Context, finding int64, ep *graph.Episode, h *rules.Hit, in *saved) error {
	rp := store.Repeat{Finding: finding, Episode: ep.ID, Detector: h.Detector, Wall: ep.Start, Evidence: h.Evidence}
	if err := e.st.SaveRepeat(ctx, &rp); err != nil {
		return err
	}
	in.noteRepeat(&rp)
	return nil
}

// groupRepeats saves each hit an open group covers as that finding's repeat and returns the rest.
func (e *evaluation) groupRepeats(ctx context.Context, ep *graph.Episode, hits []rules.Hit,
	ev []forensics.Record,
) ([]rules.Hit, error) {
	var own []rules.Hit
	for i := range hits {
		h := &hits[i]
		g, ok := e.past.groups.covering(h.Detector, doc.ActingExe(h.Evidence, ev), ep.Start)
		if !ok {
			own = append(own, *h)
			continue
		}
		if err := e.saveRepeat(ctx, g.finding, ep, h, e.past.seen); err != nil {
			return nil, err
		}
	}
	return own, nil
}

// detectionIDs tells whether a record id lies in a detection segment.
func detectionIDs(segs []store.Segment) func(int64) bool {
	return func(id int64) bool {
		for i := range segs {
			if g := &segs[i]; g.FirstID != 0 && id >= g.FirstID && id <= g.LastID {
				return g.Phase == store.PhaseDetection
			}
		}
		return false
	}
}

// history returns dataset's baseline index, extended with the baseline rows stored since.
func (a *analyzer) history(ctx context.Context, st store.Store, dataset string) (*histState, error) {
	k, cache := keyOf(st, dataset)
	h := a.hist[k]
	if h == nil {
		h = &histState{idx: rules.NewHistoryIndex()}
	}
	baseline := store.PhaseBaseline
	for {
		recs, err := st.Records(ctx, store.Query{Dataset: dataset, Phase: &baseline, AfterID: h.after,
			Limit: historyBatch})
		if err != nil {
			return nil, err
		}
		h.idx.Add(recs)
		if len(recs) > 0 {
			h.after = recs[len(recs)-1].ID
		}
		if len(recs) < historyBatch {
			break
		}
	}
	if cache {
		a.hist[k] = h
	}
	return h, nil
}

// groupKey is what grouping keys on: a detector and the acting exe's dev:ino.
type groupKey struct {
	detector string
	exe      forensics.InodeKey
}

type group struct {
	finding int64
	start   int64
	rank    int // the finding's severity, a model's only
}

// groups are the findings each groupKey's hits repeat, oldest first.
type groups map[groupKey][]group

func (g groups) note(f *doc.Finding) {
	recs := f.TimelineRecords()
	for _, r := range f.Reasons {
		if r.Source != doc.SourceRule {
			continue
		}
		k := groupKey{r.Detector, doc.ActingExe(r.Evidence, recs)}
		if k.exe.IsZero() {
			continue
		}
		if _, ok := g.covering(k.detector, k.exe, f.Episode.Start); !ok {
			g[k] = append(g[k], group{finding: f.ID, start: f.Episode.Start})
		}
	}
}

// covering is the finding exe's hit at start is one more of: the latest that began within groupWindow
// before it, else after it (a run can judge an episode once a later one's finding is saved).
func (g groups) covering(detector string, exe forensics.InodeKey, start int64) (group, bool) {
	var best group
	found := false
	if exe.IsZero() {
		return best, false
	}
	for _, c := range g[groupKey{detector, exe}] {
		if max(start-c.start, c.start-start) >= int64(groupWindow) {
			continue
		}
		before, bestBefore := c.start <= start, best.start <= start
		if !found || before && (!bestBefore || c.start > best.start) || !before && !bestBefore && c.start < best.start {
			best, found = c, true
		}
	}
	return best, found
}

// marks is which records are allowed secret reads (secret) or either that or a denial (useful).
type marks struct{ secret, useful map[int64]bool }

func markRecords(recs []forensics.Record) marks {
	m := marks{secret: map[int64]bool{}, useful: map[int64]bool{}}
	for i := range recs {
		r := &recs[i]
		read := graph.IsSecretRead(r, nil)
		m.secret[r.ID] = read
		m.useful[r.ID] = read || r.Outcome == forensics.OutcomeDenied
	}
	return m
}

// relevant: every rule needs an allowed secret read or a denial in the episode.
func (m marks) relevant(ep *graph.Episode) bool {
	return slices.ContainsFunc(ep.Records, func(id int64) bool { return m.useful[id] })
}

type epRule struct{ episode, detector string }

type idRule struct {
	id       int64
	detector string
}

// saved is what earlier runs already reported: (episode, rule), and every record a rule's reason
// cited. A window that starts inside an episode rebuilds it under another ID, so a hit is also
// stale when a record it rests on (secret reads aside: they carry over into later episodes)
// already backs that rule's reason.
type saved struct {
	episodes map[epRule]bool
	evidence map[idRule]bool
}

func newSaved() *saved {
	return &saved{episodes: map[epRule]bool{}, evidence: map[idRule]bool{}}
}

func (s *saved) noteRepeat(r *store.Repeat) {
	s.episodes[epRule{r.Episode, r.Detector}] = true
	for _, id := range r.Evidence {
		s.evidence[idRule{id, r.Detector}] = true
	}
}

func (s *saved) note(f *doc.Finding) {
	for _, r := range f.Reasons {
		if r.Source != doc.SourceRule {
			continue
		}
		s.episodes[epRule{f.Episode.ID, r.Detector}] = true
		for _, id := range r.Evidence {
			s.evidence[idRule{id, r.Detector}] = true
		}
	}
}

func (s *saved) fresh(ep *graph.Episode, hits []rules.Hit, m marks) []rules.Hit {
	return slices.DeleteFunc(hits, func(h rules.Hit) bool {
		if s.episodes[epRule{ep.ID, h.Detector}] {
			return true
		}
		return slices.ContainsFunc(h.Evidence, func(id int64) bool {
			return !m.secret[id] && s.evidence[idRule{id, h.Detector}]
		})
	})
}

// ignoredExes is the acting exe of every hit behind dataset's findings marked ignore-exe; of one
// only a model raised, the exe it is about (doc.Finding.ModelActor). Keyed by
// dev:ino only: a replaced binary (new inode) at the same path is not ignored.
func ignoredExes(ctx context.Context, st store.Store, dataset string) (map[forensics.InodeKey]bool, error) {
	v := doc.VerdictIgnoreExe
	fs, err := st.Findings(ctx, store.FindingFilter{Verdict: &v})
	if err != nil {
		return nil, err
	}
	out := map[forensics.InodeKey]bool{}
	for _, f := range fs {
		if f.Dataset != dataset {
			continue
		}
		if !slices.Contains(f.Sources, doc.SourceRule) {
			if k := f.ModelActor(); !k.IsZero() {
				out[k] = true
			}
			continue
		}
		recs := f.TimelineRecords()
		for _, r := range f.Reasons {
			if r.Source != doc.SourceRule {
				continue
			}
			if k := doc.ActingExe(r.Evidence, recs); !k.IsZero() {
				out[k] = true
			}
		}
	}
	return out, nil
}

// unignored drops the hits whose acting exe is ignored; the episode's other hits still save.
func unignored(hits []rules.Hit, ev []forensics.Record, ignored map[forensics.InodeKey]bool) []rules.Hit {
	return slices.DeleteFunc(hits, func(h rules.Hit) bool { return ignored[doc.ActingExe(h.Evidence, ev)] })
}
