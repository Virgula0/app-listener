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
	// historySpan bounds the first (cold) history load; later runs extend the cached index.
	historySpan = 30 * 24 * time.Hour
)

// analyzer serializes runs (dedup is check-then-save) and caches each dataset's history index.
type analyzer struct {
	mu   sync.Mutex
	hist map[histKey]*histState
}

type histKey struct {
	st      store.Store
	dataset string
}

type histState struct {
	idx *rules.HistoryIndex
	// to is the wall up to which every stored record has been added to idx.
	to int64
}

var shared = analyzer{hist: map[histKey]*histState{}}

// Run evaluates the deterministic rules over dataset's records in [from, to] (wall ns) and saves
// and returns only findings not saved before: safe on every tick and again at seal.
func Run(ctx context.Context, st store.Store, dataset string, from, to int64) ([]*doc.Finding, error) {
	a := &shared
	a.mu.Lock()
	defer a.mu.Unlock()
	loadFrom := from - int64(lookback)
	recs, err := st.Records(ctx, store.Query{Dataset: dataset, From: loadFrom, To: to})
	if err != nil {
		return nil, err
	}
	h, err := a.history(ctx, st, dataset, loadFrom)
	if err != nil {
		return nil, err
	}
	h.idx.Add(recs)
	h.to = max(h.to, to)
	if len(recs) == 0 {
		return nil, nil
	}
	seen, err := loadSaved(ctx, st, dataset, loadFrom-2*int64(episode.DefaultMaxWindow))
	if err != nil {
		return nil, err
	}
	ignored, err := ignoredExes(ctx, st, dataset)
	if err != nil {
		return nil, err
	}
	resolved := graph.ResolveProcs(recs)
	marks := markRecords(resolved)
	var out []*doc.Finding
	eps := episode.Build(resolved, episode.Options{})
	for i := range eps {
		ep := &eps[i]
		if !marks.relevant(ep) {
			continue
		}
		hits := rules.Evaluate(ep, resolved, rules.Options{History: h.idx.Before(ep.Start)})
		hits = seen.fresh(ep, hits, marks)
		if len(ignored) > 0 && len(hits) > 0 {
			hits = unignored(hits, graph.Select(ep, resolved), ignored)
		}
		if len(hits) == 0 {
			continue
		}
		f := explain.Build(ep, resolved, hits, explain.Options{Dataset: dataset})
		if _, err := st.SaveFinding(ctx, &f); err != nil {
			return out, err
		}
		seen.note(&f)
		out = append(out, &f)
	}
	return out, nil
}

// history returns dataset's index, extended with the stored records before loadFrom it lacks. A
// record stored more than one lookback after its wall time may be missed by later runs' history.
func (a *analyzer) history(ctx context.Context, st store.Store, dataset string, loadFrom int64) (*histState, error) {
	k := histKey{dataset: dataset}
	cache := reflect.TypeOf(st).Comparable()
	if cache {
		k.st = st
	}
	h := a.hist[k]
	if h == nil {
		h = &histState{idx: rules.NewHistoryIndex(), to: loadFrom - int64(historySpan)}
	}
	if h.to < loadFrom-1 {
		recs, err := st.Records(ctx, store.Query{Dataset: dataset, From: h.to + 1, To: loadFrom - 1})
		if err != nil {
			return nil, err
		}
		h.idx.Add(recs)
		h.to = loadFrom - 1
	}
	if cache {
		a.hist[k] = h
	}
	return h, nil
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

func loadSaved(ctx context.Context, st store.Store, dataset string, since int64) (*saved, error) {
	fs, err := st.Findings(ctx, store.FindingFilter{Since: time.Unix(0, since), Source: doc.SourceRule})
	if err != nil {
		return nil, err
	}
	s := &saved{episodes: map[epRule]bool{}, evidence: map[idRule]bool{}}
	for _, f := range fs {
		if f.Dataset == dataset {
			s.note(f)
		}
	}
	return s, nil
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

// ignoredExes is the acting exe of every hit behind dataset's findings marked ignore-exe. Keyed by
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
		recs := make([]forensics.Record, len(f.Timeline))
		for i := range f.Timeline {
			recs[i] = f.Timeline[i].Record
		}
		for _, r := range f.Reasons {
			if k := actingExe(r.Evidence, recs); !k.IsZero() {
				out[k] = true
			}
		}
	}
	return out, nil
}

// unignored drops the hits whose acting exe is ignored; the episode's other hits still save.
func unignored(hits []rules.Hit, ev []forensics.Record, ignored map[forensics.InodeKey]bool) []rules.Hit {
	return slices.DeleteFunc(hits, func(h rules.Hit) bool { return ignored[actingExe(h.Evidence, ev)] })
}

// actingExe is the exe of the process behind evidence's last record (the actor explain's lineage
// ends at): the record's own exe, else one another record of that process names. Zero if none.
func actingExe(evidence []int64, recs []forensics.Record) forensics.InodeKey {
	if len(evidence) == 0 {
		return forensics.InodeKey{}
	}
	last := evidence[len(evidence)-1]
	i := slices.IndexFunc(recs, func(r forensics.Record) bool { return r.ID == last })
	if i < 0 {
		return forensics.InodeKey{}
	}
	if !recs[i].Exe.IsZero() {
		return recs[i].Exe
	}
	p := recs[i].Proc
	if j := slices.IndexFunc(recs, func(r forensics.Record) bool { return r.Proc == p && !r.Exe.IsZero() }); j >= 0 {
		return recs[j].Exe
	}
	return forensics.InodeKey{}
}
