package model

import (
	"math"
	"slices"
	"time"

	"github.com/Virgula0/app-listener/internal/forensics"
	"github.com/Virgula0/app-listener/internal/forensics/episode"
	"github.com/Virgula0/app-listener/internal/forensics/features"
	"github.com/Virgula0/app-listener/internal/forensics/graph"
	"github.com/Virgula0/app-listener/internal/forensics/rules"
)

const (
	// settle is how long after an episode closed a record of it may still be stored: the
	// collector coalesces, and holds guard copies.
	settle = int64(15 * time.Second)
	// warmSteps before the first one tell a resumed Live which records earlier episodes had.
	warmSteps = 2
)

// LiveEpisode is one episode ready to be scored.
type LiveEpisode struct {
	Episode graph.Episode
	// Records are its own (graph.Selector); Around its step's, resolved: the forks that led to it
	// may precede it.
	Records, Around []forensics.Record
	Sample          Sample

	in   features.Input
	hash *Hasher
}

// Live cuts records into episodes while they are collected. It uses Stream's steps, so a model
// scores the episodes its threshold was calibrated on, and hands each one out as soon as no later
// record can change it. Not safe for concurrent use.
type Live struct {
	hash  *Hasher
	hist  *rules.HistoryIndex
	since int64

	next   int64 // the oldest step that may still give an episode
	warm   int64 // steps before it were handed out before a restart
	latest int64
	buf    []forensics.Record

	// seen are the own records of the episodes decided so far. It also keeps a rebuilt step from
	// handing one out again: none of its records are new.
	seen map[int64]bool
}

// NewLive hands out the episodes that start at since (wall ns) or later, judged against hist.
func NewLive(h *Hasher, hist *rules.HistoryIndex, since int64) *Live {
	return &Live{hash: h, hist: hist, since: since, next: since, warm: since, latest: since,
		seen: map[int64]bool{}}
}

// Resume continues at next, an earlier Live's Next with the same since. Call it before Add.
func (l *Live) Resume(next int64) {
	l.warm, l.latest = next, next
	l.next = max(l.since, next-warmSteps*step)
}

// Next is where Resume continues without missing an episode.
func (l *Live) Next() int64 { return max(l.next, l.warm) }

// Oldest is the wall time of the first record it needs.
func (l *Live) Oldest() int64 { return l.next - span }

// Add takes records in store order.
func (l *Live) Add(recs []forensics.Record) {
	for i := range recs {
		if w := recs[i].Wall; w >= l.Oldest() {
			l.latest = max(l.latest, w)
			l.buf = append(l.buf, recs[i])
		}
	}
}

// Ready returns the episodes final as of now, each once; last also those still open (nothing
// more will be added). exeCtx may be nil.
func (l *Live) Ready(exeCtx features.ExeContext, now int64, last bool) []LiveEpisode {
	var out []LiveEpisode
	// Own records of episodes not final yet: one a later step cut from them must wait, or it would
	// be taken for new where Stream sees an overlap.
	waiting := map[int64]bool{}
	for at := l.next; at <= min(l.latest, now); at += step { // now: a record stamped in the far future
		out = append(out, l.step(exeCtx, at, now, last, waiting)...)
	}
	for l.next+step+span+settle <= now {
		l.next += step
	}
	l.trim()
	return out
}

func (l *Live) step(exeCtx features.ExeContext, at, now int64, last bool, waiting map[int64]bool) []LiveEpisode {
	win := window(l.buf, Ref{Step: at, Newest: math.MaxInt64})
	eps := episode.Build(win.resolved, episode.Options{})
	var b *Builder
	var out []LiveEpisode
	for i := range eps {
		ep := &eps[i]
		if ep.Start >= at+step {
			continue
		}
		own := win.own(ep)
		if !last && !final(ep, now) || slices.ContainsFunc(own, func(id int64) bool { return waiting[id] }) {
			for _, id := range own {
				waiting[id] = true
			}
			continue
		}
		if !fresh(own, l.seen) {
			continue
		}
		for _, id := range own {
			l.seen[id] = true
		}
		if at < l.warm || ep.Start < l.since {
			continue
		}
		if b == nil {
			b = NewBuilder(win.resolved, l.hist, exeCtx)
		}
		in := b.Input(ep)
		out = append(out, LiveEpisode{Episode: *ep, Records: in.Records, Around: win.resolved,
			Sample: SampleOf(&in, l.hash), in: in, hash: l.hash})
	}
	return out
}

// final: no record stored after now changes ep.
func final(ep *graph.Episode, now int64) bool {
	end := ep.Start + int64(episode.DefaultMaxWindow)
	switch {
	case ep.Closed != "":
		end = ep.End
	case ep.Trigger != 0:
		end = min(end, ep.Trigger+int64(episode.TriggerGrace))
	}
	return end+settle <= now
}

// trim forgets what no later step reads.
func (l *Live) trim() {
	l.buf = slices.DeleteFunc(l.buf, func(r forensics.Record) bool {
		if r.Wall >= l.Oldest() {
			return false
		}
		delete(l.seen, r.ID)
		return true
	})
}
