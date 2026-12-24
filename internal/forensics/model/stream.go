package model

import (
	"context"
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
	// step is how much time Stream turns into samples at once; span is the records kept on both
	// sides of it, one longest episode. The live analysis rebuilds episodes from one span back too:
	// with more context here, a long-lived shell's commands would join its tree and train the
	// models on episodes the scorer never sees.
	step = int64(episode.DefaultMaxWindow)
	span = int64(episode.DefaultMaxWindow)
	// disorder is how far behind the newest record a later one may still be stamped.
	disorder = int64(time.Minute)
)

// Ref locates a streamed episode again (Rebuild): its step's start, its opening record's id and the
// newest id its step was built from. Records stored later may be stamped into the same window.
type Ref struct{ Step, Opening, Newest int64 }

// Window is the wall time of the records r's step was built from.
func (r Ref) Window() (from, to int64) { return r.Step - span, r.Step + step + span - 1 }

// Stream turns a snapshot's records, in store order, into its episodes' samples, holding only a
// few steps of records. Each episode is judged against the records before it.
type Stream struct {
	// Late counts records stamped too far behind their neighbors to be in any sample (the clock was
	// set back); they still count as history.
	Late int
	// Observe, when set, sees each emitted episode's input before its sample is sent. It may keep
	// nothing of in: the history behind it goes on growing.
	Observe func(in *features.Input) error

	hash    *Hasher
	exeCtx  features.ExeContext
	emit    func(Ref, *Sample) error
	exclude map[string]bool // id -> found
	hist    *rules.HistoryIndex

	started       bool
	next          int64 // the next step's start
	latest        int64
	buf           []forensics.Record
	unindexed     []forensics.Record // not in hist yet
	seen, dropped map[int64]bool     // own records of emitted or excluded episodes; of excluded ones
}

// NewStream calls emit for every episode but the excluded ones, whose records also stay out of the
// history later episodes are judged against. exeCtx may be nil, and so may emit: then only the
// history is built.
func NewStream(h *Hasher, exeCtx features.ExeContext, exclude []string, emit func(Ref, *Sample) error) *Stream {
	s := &Stream{hash: h, exeCtx: exeCtx, emit: emit, exclude: map[string]bool{}, hist: rules.NewHistoryIndex(),
		seen: map[int64]bool{}, dropped: map[int64]bool{}}
	for _, id := range exclude {
		s.exclude[id] = false
	}
	return s
}

// NewHistory builds only the history a model's episodes were judged against: every record but those
// of the excluded episodes.
func NewHistory(exclude []string) *Stream { return NewStream(nil, nil, exclude, nil) }

// Index is the history of the records so far; complete after Flush.
func (s *Stream) Index() *rules.HistoryIndex { return s.hist }

// Unmatched are the excluded ids no episode had.
func (s *Stream) Unmatched() []string {
	var out []string
	for id, found := range s.exclude {
		if !found {
			out = append(out, id)
		}
	}
	slices.Sort(out)
	return out
}

func (s *Stream) Add(ctx context.Context, recs []forensics.Record) error {
	for i := range recs {
		if !s.started {
			s.started, s.next, s.latest = true, recs[i].Wall, recs[i].Wall
		}
		s.latest = max(s.latest, recs[i].Wall)
		if recs[i].Wall < s.next-span {
			s.Late++
		}
	}
	s.buf, s.unindexed = append(s.buf, recs...), append(s.unindexed, recs...)
	for s.next+step+span+disorder <= s.latest {
		if err := s.advance(ctx); err != nil {
			return err
		}
	}
	return nil
}

// Flush emits what is left after the last Add.
func (s *Stream) Flush(ctx context.Context) error {
	for s.started && s.next <= s.latest {
		if err := s.advance(ctx); err != nil {
			return err
		}
	}
	return nil
}

func (s *Stream) advance(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	at := s.next
	s.next += step
	idle, soonest := true, s.latest
	for i := range s.buf {
		if w := s.buf[i].Wall; w >= at {
			idle, soonest = idle && w >= s.next, min(soonest, w)
		}
	}
	if idle {
		s.next = at + (soonest-at)/step*step // on the same grid: ids don't depend on batching
		s.next = max(s.next, at+step)
		s.trim()
		return nil
	}
	if err := s.build(at); err != nil {
		return err
	}
	s.trim()
	return nil
}

// build emits the episodes of the step starting at at.
func (s *Stream) build(at int64) error {
	if s.emit == nil && len(s.exclude) == 0 {
		s.index(at + step)
		return nil
	}
	win := window(s.buf, Ref{Step: at, Newest: math.MaxInt64})
	eps := episode.Build(win.resolved, episode.Options{})
	var todo []*graph.Episode
	for i := range eps {
		ep := &eps[i]
		own := win.own(ep)
		if ep.Start >= at+step || !fresh(own, s.seen) {
			continue
		}
		_, excluded := s.exclude[ep.ID]
		for _, id := range own {
			s.seen[id] = true
			if excluded {
				s.dropped[id] = true
			}
		}
		if excluded {
			s.exclude[ep.ID] = true
			continue
		}
		todo = append(todo, ep)
	}
	s.index(at + step)
	if s.emit == nil {
		return nil
	}
	return s.send(&win, at, todo)
}

func (s *Stream) send(win *stepWindow, at int64, todo []*graph.Episode) error {
	b := NewBuilder(win.resolved, s.hist, s.exeCtx)
	for _, ep := range todo {
		in := b.Input(ep)
		if s.Observe != nil {
			if err := s.Observe(&in); err != nil {
				return err
			}
		}
		smp := SampleOf(&in, s.hash)
		if err := s.emit(Ref{Step: at, Opening: episode.Opening(ep), Newest: win.newest}, &smp); err != nil {
			return err
		}
	}
	return nil
}

// fresh: most of an episode's own records are in no earlier one (seen). A tree older than the
// window is cut at other points than the step before cut it, so an episode at the seam may overlap
// one already emitted.
func fresh(own []int64, seen map[int64]bool) bool {
	old := 0
	for _, id := range own {
		if seen[id] {
			old++
		}
	}
	return 2*old < len(own)
}

// index adds the records before wall t to the history, excluded episodes' left out.
func (s *Stream) index(t int64) {
	var now, later []forensics.Record
	for i := range s.unindexed {
		r := &s.unindexed[i]
		switch {
		case r.Wall >= t:
			later = append(later, *r)
		case !s.dropped[r.ID]:
			now = append(now, *r)
		}
	}
	s.hist.Add(now)
	s.unindexed = later
}

// trim forgets the records no later step reads.
func (s *Stream) trim() {
	s.buf = slices.DeleteFunc(s.buf, func(r forensics.Record) bool {
		if r.Wall >= s.next-span {
			return false
		}
		delete(s.seen, r.ID)
		return true
	})
}

type stepWindow struct {
	resolved []forensics.Record
	wall     map[int64]int64
	newest   int64
}

// own are ep's records without the earlier reads it carries.
func (w *stepWindow) own(ep *graph.Episode) []int64 {
	out := make([]int64, 0, len(ep.Records))
	for _, id := range ep.Records {
		if w.wall[id] >= ep.Start {
			out = append(out, id)
		}
	}
	return out
}

func window(recs []forensics.Record, ref Ref) stepWindow {
	from, to := ref.Window()
	w := stepWindow{wall: map[int64]int64{}}
	var in []forensics.Record
	for i := range recs {
		if r := &recs[i]; r.Wall >= from && r.Wall <= to && r.ID <= ref.Newest {
			in = append(in, *r)
			w.newest = max(w.newest, r.ID)
			w.wall[r.ID] = r.Wall
		}
	}
	w.resolved = graph.ResolveProcs(in)
	return w
}

// Rebuilt is a streamed episode found again, for display: its sample's vector is not judged
// against a baseline.
type Rebuilt struct {
	Episode graph.Episode
	Records []forensics.Record
	// Around are its step's records: the forks that led to the episode may precede it.
	Around []forensics.Record
	Sample Sample
}

// Rebuild finds ref's episode in recs, which must hold its Window's records in store order.
func Rebuild(recs []forensics.Record, ref Ref, exeCtx features.ExeContext, h *Hasher) (Rebuilt, bool) {
	win := window(recs, ref)
	eps := episode.Build(win.resolved, episode.Options{})
	for i := range eps {
		if episode.Opening(&eps[i]) == ref.Opening {
			b := NewBuilder(win.resolved, nil, exeCtx)
			in := b.Input(&eps[i])
			return Rebuilt{Episode: eps[i], Records: in.Records, Around: win.resolved,
				Sample: SampleOf(&in, h)}, true
		}
	}
	return Rebuilt{}, false
}
