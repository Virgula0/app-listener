package collector

import (
	"time"

	"github.com/Virgula0/app-listener/internal/forensics"
)

const (
	// mirrorSlack is how far apart the two engines stamp one call: the guard at its start, the
	// monitor at its return.
	mirrorSlack = int64(10 * time.Millisecond)
	// mirrorGap ends a span: a pause this long in one key's records.
	mirrorGap  = int64(time.Second)
	mirrorKeep = int64(4 * coalesceAge)
	mirrorMax  = 1 << 16
	// maxSpans bounds the spans kept per monitor key and per guard run (a run past it is kept).
	maxSpans = 16
)

// mirror tells an allowed guard record from the file monitor's record of the same call (the guard
// tap and the monitor both see every resource access): same process, op and path, while the
// monitor recorded that op continuously. Only plain allowed accesses are mirrored: a denial, gate
// or suspect mark is the guard's own and always kept, and so is anything the monitor didn't see
// (a missing probe, a dropped event). A guard run is dropped only when every span of its events
// lies inside one of the monitor's spans: a run over a monitor pause is kept whole.
type mirror struct {
	spans map[mirrorKey][]span
	// dropped counts guard events left out as mirrored.
	dropped int64
}

type mirrorKey struct {
	pid      uint32
	op, path string
}

type span struct{ from, to int64 }

// spanSet is a key's spans: each a run of records with no pause of mirrorGap or more.
type spanSet []span

// add puts wall into the span it continues, else a new one; false when that would pass maxSpans.
func (ss *spanSet) add(wall int64) bool {
	for i := range *ss {
		s := &(*ss)[i]
		if wall <= s.to+mirrorGap && wall >= s.from-mirrorGap {
			s.from, s.to = min(s.from, wall), max(s.to, wall)
			return true
		}
	}
	if len(*ss) >= maxSpans {
		return false
	}
	*ss = append(*ss, span{wall, wall})
	return true
}

func (ss spanSet) covers(g span) bool {
	for _, s := range ss {
		if g.from >= s.from-mirrorSlack && g.to <= s.to+mirrorSlack {
			return true
		}
	}
	return false
}

func newMirror() *mirror { return &mirror{spans: map[mirrorKey][]span{}} }

func (m *mirror) note(r *forensics.Record) {
	if r.Kind != forensics.KindFile || r.Outcome != forensics.OutcomeAllowed || r.Path == "" {
		return
	}
	k := mirrorKey{r.Proc.PID, r.Op, r.Path}
	ss, ok := m.spans[k]
	if !ok && len(m.spans) >= mirrorMax {
		clear(m.spans)
	}
	set := spanSet(ss)
	if !set.add(r.Wall) {
		// The oldest span is the first to be pruned anyway.
		set = append(set[1:], span{r.Wall, r.Wall})
	}
	m.spans[k] = set
}

func candidate(r *forensics.Record) bool {
	return r.Kind == forensics.KindGuard && r.Outcome == forensics.OutcomeAllowed && r.Reason == "" && r.Path != ""
}

// track adds a guard record merged into p to p's spans; a run with too many is never mirrored.
func (m *mirror) track(p *pending, wall int64) {
	if candidate(&p.rec) && !p.unmirrorable && !p.spans.add(wall) {
		p.unmirrorable = true
	}
}

// mirrored reports a guard run whose every event the monitor recorded too.
func (m *mirror) mirrored(p *pending) bool {
	if !candidate(&p.rec) || p.unmirrorable {
		return false
	}
	ss := spanSet(m.spans[mirrorKey{p.rec.Proc.PID, p.rec.Op, p.rec.Path}])
	for _, g := range p.spans {
		if !ss.covers(g) {
			return false
		}
	}
	return len(p.spans) > 0
}

// prune forgets spans that ended long before now (wall ns).
func (m *mirror) prune(now int64) {
	for k, ss := range m.spans {
		kept := ss[:0]
		for _, s := range ss {
			if now-s.to <= mirrorKeep {
				kept = append(kept, s)
			}
		}
		if len(kept) == 0 {
			delete(m.spans, k)
		} else {
			m.spans[k] = kept
		}
	}
}
