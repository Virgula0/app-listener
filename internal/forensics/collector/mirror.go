package collector

import (
	"time"

	"github.com/Virgula0/app-listener/internal/forensics"
)

const (
	// mirrorSlack is how far apart two ring buffers stamp one call.
	mirrorSlack = int64(10 * time.Millisecond)
	// mirrorGap ends a span: a pause this long in the monitor's records of one key.
	mirrorGap  = int64(time.Second)
	mirrorKeep = int64(4 * coalesceAge)
	mirrorMax  = 1 << 16
)

// mirror tells an allowed guard record from the file monitor's record of the same call (the guard
// tap and the monitor both see every resource access): same process, op and path, while the
// monitor recorded that op continuously. Only plain allowed accesses are mirrored: a denial, gate
// or suspect mark is the guard's own and always kept, and so is anything the monitor didn't see
// (a missing probe, a dropped event).
type mirror struct {
	spans map[mirrorKey]*span
	// dropped counts guard events left out as mirrored.
	dropped int64
}

type mirrorKey struct {
	pid      uint32
	op, path string
}

type span struct{ from, to int64 }

func newMirror() *mirror { return &mirror{spans: map[mirrorKey]*span{}} }

func (m *mirror) note(r *forensics.Record) {
	if r.Kind != forensics.KindFile || r.Outcome != forensics.OutcomeAllowed || r.Path == "" {
		return
	}
	k := mirrorKey{r.Proc.PID, r.Op, r.Path}
	s := m.spans[k]
	switch {
	case s == nil:
		if len(m.spans) >= mirrorMax {
			clear(m.spans)
		}
		m.spans[k] = &span{r.Wall, r.Wall}
	case r.Wall-s.to > mirrorGap || r.Wall < s.from-mirrorGap:
		*s = span{r.Wall, r.Wall}
	default:
		s.from, s.to = min(s.from, r.Wall), max(s.to, r.Wall)
	}
}

// mirrored reports a guard run whose first event the monitor recorded too.
func (m *mirror) mirrored(r *forensics.Record) bool {
	if r.Kind != forensics.KindGuard || r.Outcome != forensics.OutcomeAllowed || r.Reason != "" || r.Path == "" {
		return false
	}
	s := m.spans[mirrorKey{r.Proc.PID, r.Op, r.Path}]
	return s != nil && r.Wall >= s.from-mirrorSlack && r.Wall <= s.to+mirrorSlack
}

// prune forgets spans that ended long before now (wall ns).
func (m *mirror) prune(now int64) {
	for k, s := range m.spans {
		if now-s.to > mirrorKeep {
			delete(m.spans, k)
		}
	}
}
