package collector

import (
	"cmp"
	"math"
	"slices"
	"time"

	"github.com/Virgula0/app-listener/internal/forensics"
)

const (
	// coalesceAge bounds how long a run stays open (and how late its row is written).
	coalesceAge = 5 * time.Second
	// maxRuns bounds open runs; past it every run is flushed.
	maxRuns = 4096
	// The nested probes of one splice(2) (rules' spliceTwins).
	hookDoSplice       = "do_splice"
	hookDunderDoSplice = "__do_splice"
)

// coalescer merges identical records of one process into one row: the first event's Wall/KTime,
// Record.Count and summed Bytes. A process may have many runs open at once (alternating RECV and
// SEND each merge). Writer goroutine only.
//
// Every row's time is a real event's and its events lie within coalesceAge of it, so "A before B"
// still holds whenever some A preceded B. The one sum detectors take over an order is the staging
// rule's secret bytes read before a file's first write: a WRITE closes its process's open READ
// runs, so a re-read after it is never folded into a row stamped before it. Sized and unsized
// events never merge (a sum is exact or absent). Lineage closes every run of its pid, so a reused
// pid (guard records carry no start time) never merges into the previous process.
type coalescer struct {
	maxAge time.Duration
	runs   map[uint32]map[forensics.Record]*pending
	open   int
	seq    uint64
	mirror *mirror
}

type pending struct {
	rec    forensics.Record
	n      uint32
	opened time.Time
	seq    uint64
	// spans and unmirrorable are a guard run's, for mirror.mirrored.
	spans        spanSet
	unmirrorable bool
}

func newCoalescer(maxAge time.Duration) *coalescer {
	return &coalescer{maxAge: maxAge, runs: map[uint32]map[forensics.Record]*pending{}, mirror: newMirror()}
}

// identity is what two records must share to merge: everything but time, count and size (only
// whether a size is known).
func identity(r *forensics.Record) forensics.Record {
	k := *r
	k.ID, k.Wall, k.KTime, k.Count = 0, 0, 0, 0
	k.Bytes = min(max(k.Bytes, 0), 1)
	return k
}

func (c *coalescer) add(r *forensics.Record, now time.Time, out func(*forensics.Record)) {
	c.mirror.note(r)
	pid := r.Proc.PID
	switch {
	case r.Kind == forensics.KindLineage:
		c.closeIf(pid, out, func(*pending) bool { return true })
		out(r)
		return
	case r.Hook == hookDoSplice || r.Hook == hookDunderDoSplice:
		// One splice(2) reports both; rules pair them by equal size, which two runs that expire
		// on different ticks would break (the read counted twice).
		out(r)
		return
	case r.Op == "WRITE":
		c.closeIf(pid, out, func(p *pending) bool { return p.rec.Op == "READ" })
	}
	id := identity(r)
	n := max(r.Count, 1)
	runs := c.runs[pid]
	if p := runs[id]; p != nil {
		if p.n <= math.MaxUint32-n && p.rec.Bytes <= math.MaxInt64-max(r.Bytes, 0) {
			p.n += n
			p.rec.Bytes += r.Bytes
			c.mirror.track(p, r.Wall)
			return
		}
		c.emit(p, out)
		delete(runs, id)
		c.open--
	}
	if c.open >= maxRuns {
		c.flushAll(out)
	}
	if runs = c.runs[pid]; runs == nil {
		runs = map[forensics.Record]*pending{}
		c.runs[pid] = runs
	}
	c.seq++
	p := &pending{rec: *r, n: n, opened: now, seq: c.seq}
	c.mirror.track(p, r.Wall)
	runs[id] = p
	c.open++
}

// emit writes p's row, unless it is the guard's copy of what the monitor recorded: a guard run is
// emitted only once it closes, by when the monitor's records of the same calls have arrived.
func (c *coalescer) emit(p *pending, out func(*forensics.Record)) {
	if c.mirror.mirrored(p) {
		c.mirror.dropped += int64(p.n)
		return
	}
	if p.n > 1 {
		p.rec.Count = p.n
	}
	out(&p.rec)
}

// closeIf emits pid's runs that match, oldest first.
func (c *coalescer) closeIf(pid uint32, out func(*forensics.Record), match func(*pending) bool) {
	runs := c.runs[pid]
	var done []*pending
	for id, p := range runs {
		if match(p) {
			done = append(done, p)
			delete(runs, id)
		}
	}
	if len(runs) == 0 {
		delete(c.runs, pid)
	}
	c.emitSorted(done, out)
}

func (c *coalescer) emitSorted(done []*pending, out func(*forensics.Record)) {
	c.open -= len(done)
	slices.SortFunc(done, func(a, b *pending) int { return cmp.Compare(a.seq, b.seq) })
	for _, p := range done {
		c.emit(p, out)
	}
}

// expire flushes the runs opened at least maxAge before now, oldest first.
func (c *coalescer) expire(now time.Time, out func(*forensics.Record)) {
	c.flushIf(out, func(p *pending) bool { return now.Sub(p.opened) >= c.maxAge })
	c.mirror.prune(now.UnixNano())
}

// flushAll empties the coalescer: before a rotation, so no row lands in the wrong segment.
func (c *coalescer) flushAll(out func(*forensics.Record)) {
	c.flushIf(out, func(*pending) bool { return true })
}

func (c *coalescer) flushIf(out func(*forensics.Record), due func(*pending) bool) {
	var done []*pending
	for pid, runs := range c.runs {
		for id, p := range runs {
			if due(p) {
				done = append(done, p)
				delete(runs, id)
			}
		}
		if len(runs) == 0 {
			delete(c.runs, pid)
		}
	}
	c.emitSorted(done, out)
}
