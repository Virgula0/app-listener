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
	coalesceAge = time.Second
	// maxRuns bounds open runs; past it every run is flushed.
	maxRuns = 4096
)

// coalescer merges identical consecutive records of one process and engine into one row: the
// first event's Wall/KTime, Record.Count and summed Bytes. Writer goroutine only.
//
// Detectors depend on per-process order, so a different record of the same process and engine
// closes its run (a re-read after a staging write is never stamped before the write). Each engine
// keeps its own run: arrival order across ring buffers means nothing. Sized and unsized events
// never merge (a sum is exact or absent). Lineage closes every run of its pid, so a reused pid
// (guard records carry no start time) never merges into the previous process.
type coalescer struct {
	maxAge time.Duration
	runs   map[uint32][]*pending
	open   int
	seq    uint64
}

type pending struct {
	rec    forensics.Record
	ident  forensics.Record
	n      uint32
	opened time.Time
	seq    uint64
}

func newCoalescer(maxAge time.Duration) *coalescer {
	return &coalescer{maxAge: maxAge, runs: map[uint32][]*pending{}}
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
	if r.Kind == forensics.KindLineage {
		c.closePID(r.Proc.PID, out)
		out(r)
		return
	}
	id := identity(r)
	n := max(r.Count, 1)
	pid := r.Proc.PID
	for i, p := range c.runs[pid] {
		if p.rec.Proc != r.Proc || p.rec.Kind != r.Kind {
			continue
		}
		if p.ident == id && p.n <= math.MaxUint32-n && p.rec.Bytes <= math.MaxInt64-max(r.Bytes, 0) {
			p.n += n
			p.rec.Bytes += r.Bytes
			return
		}
		c.emit(p, out)
		c.remove(pid, i)
		break
	}
	if c.open >= maxRuns {
		c.flushAll(out)
	}
	c.seq++
	c.runs[pid] = append(c.runs[pid], &pending{rec: *r, ident: id, n: n, opened: now, seq: c.seq})
	c.open++
}

func (c *coalescer) emit(p *pending, out func(*forensics.Record)) {
	if p.n > 1 {
		p.rec.Count = p.n
	}
	out(&p.rec)
}

func (c *coalescer) remove(pid uint32, i int) {
	runs := slices.Delete(c.runs[pid], i, i+1)
	if len(runs) == 0 {
		delete(c.runs, pid)
	} else {
		c.runs[pid] = runs
	}
	c.open--
}

func (c *coalescer) closePID(pid uint32, out func(*forensics.Record)) {
	runs := c.runs[pid]
	delete(c.runs, pid)
	c.open -= len(runs)
	for _, p := range runs {
		c.emit(p, out)
	}
}

// expire flushes the runs opened at least maxAge before now, oldest first.
func (c *coalescer) expire(now time.Time, out func(*forensics.Record)) {
	c.flushIf(out, func(p *pending) bool { return now.Sub(p.opened) >= c.maxAge })
}

// flushAll empties the coalescer: before a rotation, so no row lands in the wrong segment.
func (c *coalescer) flushAll(out func(*forensics.Record)) {
	c.flushIf(out, func(*pending) bool { return true })
}

func (c *coalescer) flushIf(out func(*forensics.Record), due func(*pending) bool) {
	var done []*pending
	for pid, runs := range c.runs {
		kept := runs[:0]
		for _, p := range runs {
			if due(p) {
				done = append(done, p)
			} else {
				kept = append(kept, p)
			}
		}
		if len(kept) == 0 {
			delete(c.runs, pid)
		} else {
			c.runs[pid] = kept
		}
	}
	c.open -= len(done)
	slices.SortFunc(done, func(a, b *pending) int { return cmp.Compare(a.seq, b.seq) })
	for _, p := range done {
		c.emit(p, out)
	}
}
