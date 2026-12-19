package collector

import (
	"slices"
	"time"

	"github.com/Virgula0/app-listener/internal/forensics"
)

const (
	// earlyKeep is how long a record whose process has no lineage yet waits for its FORK or EXEC
	// (ring buffers deliver out of order).
	earlyKeep = int64(5 * time.Second)
	// maxHeldProcs bounds held processes; past it every held record is written.
	maxHeldProcs = 1 << 16
)

// lineageFilter leaves out the lineage of process trees that never did anything recorded (a shell
// loop spawning awk and sleep): a process's FORK/EXEC/EXIT are held until it exits, and dropped
// with it when neither it nor any descendant produced another record. A record emits the held
// lineage of its process and every ancestor first, so episodes keep whole trees. A process that
// touched a resource or was denied keeps its children from birth: an exec after a secret read
// closes an episode even when the child does nothing recorded. Writer goroutine only.
type lineageFilter struct {
	procs map[forensics.ProcKey]*lproc
	// byPID is each pid's newest process, for records without a start time (the guard's).
	byPID map[uint32]forensics.ProcKey
	early map[uint32]early
	// dropped counts lineage records left out.
	dropped int64
}

type lproc struct {
	key forensics.ProcKey
	// exe is the process's kernel-reported exe (its FORK or latest EXEC record).
	exe     forensics.InodeKey
	parent  *lproc
	held    []forensics.Record
	kept    bool
	tainted bool
	exited  bool
	live    int // children still tracked
}

type early struct {
	wall    int64
	tainted bool
}

func newLineageFilter() *lineageFilter {
	return &lineageFilter{procs: map[forensics.ProcKey]*lproc{}, byPID: map[uint32]forensics.ProcKey{},
		early: map[uint32]early{}}
}

func taints(r *forensics.Record) bool {
	return r.Resource != "" || r.Outcome == forensics.OutcomeDenied
}

func (f *lineageFilter) add(r *forensics.Record, out func(*forensics.Record)) {
	if r.Kind != forensics.KindLineage {
		if p := f.lookup(r.Proc); p != nil {
			if r.Exe.IsZero() {
				r.Exe = p.exe // process-gate denials carry no exe
			}
			p.tainted = p.tainted || taints(r)
			f.keep(p, out)
		} else {
			e := f.early[r.Proc.PID]
			f.early[r.Proc.PID] = early{wall: r.Wall, tainted: e.tainted || taints(r)}
		}
		out(r)
		return
	}
	p := f.lookup(r.Proc)
	if p == nil || r.Op == "FORK" {
		var seen bool
		if p, seen = f.track(r); seen {
			f.keep(p, out) // its record went out before its lineage arrived
		}
	}
	if !r.Exe.IsZero() && r.Op != "EXIT" {
		p.exe = r.Exe
	}
	if p.kept {
		out(r)
	} else {
		p.held = append(p.held, *r)
	}
	if r.Op == "EXIT" {
		p.exited = true
		f.release(p)
	}
	if len(f.procs) > maxHeldProcs {
		f.keepAll(out)
	}
}

func (f *lineageFilter) lookup(k forensics.ProcKey) *lproc {
	if k.StartTime == 0 {
		var ok bool
		if k, ok = f.byPID[k.PID]; !ok {
			return nil
		}
	}
	return f.procs[k]
}

// track starts following r's process (a FORK, or the first lineage seen of an older process);
// seen reports a record of it that arrived first. A tainted parent's child is kept from birth.
func (f *lineageFilter) track(r *forensics.Record) (p *lproc, seen bool) {
	p = &lproc{key: r.Proc}
	if r.Parent.PID != 0 {
		p.parent = f.lookup(r.Parent)
	}
	if p.parent != nil {
		p.parent.live++
		p.kept, p.tainted = p.parent.tainted, p.parent.tainted
	}
	var e early
	if e, seen = f.early[r.Proc.PID]; seen {
		delete(f.early, r.Proc.PID)
		p.tainted = p.tainted || e.tainted
	}
	f.procs[r.Proc] = p
	f.byPID[r.Proc.PID] = r.Proc
	return p, seen
}

// keep emits the held lineage of p and its ancestors, oldest ancestor first.
func (f *lineageFilter) keep(p *lproc, out func(*forensics.Record)) {
	var chain []*lproc
	for q := p; q != nil && !q.kept; q = q.parent {
		chain = append(chain, q)
	}
	for _, q := range slices.Backward(chain) {
		q.kept = true
		for j := range q.held {
			out(&q.held[j])
		}
		q.held = nil
	}
}

// release forgets an exited process once it has no tracked children, dropping its held lineage
// when nothing kept it, then tries its parent.
func (f *lineageFilter) release(p *lproc) {
	for p != nil && p.exited && p.live == 0 {
		if !p.kept {
			f.dropped += int64(len(p.held))
		}
		delete(f.procs, p.key)
		if f.byPID[p.key.PID] == p.key {
			delete(f.byPID, p.key.PID)
		}
		parent := p.parent
		if parent != nil {
			parent.live--
		}
		p = parent
	}
}

// keepAll writes everything held: before a rotation (no segment gets another's lineage) and past
// maxHeldProcs.
func (f *lineageFilter) keepAll(out func(*forensics.Record)) {
	for _, p := range f.procs {
		f.keep(p, out)
	}
}

// prune forgets early records whose lineage never came (processes older than the collection).
func (f *lineageFilter) prune(now int64) {
	for pid, e := range f.early {
		if now-e.wall > earlyKeep {
			delete(f.early, pid)
		}
	}
}

// end counts what is still held as dropped: those processes did nothing recorded.
func (f *lineageFilter) end() {
	for _, p := range f.procs {
		if !p.kept {
			f.dropped += int64(len(p.held))
		}
	}
	clear(f.procs)
}
