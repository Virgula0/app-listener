package graph

import (
	"time"

	"github.com/Virgula0/app-listener/internal/forensics"
)

// ReceiveLag bounds how late the daemon may receive a guard event: how far one stored without a
// KTime (older datasets) may trail the kernel-stamped records of the same process.
const ReceiveLag = time.Second

type bootPID struct {
	boot string
	pid  uint32
}

// instance is one process lifetime seen in records that report its start time.
type instance struct {
	start     uint64
	firstWall int64
	exitWall  int64
	exitKTime uint64
}

type resolver map[bootPID][]*instance

func (rv resolver) note(k forensics.ProcKey, wall int64) *instance {
	if k.StartTime == 0 {
		return nil
	}
	bp := bootPID{k.BootID, k.PID}
	for _, in := range rv[bp] {
		if in.start == k.StartTime {
			in.firstWall = min(in.firstWall, wall)
			return in
		}
	}
	in := &instance{start: k.StartTime, firstWall: wall}
	rv[bp] = append(rv[bp], in)
	return in
}

func newResolver(recs []forensics.Record) resolver {
	rv := resolver{}
	for i := range recs {
		r := &recs[i]
		in := rv.note(r.Proc, r.Wall)
		rv.note(r.Parent, r.Wall)
		if in != nil && r.Kind == forensics.KindLineage && r.Op == "EXIT" {
			in.exitWall, in.exitKTime = r.Wall, r.KTime
		}
	}
	return rv
}

// resolve fills a StartTime 0 key with the one instance of that pid alive at the record's time:
// by KTime against start_boottime when the record has it, else by wall time against the instance's
// first record. No live candidate (an exit before, or a start after) leaves it 0: a pid is never
// merged into a process it can't be shown to be.
func (rv resolver) resolve(k forensics.ProcKey, wall int64, ktime uint64) forensics.ProcKey {
	if k.StartTime != 0 || k.PID == 0 {
		return k
	}
	var best *instance
	for _, in := range rv[bootPID{k.BootID, k.PID}] {
		if ktime != 0 {
			if in.start <= ktime && (best == nil || in.start > best.start) {
				best = in
			}
		} else if in.firstWall <= wall && (best == nil || in.firstWall > best.firstWall) {
			best = in
		}
	}
	if best == nil || best.exitedBefore(wall, ktime) {
		return k
	}
	k.StartTime = best.start
	return k
}

func (in *instance) exitedBefore(wall int64, ktime uint64) bool {
	if ktime != 0 && in.exitKTime != 0 {
		return in.exitKTime < ktime
	}
	if ktime == 0 {
		wall -= int64(ReceiveLag)
	}
	return in.exitWall != 0 && in.exitWall < wall
}

// ResolveProcs returns a copy of recs with every StartTime 0 Proc/Parent resolved from the records
// that report one (lineage, monitor, network); see resolve.
func ResolveProcs(recs []forensics.Record) []forensics.Record {
	rv := newResolver(recs)
	out := make([]forensics.Record, len(recs))
	copy(out, recs)
	for i := range out {
		r := &out[i]
		r.Proc = rv.resolve(r.Proc, r.Wall, r.KTime)
		r.Parent = rv.resolve(r.Parent, r.Wall, r.KTime)
	}
	return out
}
