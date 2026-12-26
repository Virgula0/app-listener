package features

import (
	"cmp"
	"slices"
	"time"

	"github.com/Virgula0/app-listener/internal/forensics"
	"github.com/Virgula0/app-listener/internal/forensics/rules"
)

// burstWindow is the span denial_burst counts denials in.
const burstWindow = time.Second

var classColumns = map[string]int{
	rules.ClassHandle: denyHandle, rules.ClassIOUring: denyIOUring, rules.ClassCopy: denyCopy,
	rules.ClassProcessVM: denyProcessVM, rules.ClassPtrace: denyPtrace, rules.ClassCoredump: denyCoredump,
	rules.ClassRawBlock: denyRawBlock, rules.ClassBtrfsIoctl: denyBtrfsIoctl,
}

var suspectColumns = map[string]int{"PRELOADED": suspectPreloaded, "LAUNCH": suspectLaunch, "ARGV": suspectArgv}

type stamp struct {
	wall int64
	n    float64
}

// denials counts the guard's refusals: each by its bypass class, a plain one (no class) as open.
// The monitor's EPERM twin of a denied copy is the same refusal and is not counted again.
func (e *episodeView) denials(raw []float64) {
	classes := rules.DenialClasses(e.recs)
	distinct := map[string]bool{}
	var times []stamp
	for i := range e.recs {
		r := &e.recs[i]
		for _, s := range [...]string{r.Op, r.Reason} {
			if col, ok := suspectColumns[s]; ok {
				raw[col] = 1
			}
		}
		if r.Outcome != forensics.OutcomeDenied {
			continue
		}
		w := weight(r)
		raw[denialsTotal] += w
		times = append(times, stamp{r.Wall, w})
		c := classes[r.ID]
		if col, ok := classColumns[c]; ok {
			raw[col] += w
			distinct[c] = true
		} else {
			raw[denyOpen] += w
		}
	}
	raw[deniedClasses] = float64(len(distinct))
	raw[denialBurst] = maxInWindow(times, int64(burstWindow))
}

// maxInWindow is the largest total of stamps within any span of width ns.
func maxInWindow(ts []stamp, width int64) float64 {
	slices.SortFunc(ts, func(a, b stamp) int { return cmp.Compare(a.wall, b.wall) })
	var best, sum float64
	lo := 0
	for _, t := range ts {
		sum += t.n
		for t.wall-ts[lo].wall >= width {
			sum -= ts[lo].n
			lo++
		}
		best = max(best, sum)
	}
	return best
}
