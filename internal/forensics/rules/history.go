package rules

import (
	"github.com/Virgula0/app-listener/internal/forensics"
	"github.com/Virgula0/app-listener/internal/forensics/doc"
)

// NewHistory is what each exe did in recs within window (wall ns, inclusive).
func NewHistory(recs []forensics.Record, window doc.Window) History {
	x := NewHistoryIndex()
	x.add(recs, func(wall int64) bool { return wall >= window.From && wall <= window.To })
	return &indexView{x: x, window: window, counts: map[forensics.InodeKey]int{}}
}

type exeResource struct {
	exe      forensics.InodeKey
	resource string
}

// HistoryIndex is each exe's first contact of each endpoint and first read of each resource over
// the records added to it, so a rolling analysis can ask "seen before this episode began" without
// reloading the dataset.
type HistoryIndex struct {
	contacts         map[forensics.InodeKey]map[string]int64
	reads            map[exeResource]int64
	earliest, latest int64
	any              bool
}

func NewHistoryIndex() *HistoryIndex {
	return &HistoryIndex{contacts: map[forensics.InodeKey]map[string]int64{}, reads: map[exeResource]int64{}}
}

// Add indexes recs; a record's exe comes from its own record or an earlier one of the same
// process in this batch. Records may be added again or out of order.
func (x *HistoryIndex) Add(recs []forensics.Record) { x.add(recs, func(int64) bool { return true }) }

func (x *HistoryIndex) add(recs []forensics.Record, keep func(wall int64) bool) {
	exes := procExes{}
	for i := range recs {
		r := &recs[i]
		exe := exes.of(r)
		if !keep(r.Wall) {
			continue
		}
		if !x.any {
			x.earliest, x.latest, x.any = r.Wall, r.Wall, true
		}
		x.earliest, x.latest = min(x.earliest, r.Wall), max(x.latest, r.Wall)
		if exe.IsZero() {
			continue
		}
		switch {
		case isContact(r):
			m := x.contacts[exe]
			if m == nil {
				m = map[string]int64{}
				x.contacts[exe] = m
			}
			if w, ok := m[r.Endpoint]; !ok || r.Wall < w {
				m[r.Endpoint] = r.Wall
			}
		case isResourceRead(r):
			k := exeResource{exe, r.Resource}
			if w, ok := x.reads[k]; !ok || r.Wall < w {
				x.reads[k] = r.Wall
			}
		}
	}
}

func isResourceRead(r *forensics.Record) bool {
	return r.Kind != forensics.KindLineage && r.Op == "READ" && r.Outcome == forensics.OutcomeAllowed &&
		r.Resource != ""
}

// Before is the history strictly before wall t: its window spans the records added, up to t.
// nil when nothing precedes t, so no "never seen" claim rests on an empty history.
func (x *HistoryIndex) Before(t int64) History {
	if !x.any || x.earliest >= t {
		return nil
	}
	return &indexView{x: x, window: doc.Window{From: x.earliest, To: min(t-1, x.latest)},
		counts: map[forensics.InodeKey]int{}}
}

type indexView struct {
	x      *HistoryIndex
	window doc.Window
	counts map[forensics.InodeKey]int
}

func (v *indexView) Window() doc.Window { return v.window }

func (v *indexView) SeenEndpoint(exe forensics.InodeKey, endpoint string) bool {
	w, ok := v.x.contacts[exe][endpoint]
	return ok && w <= v.window.To
}

func (v *indexView) Endpoints(exe forensics.InodeKey) int {
	if n, ok := v.counts[exe]; ok {
		return n
	}
	n := 0
	for _, w := range v.x.contacts[exe] {
		if w <= v.window.To {
			n++
		}
	}
	v.counts[exe] = n
	return n
}

func (v *indexView) ReadResource(exe forensics.InodeKey, resource string) bool {
	w, ok := v.x.reads[exeResource{exe, resource}]
	return ok && w <= v.window.To
}
