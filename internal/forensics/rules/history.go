package rules

import (
	"github.com/Virgula0/app-listener/internal/forensics"
	"github.com/Virgula0/app-listener/internal/forensics/doc"
)

type recordHistory struct {
	window doc.Window
	seen   map[exeEndpoint]bool
}

// NewHistory is the endpoints each exe contacted in recs within window (wall ns, inclusive).
func NewHistory(recs []forensics.Record, window doc.Window) History {
	h := &recordHistory{window: window, seen: map[exeEndpoint]bool{}}
	exes := procExes{}
	for i := range recs {
		r := &recs[i]
		exe := exes.of(r)
		if isContact(r) && !exe.IsZero() && r.Wall >= window.From && r.Wall <= window.To {
			h.seen[exeEndpoint{exe, r.Endpoint}] = true
		}
	}
	return h
}

func (h *recordHistory) Window() doc.Window { return h.window }

func (h *recordHistory) SeenEndpoint(exe forensics.InodeKey, endpoint string) bool {
	return h.seen[exeEndpoint{exe, endpoint}]
}

// HistoryIndex is each exe's first contact of each endpoint over the records added to it, so a
// rolling analysis can ask "seen before this episode began" without reloading the dataset.
type HistoryIndex struct {
	first            map[exeEndpoint]int64
	earliest, latest int64
	any              bool
}

func NewHistoryIndex() *HistoryIndex { return &HistoryIndex{first: map[exeEndpoint]int64{}} }

// Add indexes recs; a contact's exe comes from its own record or an earlier one of the same
// process in this batch. Records may be added again or out of order.
func (x *HistoryIndex) Add(recs []forensics.Record) {
	exes := procExes{}
	for i := range recs {
		r := &recs[i]
		exe := exes.of(r)
		if !x.any {
			x.earliest, x.latest, x.any = r.Wall, r.Wall, true
		}
		x.earliest, x.latest = min(x.earliest, r.Wall), max(x.latest, r.Wall)
		if !isContact(r) || exe.IsZero() {
			continue
		}
		k := exeEndpoint{exe, r.Endpoint}
		if w, ok := x.first[k]; !ok || r.Wall < w {
			x.first[k] = r.Wall
		}
	}
}

// Before is the history strictly before wall t: its window spans the records added, up to t.
// nil when nothing precedes t, so no "never seen" claim rests on an empty history.
func (x *HistoryIndex) Before(t int64) History {
	if !x.any || x.earliest >= t {
		return nil
	}
	return &indexView{x: x, window: doc.Window{From: x.earliest, To: min(t-1, x.latest)}}
}

type indexView struct {
	x      *HistoryIndex
	window doc.Window
}

func (v *indexView) Window() doc.Window { return v.window }

func (v *indexView) SeenEndpoint(exe forensics.InodeKey, endpoint string) bool {
	w, ok := v.x.first[exeEndpoint{exe, endpoint}]
	return ok && w <= v.window.To
}
