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
