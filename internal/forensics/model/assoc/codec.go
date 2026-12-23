package assoc

import (
	"math"

	"github.com/Virgula0/app-listener/internal/forensics/model"
	"github.com/Virgula0/app-listener/internal/forensics/model/counts"
)

// Section names: a rule's row is Then and the conditions (exe, edge, object each; zeros for a
// missing second one), its counts Of and Held.
const (
	secRule   = "rule"
	secCount  = "n"
	tupleCols = 3
	ruleCols  = (1 + maxIf) * tupleCols
)

// Sections encode rs; none without rules.
func (rs Rules) Sections() []model.Section {
	if len(rs) == 0 {
		return nil
	}
	rows, ns := make([]uint64, 0, len(rs)*ruleCols), make([]uint64, 0, 2*len(rs))
	for i := range rs {
		var ts [1 + maxIf]model.Tuple
		ts[0] = rs[i].Then
		copy(ts[1:], rs[i].If)
		for _, t := range ts {
			rows = append(rows, t.Exe, uint64(t.Edge), t.Object)
		}
		ns = append(ns, rs[i].Of, rs[i].Held)
	}
	k := model.KindAssoc
	return []model.Section{{Kind: k, Name: secRule, DType: model.U64, Shape: []int{len(rs), ruleCols}, U64: rows},
		{Kind: k, Name: secCount, DType: model.U64, Shape: []int{len(rs), 2}, U64: ns}}
}

// Decode reverses Sections (nil for none); it refuses a rule Fit can't give.
func Decode(secs []model.Section) (Rules, error) {
	if len(secs) == 0 {
		return nil, nil
	}
	k := model.KindAssoc
	got := map[string][]uint64{}
	for i := range secs {
		s := &secs[i]
		cols := map[string]int{secRule: ruleCols, secCount: 2}[s.Name]
		if _, dup := got[s.Name]; dup || cols == 0 || s.Kind != k || s.DType != model.U64 || len(s.Shape) != 2 ||
			s.Shape[0] > MaxRules || s.Shape[1] != cols || len(s.U64) != s.Shape[0]*cols {
			return nil, counts.Bad(k, "section %q: kind %v, dtype %d, shape %v", s.Name, s.Kind, s.DType, s.Shape)
		}
		got[s.Name] = s.U64
	}
	rows, ns := got[secRule], got[secCount]
	if len(ns) == 0 || len(rows) != len(ns)/2*ruleCols {
		return nil, counts.Bad(k, "%d rule values for %d counts", len(rows), len(ns))
	}
	rs := make(Rules, len(ns)/2)
	for i := range rs {
		if !rs[i].decode(rows[i*ruleCols:(i+1)*ruleCols], ns[2*i], ns[2*i+1]) {
			return nil, counts.Bad(k, "rule %d", i)
		}
	}
	return rs, nil
}

func (r *Rule) decode(row []uint64, of, held uint64) bool {
	if of > counts.MaxCount || held > of || !strong(held, of) {
		return false
	}
	r.Of, r.Held = of, held
	for i := range 1 + maxIf {
		c := row[i*tupleCols : (i+1)*tupleCols]
		t := model.Tuple{Exe: c[0], Edge: uint8(c[1]), Object: c[2]} //nolint:gosec // checked next
		switch {
		case c[1] > math.MaxUint8 || t.Exe == 0 && (i < maxIf || t != model.Tuple{}):
			return false
		case i == 0:
			r.Then = t
		case t.Exe != 0:
			// Ascending, as Fit writes them: no condition twice.
			if t == r.Then || len(r.If) > 0 && compareTuples(r.If[0], t) >= 0 {
				return false
			}
			r.If = append(r.If, t)
		}
	}
	return true
}
