package assoc

import (
	"cmp"
	"context"
	"errors"
	"maps"
	"slices"

	"github.com/Virgula0/app-listener/internal/forensics/model"
)

// Fit learns the rules corpus supports, none if there are none.
func Fit(ctx context.Context, corpus []model.Sample) (Rules, error) {
	return fitWith(ctx, corpus, defaultBudget)
}

func fitWith(ctx context.Context, corpus []model.Sample, b budget) (Rules, error) {
	for some := corpus; len(some) >= minHeld; some = everyOther(some) {
		items, sup := commonItems(some, minHeld)
		m := miner{items: items, one: make([]uint64, len(items)), pairs: map[[2]int32]uint64{}, best: map[about]Rule{}}
		err := frequent(ctx, some, items, sup, minHeld, maxIf+1, b, m.set)
		if errors.Is(err, errBudget) {
			continue
		}
		if err != nil {
			return nil, err
		}
		rs := Rules(slices.SortedFunc(maps.Values(m.best), stronger))
		rs = rs[:min(len(rs), MaxRules)]
		if len(some) < len(corpus) {
			rs = rs.recount(corpus)
		}
		return rs, ctx.Err()
	}
	return nil, ctx.Err()
}

func everyOther(corpus []model.Sample) []model.Sample {
	out := make([]model.Sample, 0, len(corpus)/2)
	for i := 1; i < len(corpus); i += 2 {
		out = append(out, corpus[i])
	}
	return out
}

// recount counts rules found in a part of corpus in all of it, and drops those that don't hold there.
func (rs Rules) recount(corpus []model.Sample) Rules {
	for i := range rs {
		rs[i].Of, rs[i].Held = 0, 0
	}
	for i := range corpus {
		e := episodeOf(&corpus[i])
		for j := range rs {
			if r := &rs[j]; e.meets(r) {
				r.Of++
				if e.tuples[r.Then] {
					r.Held++
				}
			}
		}
	}
	rs = slices.DeleteFunc(rs, func(r Rule) bool { return !strong(r.Held, r.Of) })
	slices.SortFunc(rs, stronger)
	return rs
}

// about is what a rule is about, whichever operations it names: of those with the same, the
// strongest is kept. A program reading a file also opens and stats it.
type about struct{ a, b, then subject }

type subject struct{ exe, object uint64 }

func subjectOf(t model.Tuple) subject { return subject{t.Exe, t.Object} }

type miner struct {
	items []model.Tuple
	one   []uint64
	pairs map[[2]int32]uint64
	best  map[about]Rule
}

// set takes the frequent sets, each after its subsets; set is in descending order.
func (m *miner) set(set []int32, n uint64) {
	switch len(set) {
	case 1:
		m.one[set[0]] = n
	case 2:
		m.pairs[[2]int32{set[0], set[1]}] = n
		m.rule(set[:1], set[1], m.one[set[0]], n)
		m.rule(set[1:], set[0], m.one[set[1]], n)
	case 3:
		for i, then := range set {
			a, b := set[(i+1)%3], set[(i+2)%3]
			// Implied by a shorter rule.
			if strong(m.pair(a, then), m.one[a]) || strong(m.pair(b, then), m.one[b]) {
				continue
			}
			m.rule([]int32{a, b}, then, m.pair(a, b), n)
		}
	}
}

func (m *miner) pair(a, b int32) uint64 { return m.pairs[[2]int32{max(a, b), min(a, b)}] }

func (m *miner) rule(conds []int32, then int32, of, held uint64) {
	if !strong(held, of) {
		return
	}
	r := Rule{Then: m.items[then], Of: of, Held: held}
	for _, c := range conds {
		r.If = append(r.If, m.items[c])
	}
	slices.SortFunc(r.If, compareTuples)
	k := about{a: subjectOf(r.If[0]), then: subjectOf(r.Then)}
	if len(r.If) == maxIf {
		k.b = subjectOf(r.If[1])
	}
	// Two operations on one object only say how it is used.
	if k.a == k.then || k.b == k.then || k.a == k.b {
		return
	}
	if old, ok := m.best[k]; !ok || stronger(r, old) < 0 {
		m.best[k] = r
	}
}

// stronger orders by (Held+1)/(Of+2), which trusts a rule less the fewer episodes it rests on.
func stronger(a, b Rule) int {
	return cmp.Or(cmp.Compare((b.Held+1)*(a.Of+2), (a.Held+1)*(b.Of+2)), cmp.Compare(len(a.If), len(b.If)),
		slices.CompareFunc(a.If, b.If, compareTuples), compareTuples(a.Then, b.Then))
}
