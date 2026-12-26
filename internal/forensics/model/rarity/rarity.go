// Package rarity scores an episode by how rarely each exe did what it did: smoothed
// -log P(edge, object | exe) over the sample's tuples, its EXEC tuples (parent exe -> child exe)
// being the lineage chain.
package rarity

import (
	"cmp"
	"context"
	"errors"
	"math"

	"github.com/Virgula0/app-listener/internal/forensics/model"
	"github.com/Virgula0/app-listener/internal/forensics/model/counts"
)

const (
	// MaxRows caps each table. Past it the lowest document frequencies are dropped and score as
	// unseen: they were the rarest anyway, so the cap fails noisy, never quiet.
	MaxRows = 1 << 20
	// alpha is the pooled table's prior weight in an exe's estimate.
	alpha = 1.0
	topK  = 4
)

var errNoData = errors.New("rarity: corpus has no tuples")

// Model holds document frequencies: in how many training episodes a key occurs.
type Model struct {
	n    uint64
	exe  counts.Table // exe
	tup  counts.Table // exe, edge, object
	pool counts.Table // edge, object
}

type tupleKey struct {
	exe  uint64
	edge uint8
	obj  uint64
}

type poolKey struct {
	edge uint8
	obj  uint64
}

func cmpTuple(a, b tupleKey) int {
	return cmp.Or(cmp.Compare(a.exe, b.exe), cmp.Compare(a.edge, b.edge), cmp.Compare(a.obj, b.obj))
}

func cmpPool(a, b poolKey) int { return cmp.Or(cmp.Compare(a.edge, b.edge), cmp.Compare(a.obj, b.obj)) }

// Fit counts each key once per episode, so one noisy episode can't make a pair common. Seed and
// Workers are unused: counting is deterministic and fast single-threaded.
func Fit(ctx context.Context, corpus []model.Sample, _ model.FitOptions) (model.Model, error) {
	tups, exes, pools := map[tupleKey]uint64{}, map[uint64]uint64{}, map[poolKey]uint64{}
	seenT, seenE, seenP := map[tupleKey]bool{}, map[uint64]bool{}, map[poolKey]bool{}
	for i := range corpus {
		if i%256 == 0 {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
		}
		clear(seenT)
		clear(seenE)
		clear(seenP)
		for _, t := range corpus[i].Tuples {
			once(seenT, tups, tupleKey{t.Exe, t.Edge, t.Object})
			once(seenE, exes, t.Exe)
			once(seenP, pools, poolKey{t.Edge, t.Object})
		}
	}
	if len(tups) == 0 {
		return nil, errNoData
	}
	m := &Model{n: min(uint64(len(corpus)), counts.MaxCount), exe: counts.Table{Width: 1},
		tup: counts.Table{Width: 3}, pool: counts.Table{Width: 2}}
	m.exe.Keys, m.exe.Counts = counts.Top(exes, MaxRows, cmp.Compare[uint64])
	tk, td := counts.Top(tups, MaxRows, cmpTuple)
	for i, k := range tk {
		// A capped exe table may have lost this tuple's exe: Decode requires df <= the exe's.
		if m.exe.Get(k.exe) != 0 {
			m.tup.Keys = append(m.tup.Keys, k.exe, uint64(k.edge), k.obj)
			m.tup.Counts = append(m.tup.Counts, td[i])
		}
	}
	pk, pd := counts.Top(pools, MaxRows, cmpPool)
	for _, k := range pk {
		m.pool.Keys = append(m.pool.Keys, uint64(k.edge), k.obj)
	}
	m.pool.Counts = pd
	return m, nil
}

// once counts k unless this episode already did.
func once[K comparable](seen map[K]bool, n map[K]uint64, k K) {
	if !seen[k] {
		seen[k] = true
		n[k]++
	}
}

func (m *Model) Kind() model.Kind { return model.KindRarity }

func reasonKey(a, b *model.Reason) int {
	return cmpTuple(tupleKey{a.Tuple.Exe, a.Tuple.Edge, a.Tuple.Object}, tupleKey{b.Tuple.Exe, b.Tuple.Edge, b.Tuple.Object})
}

// Score is the decayed sum of the sample's topK tuple weights (counts.Reasons.TopSum): bounded
// by twice the rarest, so a long episode of common tuples can't outscore one unseen pair.
func (m *Model) Score(s *model.Sample) (float64, []model.Reason) { return m.score(s, 0) }

// others scores a training episode as if it had not been fitted: counting itself, an exe that ran
// in one episode only would find all it did there normal.
type others struct{ *Model }

func (o others) Score(s *model.Sample) (float64, []model.Reason) { return o.score(s, 1) }

// LeaveOneOut is m for ranking its own training episodes; Seen counts the other episodes.
func (m *Model) LeaveOneOut() model.Model { return others{m} }

// score leaves own (0 or 1) episodes with all of s's tuples out of the counts.
func (m *Model) score(s *model.Sample, own uint64) (float64, []model.Reason) {
	top := counts.Reasons{Key: reasonKey}
	for _, t := range s.Tuples {
		w, seen := m.weight(t, own)
		top.Add(&model.Reason{Kind: model.ReasonTuple, Weight: w, Tuple: t, Exe: t.Exe, Seen: seen})
	}
	return top.TopSum(topK), top.List()
}

// weight is -log P(t | exe), P = (df + alpha*Ppool) / (exeDF + alpha) with the Laplace-smoothed
// pooled presence Ppool = (poolDF + 1) / (n + 2): never 0, and an exe unseen in training gets
// Ppool. Decode guarantees df <= exeDF, so P <= 1.
func (m *Model) weight(t model.Tuple, own uint64) (w float64, df uint64) {
	less := func(n uint64) uint64 { return n - min(n, own) } // a capped table may have lost the row
	pdf := less(m.pool.Get(uint64(t.Edge), t.Object))
	edf := less(m.exe.Get(t.Exe))
	df = less(m.tup.Get(t.Exe, uint64(t.Edge), t.Object))
	pp := (float64(pdf) + 1) / (float64(less(m.n)) + 2)
	p := (float64(df) + alpha*pp) / (float64(edf) + alpha)
	return max(0, -math.Log(p)), df
}
