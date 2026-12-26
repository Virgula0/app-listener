package iforest

import (
	"cmp"
	"math"
	"slices"

	"github.com/Virgula0/app-listener/internal/forensics/model"
)

const maxReasons = 8

// avgPath is c(n), the mean unsuccessful-search path length in a BST of n keys.
func avgPath(n int32) float64 {
	switch {
	case n <= 1:
		return 0
	case n == 2:
		return 1
	}
	m := float64(n - 1)
	return 2*(math.Log(m)+0.5772156649015329) - 2*m/float64(n)
}

// Score is 2^(-E[h(x)]/c(psi)) in (0, 1]. A feature the sample lacks reads as 0.
//
// Attribution (DIFFI-style, local): every split on x's path in tree t adds surprise/h_t(x) to its
// feature, so short paths (DIFFI's inverse depth) and splits that cut x off from most of its node
// (induced imbalance, from x's side) weigh most.
func (f *Forest) Score(s *model.Sample) (raw float64, why []model.Reason) {
	vals := s.Vector.Values
	nf := len(f.quant) / len(f.rank)
	imp := make([]float64, nf)
	path := make([]int32, 0, 16)
	sum := 0.0
	for t := range len(f.off) - 1 {
		i, depth := f.off[t], 0
		path = path[:0]
		for f.feat[i] >= 0 {
			path = append(path, i)
			x := float32(0)
			if j := int(f.feat[i]); j < len(vals) {
				x = vals[j]
			}
			if x < f.split[i] {
				i = f.left[i]
			} else {
				i = f.right[i]
			}
			depth++
		}
		h := float64(depth) + avgPath(f.size[i])
		sum += h
		if h <= 0 {
			continue
		}
		for k, p := range path {
			next := i
			if k+1 < len(path) {
				next = path[k+1]
			}
			imp[f.feat[p]] += surprise(f.size[next], f.size[p]) / h
		}
	}
	raw = math.Exp2(-sum / float64(len(f.off)-1) / avgPath(int32(f.psi))) //nolint:gosec // psi <= MaxPsi
	return raw, f.reasons(imp, vals)
}

// surprise is how many more bits of isolation x got at a split than a training episode reaching
// that node does on average: -log2 q - H(q), q = side/node (0 < q < 1, Decode checks). An even
// split gives 0 and x on the big side a negative, so features x is typical on earn nothing.
func surprise(side, node int32) float64 {
	q := float64(side) / float64(node)
	return -math.Log2(q) + q*math.Log2(q) + (1-q)*math.Log2(1-q)
}

func (f *Forest) reasons(imp []float64, vals []float32) []model.Reason {
	total := 0.0
	for _, v := range imp {
		total += max(0, v)
	}
	if total <= 0 {
		return nil
	}
	var why []model.Reason
	for j, v := range imp {
		if v > 0 {
			why = append(why, model.Reason{Kind: model.ReasonFeature, Weight: v / total, Feature: j})
		}
	}
	slices.SortFunc(why, func(a, b model.Reason) int {
		return cmp.Or(cmp.Compare(b.Weight, a.Weight), cmp.Compare(a.Feature, b.Feature))
	})
	why = why[:min(len(why), maxReasons)]
	for k := range why {
		x := float32(0)
		if why[k].Feature < len(vals) {
			x = vals[why[k].Feature]
		}
		why[k].Seen = f.seen(why[k].Feature, x)
	}
	return why
}

// seen is how many training episodes were at least as extreme as x on feature j, toward x's
// nearer tail: exact within tailRanks of either end, a lower bound between, 0 past min or max.
func (f *Forest) seen(j int, x float32) uint64 {
	q := f.quant[j*len(f.rank) : (j+1)*len(f.rank)]
	n := int64(f.nTrain)
	// first grid point >= x: ranks >= rank[i] are >= x.
	i, _ := slices.BinarySearch(q, x)
	up := int64(0)
	if i < len(q) {
		up = n - int64(f.rank[i])
	}
	// last grid point <= x: ranks <= rank[k] are <= x.
	k, _ := slices.BinarySearchFunc(q, x, func(e, t float32) int {
		if e <= t {
			return -1
		}
		return 1
	})
	k--
	down := int64(0)
	if k >= 0 {
		down = int64(f.rank[k]) + 1
	}
	return uint64(max(0, min(up, down)))
}
