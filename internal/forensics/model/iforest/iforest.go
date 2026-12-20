// Package iforest is the isolation forest over the episode feature vector, with a DIFFI-style
// per-feature attribution of each score.
package iforest

import (
	"context"
	"errors"
	"fmt"
	"math"
	"math/rand/v2"
	"slices"
	"sync"

	"github.com/Virgula0/app-listener/internal/forensics/features"
	"github.com/Virgula0/app-listener/internal/forensics/model"
)

const (
	defaultTrees     = 100
	defaultSubsample = 256
	// tailRanks per end of each feature's rank grid are exact order statistics: Seen is exact for
	// the most extreme values, a lower bound elsewhere.
	tailRanks = 16
	gridRanks = 129
	// pcgStream fixes the master PCG's second word; Seed is the first.
	pcgStream = 0x9e3779b97f4a7c15
)

var (
	_ model.Fitter  = Fit
	_ model.Decoder = Decode
)

var errTiny = errors.New("iforest: need at least 2 samples")

// Forest is a fitted isolation forest. Nodes of all trees are flattened; tree t owns
// [off[t], off[t+1]) and its root is off[t]. Leaves have feat -1 and children -1.
type Forest struct {
	psi    int
	nTrain int
	off    []int32
	feat   []int32
	split  []float32
	left   []int32
	right  []int32
	size   []int32
	// rank is the grid of order-statistic ranks; quant[f*len(rank)+j] is feature f's value there.
	rank  []int32
	quant []float32
}

// Kind is model.KindIForest.
func (*Forest) Kind() model.Kind { return model.KindIForest }

type node struct {
	feat        int32
	split       float32
	left, right int32
	size        int32
}

// Fit grows defaultTrees trees on subsamples of min(defaultSubsample, len(corpus)) episodes.
// Each tree draws its own PCG seed from the master stream in tree order, so Workers never
// changes the result.
func Fit(ctx context.Context, corpus []model.Sample, opts model.FitOptions) (model.Model, error) {
	n := len(corpus)
	if n < 2 {
		return nil, errTiny
	}
	nf := len(features.Schema)
	for i := range corpus {
		v := corpus[i].Vector.Values
		if len(v) != nf {
			return nil, fmt.Errorf("iforest: sample %d has %d features, want %d", i, len(v), nf)
		}
		for _, x := range v {
			if math.IsNaN(float64(x)) || math.IsInf(float64(x), 0) {
				return nil, fmt.Errorf("iforest: sample %d has a non-finite feature", i)
			}
		}
	}
	psi := min(defaultSubsample, n)
	master := rand.New(rand.NewPCG(opts.Seed, pcgStream)) //nolint:gosec // reproducible fit, not crypto
	seeds := make([][2]uint64, defaultTrees)
	for t := range seeds {
		seeds[t] = [2]uint64{master.Uint64(), master.Uint64()}
	}
	trees, err := growAll(ctx, corpus, psi, seeds, max(1, opts.Workers))
	if err != nil {
		return nil, err
	}
	f := &Forest{psi: psi, nTrain: n, off: make([]int32, 0, len(trees)+1)}
	f.off = append(f.off, 0)
	for _, tr := range trees {
		base := int32(len(f.feat)) //nolint:gosec // < defaultTrees*(2*psi-1)
		for _, nd := range tr {
			l, r := nd.left, nd.right
			if nd.feat >= 0 {
				l, r = l+base, r+base
			}
			f.feat, f.split = append(f.feat, nd.feat), append(f.split, nd.split)
			f.left, f.right, f.size = append(f.left, l), append(f.right, r), append(f.size, nd.size)
		}
		f.off = append(f.off, int32(len(f.feat))) //nolint:gosec // idem
	}
	f.rank, f.quant = rankGrid(corpus, nf)
	return f, nil
}

func growAll(ctx context.Context, corpus []model.Sample, psi int, seeds [][2]uint64, workers int) ([][]node, error) {
	trees := make([][]node, len(seeds))
	errs := make([]error, workers)
	var wg sync.WaitGroup
	for w := range workers {
		wg.Go(func() {
			g := grower{corpus: corpus, perm: make([]int, len(corpus))}
			for t := w; t < len(seeds); t += workers {
				if err := ctx.Err(); err != nil {
					errs[w] = err
					return
				}
				g.rng = rand.New(rand.NewPCG(seeds[t][0], seeds[t][1])) //nolint:gosec // reproducible
				trees[t] = g.tree(psi)
			}
		})
	}
	wg.Wait()
	return trees, errors.Join(errs...)
}

type grower struct {
	corpus []model.Sample
	rng    *rand.Rand
	perm   []int
	nodes  []node
	cand   []int32
}

func (g *grower) tree(psi int) []node {
	for i := range g.perm {
		g.perm[i] = i
	}
	for i := range psi { // partial Fisher-Yates: the first psi are the subsample
		j := i + g.rng.IntN(len(g.perm)-i)
		g.perm[i], g.perm[j] = g.perm[j], g.perm[i]
	}
	g.nodes = nil
	g.grow(g.perm[:psi], 0, heightLimit(psi))
	return g.nodes
}

// heightLimit is ceil(log2 psi).
func heightLimit(psi int) int {
	h := 0
	for 1<<h < psi {
		h++
	}
	return h
}

// grow appends the subtree over pts (preorder, so children follow their parent) and returns its
// index. Only features with a range in the node may split it; none left makes a leaf.
func (g *grower) grow(pts []int, depth, limit int) int32 {
	id := int32(len(g.nodes))                                                             //nolint:gosec // < 2*psi-1
	g.nodes = append(g.nodes, node{feat: -1, left: -1, right: -1, size: int32(len(pts))}) //nolint:gosec // <= psi
	if depth >= limit || len(pts) <= 1 {
		return id
	}
	f, lo, hi, ok := g.pick(pts)
	if !ok {
		return id
	}
	s := float32(float64(lo) + g.rng.Float64()*(float64(hi)-float64(lo)))
	if s <= lo { // keep min on the left so neither side is empty
		s = math.Nextafter32(lo, hi)
	}
	k := 0
	for i, p := range pts {
		if g.corpus[p].Vector.Values[f] < s {
			pts[i], pts[k] = pts[k], pts[i]
			k++
		}
	}
	l := g.grow(pts[:k], depth+1, limit)
	r := g.grow(pts[k:], depth+1, limit)
	g.nodes[id].feat, g.nodes[id].split, g.nodes[id].left, g.nodes[id].right = f, s, l, r
	return id
}

func (g *grower) pick(pts []int) (f int32, lo, hi float32, ok bool) {
	g.cand = g.cand[:0]
	for j := range len(features.Schema) {
		mn, mx := minMax(g.corpus, pts, j)
		if mx > mn {
			g.cand = append(g.cand, int32(j))
		}
	}
	if len(g.cand) == 0 {
		return 0, 0, 0, false
	}
	f = g.cand[g.rng.IntN(len(g.cand))]
	lo, hi = minMax(g.corpus, pts, int(f))
	return f, lo, hi, true
}

func minMax(corpus []model.Sample, pts []int, j int) (lo, hi float32) {
	lo, hi = float32(math.Inf(1)), float32(math.Inf(-1))
	for _, p := range pts {
		x := corpus[p].Vector.Values[j]
		lo, hi = min(lo, x), max(hi, x)
	}
	return lo, hi
}

// rankGrid is every feature's value at a fixed set of ranks: the tailRanks lowest and highest
// exactly, gridRanks-2*tailRanks evenly spaced between (all ranks when the corpus is small).
func rankGrid(corpus []model.Sample, nf int) (rank []int32, quant []float32) {
	n := len(corpus)
	if n <= gridRanks {
		for i := range n {
			rank = append(rank, int32(i))
		}
	} else {
		mid := gridRanks - 2*tailRanks
		for i := range tailRanks {
			rank = append(rank, int32(i))
		}
		span := n - 2*tailRanks - 1
		for i := range mid {
			rank = append(rank, int32(tailRanks+(i+1)*span/(mid+1))) //nolint:gosec // < n
		}
		for i := n - tailRanks; i < n; i++ {
			rank = append(rank, int32(i)) //nolint:gosec // < n, a corpus fits in int32
		}
	}
	col := make([]float32, n)
	quant = make([]float32, 0, nf*len(rank))
	for f := range nf {
		for i := range corpus {
			col[i] = corpus[i].Vector.Values[f]
		}
		slices.Sort(col)
		for _, r := range rank {
			quant = append(quant, col[r])
		}
	}
	return rank, quant
}
