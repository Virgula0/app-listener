package iforest

import (
	"fmt"

	"github.com/Virgula0/app-listener/internal/forensics/features"
	"github.com/Virgula0/app-listener/internal/forensics/model"
)

// Decode caps: Score's cost is bounded by the nodes it walks, so a hostile model can't stall it.
const (
	MaxTrees = 4096
	MaxPsi   = 1 << 16
)

const (
	secMeta     = "meta" // psi, training episodes, features
	secTree     = "tree" // node offset of each tree, then the node count
	secFeature  = "feature"
	secSplit    = "split"
	secLeft     = "left"
	secRight    = "right"
	secSize     = "size"
	secRank     = "rank"
	secQuantile = "quantile"
)

func i32(name string, v []int32) model.Section {
	return model.Section{Kind: model.KindIForest, Name: name, DType: model.I32, Shape: []int{len(v)}, I32: v}
}

// Sections is f in container form.
func (f *Forest) Sections() []model.Section {
	nf := len(f.quant) / len(f.rank)
	return []model.Section{
		i32(secMeta, []int32{int32(f.psi), int32(f.nTrain), int32(nf)}), //nolint:gosec // bounded by Decode / Fit
		i32(secTree, f.off),
		i32(secFeature, f.feat),
		{Kind: model.KindIForest, Name: secSplit, DType: model.F32, Shape: []int{len(f.split)}, F32: f.split},
		i32(secLeft, f.left),
		i32(secRight, f.right),
		i32(secSize, f.size),
		i32(secRank, f.rank),
		{Kind: model.KindIForest, Name: secQuantile, DType: model.F32, Shape: []int{nf, len(f.rank)}, F32: f.quant},
	}
}

func bad(format string, a ...any) error {
	return fmt.Errorf("%w: iforest: %s", model.ErrBounds, fmt.Sprintf(format, a...))
}

// Decode rebuilds a Forest and re-validates it so Score can't index out of range or loop: every
// tree is a proper binary tree (children strictly after their parent and inside the tree, one
// parent each), sizes add up, features are schema columns.
func Decode(secs []model.Section) (model.Model, error) {
	by, err := collect(secs)
	if err != nil {
		return nil, err
	}
	meta := by[secMeta].I32
	if len(meta) != 3 {
		return nil, bad("meta shape")
	}
	f := &Forest{psi: int(meta[0]), nTrain: int(meta[1]), off: by[secTree].I32,
		feat: by[secFeature].I32, split: by[secSplit].F32, left: by[secLeft].I32,
		right: by[secRight].I32, size: by[secSize].I32, rank: by[secRank].I32, quant: by[secQuantile].F32}
	nf := len(features.Schema)
	if int(meta[2]) != nf || f.psi < 2 || f.psi > MaxPsi || f.nTrain < f.psi {
		return nil, bad("meta %v", meta)
	}
	if err := f.checkNodes(); err != nil {
		return nil, err
	}
	if err := f.checkGrid(by[secQuantile].Shape, nf); err != nil {
		return nil, err
	}
	return f, nil
}

func collect(secs []model.Section) (map[string]*model.Section, error) {
	want := map[string]model.DType{secMeta: model.I32, secTree: model.I32, secFeature: model.I32,
		secSplit: model.F32, secLeft: model.I32, secRight: model.I32, secSize: model.I32,
		secRank: model.I32, secQuantile: model.F32}
	by := map[string]*model.Section{}
	for i := range secs {
		s := &secs[i]
		dt, ok := want[s.Name]
		switch {
		case s.Kind != model.KindIForest || !ok:
			return nil, bad("unknown section %v/%q", s.Kind, s.Name)
		case by[s.Name] != nil:
			return nil, bad("duplicate section %q", s.Name)
		case s.DType != dt || len(s.Shape) != rankOf(s.Name):
			return nil, bad("section %q type or rank", s.Name)
		}
		by[s.Name] = s
	}
	if len(by) != len(want) {
		return nil, bad("missing section")
	}
	return by, nil
}

func rankOf(name string) int {
	if name == secQuantile {
		return 2
	}
	return 1
}

func (f *Forest) checkNodes() error {
	m := len(f.feat)
	t := len(f.off) - 1
	if t < 1 || t > MaxTrees || len(f.split) != m || len(f.left) != m || len(f.right) != m ||
		len(f.size) != m {
		return bad("node arrays: %d trees, %d nodes", t, m)
	}
	if f.off[0] != 0 || int(f.off[t]) != m {
		return bad("tree offsets")
	}
	parents := make([]int32, m)
	for k := range t {
		if err := f.checkTree(f.off[k], f.off[k+1], parents); err != nil {
			return err
		}
	}
	return nil
}

func (f *Forest) checkTree(a, b int32, parents []int32) error {
	if b <= a || int(b) > len(f.feat) {
		return bad("tree at %d ends at %d", a, b)
	}
	if int(f.size[a]) != f.psi {
		return bad("tree at %d root size %d", a, f.size[a])
	}
	for i := a; i < b; i++ {
		if err := f.checkNode(i, b, parents); err != nil {
			return err
		}
	}
	for i := a + 1; i < b; i++ {
		if parents[i] != 1 {
			return bad("node %d unreachable or shared", i)
		}
	}
	return nil
}

func (f *Forest) checkNode(i, end int32, parents []int32) error {
	if f.size[i] < 1 {
		return bad("node %d size", i)
	}
	if f.feat[i] == -1 {
		if f.left[i] != -1 || f.right[i] != -1 {
			return bad("leaf %d has children", i)
		}
		return nil
	}
	l, r := f.left[i], f.right[i]
	if f.feat[i] < 0 || int(f.feat[i]) >= len(features.Schema) || l <= i || r <= i || l >= end ||
		r >= end || l == r {
		return bad("node %d feature or children", i)
	}
	if int64(f.size[l])+int64(f.size[r]) != int64(f.size[i]) {
		return bad("node %d sizes", i)
	}
	parents[l]++
	parents[r]++
	return nil
}

func (f *Forest) checkGrid(shape []int, nf int) error {
	q := len(f.rank)
	if q < 1 || shape[0] != nf || shape[1] != q || len(f.quant) != nf*q {
		return bad("grid shape")
	}
	if f.rank[0] != 0 || int(f.rank[q-1]) != f.nTrain-1 {
		return bad("grid rank ends")
	}
	for j := 1; j < q; j++ {
		if f.rank[j] <= f.rank[j-1] {
			return bad("grid ranks not increasing")
		}
	}
	for r := range nf {
		row := f.quant[r*q : (r+1)*q]
		for j := 1; j < q; j++ {
			if row[j] < row[j-1] {
				return bad("feature %d grid not sorted", r)
			}
		}
	}
	return nil
}
