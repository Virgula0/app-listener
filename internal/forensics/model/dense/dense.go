// Package dense is a feed-forward network over an episode's features: plain Go over exported tensors,
// never a GoMLX checkpoint, so what decodes and runs one links no ML library. Package densetrain
// trains it with GoMLX; ae and classifier are models built on it.
package dense

import (
	"cmp"
	"fmt"
	"maps"
	"math"
	"slices"
	"strconv"

	"github.com/Virgula0/app-listener/internal/forensics/features"
	"github.com/Virgula0/app-listener/internal/forensics/model"
)

const (
	// StdFloor bounds a standardization divisor from below, so a feature constant in training
	// can't turn a small deviation into an overflow.
	StdFloor = 1e-3
	// MaxLayers and MaxWidth cap a decoded network (Run's cost is their product).
	MaxLayers = 8
	MaxWidth  = 512
	// weightCap replaces a non-finite weight: MaxWidth of them still sum finite.
	weightCap  = 1e300
	maxReasons = 8
)

const (
	secWidths = "widths"
	secMean   = "mean"
	secStd    = "std"
	secSeen   = "seen"
)

// Params are a network's tensors: W[l] is [Widths[l], Widths[l+1]] row major, B[l] is
// [Widths[l+1]]. Hidden layers are tanh, the output linear. Seen[k] is how many training episodes
// had feature k non-zero.
type Params struct {
	Widths    []int
	Mean, Std []float32
	Seen      []uint64
	W, B      [][]float32
}

type layer struct {
	w, b    []float32
	in, out int
}

// Net is a validated network; kind tags its sections.
type Net struct {
	kind      model.Kind
	widths    []int
	mean, std []float32
	seen      []uint64
	layers    []layer
}

func bad(format string, a ...any) error {
	return fmt.Errorf("%w: network: %s", model.ErrBounds, fmt.Sprintf(format, a...))
}

func finite(v []float32) bool {
	for _, x := range v {
		if math.IsNaN(float64(x)) || math.IsInf(float64(x), 0) {
			return false
		}
	}
	return true
}

func checkWidths(widths []int, outputs int) error {
	dim, n := len(features.Schema), len(widths)
	if n < 2 || n > MaxLayers+1 || widths[0] != dim || widths[n-1] != outputs {
		return bad("widths %v: want 1..%d layers from %d features to %d outputs", widths, MaxLayers, dim, outputs)
	}
	for _, w := range widths {
		if w < 1 || w > MaxWidth {
			return bad("width %d out of 1..%d", w, MaxWidth)
		}
	}
	return nil
}

func checkStandardization(p *Params) error {
	dim := len(features.Schema)
	if len(p.Mean) != dim || len(p.Std) != dim || len(p.Seen) != dim || !finite(p.Mean) || !finite(p.Std) {
		return bad("standardization: %d means, %d stds, %d seen, want %d finite", len(p.Mean),
			len(p.Std), len(p.Seen), dim)
	}
	for k, s := range p.Std {
		if s < StdFloor {
			return bad("std[%d] = %v below %v", k, s, StdFloor)
		}
	}
	return nil
}

// New validates p and builds its network of so many outputs; p's slices are cloned.
func New(kind model.Kind, outputs int, p *Params) (*Net, error) {
	if err := checkWidths(p.Widths, outputs); err != nil {
		return nil, err
	}
	if err := checkStandardization(p); err != nil {
		return nil, err
	}
	layers := len(p.Widths) - 1
	if len(p.W) != layers || len(p.B) != layers {
		return nil, bad("%d weights, %d biases for %d layers", len(p.W), len(p.B), layers)
	}
	n := &Net{kind: kind, widths: slices.Clone(p.Widths), mean: slices.Clone(p.Mean), std: slices.Clone(p.Std),
		seen: slices.Clone(p.Seen)}
	for l := range layers {
		in, out := p.Widths[l], p.Widths[l+1]
		if len(p.W[l]) != in*out || len(p.B[l]) != out || !finite(p.W[l]) || !finite(p.B[l]) {
			return nil, bad("layer %d: %d weights, %d biases, want %d, %d finite", l, len(p.W[l]),
				len(p.B[l]), in*out, out)
		}
		n.layers = append(n.layers, layer{w: slices.Clone(p.W[l]), b: slices.Clone(p.B[l]), in: in, out: out})
	}
	return n, nil
}

func weightName(l int) string { return "w" + strconv.Itoa(l) }
func biasName(l int) string   { return "b" + strconv.Itoa(l) }

// Sections are widths, mean, std, seen, then w<l>, b<l> per layer.
func (n *Net) Sections() []model.Section {
	dim := len(n.mean)
	widths := make([]int32, len(n.widths))
	for i, w := range n.widths {
		widths[i] = int32(w) //nolint:gosec // <= MaxWidth
	}
	f32 := func(name string, v []float32, shape ...int) model.Section {
		return model.Section{Kind: n.kind, Name: name, DType: model.F32, Shape: shape, F32: slices.Clone(v)}
	}
	secs := make([]model.Section, 0, 4+2*len(n.layers))
	secs = append(secs,
		model.Section{Kind: n.kind, Name: secWidths, DType: model.I32, Shape: []int{len(widths)}, I32: widths},
		f32(secMean, n.mean, dim), f32(secStd, n.std, dim),
		model.Section{Kind: n.kind, Name: secSeen, DType: model.U64, Shape: []int{dim}, U64: slices.Clone(n.seen)})
	for l, ly := range n.layers {
		secs = append(secs, f32(weightName(l), ly.w, ly.in, ly.out), f32(biasName(l), ly.b, ly.out))
	}
	return secs
}

func index(kind model.Kind, secs []model.Section) (map[string]*model.Section, error) {
	byName := make(map[string]*model.Section, len(secs))
	for i := range secs {
		s := &secs[i]
		if s.Kind != kind {
			return nil, bad("section %q has kind %v", s.Name, s.Kind)
		}
		if _, dup := byName[s.Name]; dup {
			return nil, bad("duplicate section %q", s.Name)
		}
		byName[s.Name] = s
	}
	return byName, nil
}

func widthsOf(byName map[string]*model.Section, outputs int) ([]int, error) {
	ws, err := take(byName, secWidths, model.I32, -1)
	if err != nil {
		return nil, err
	}
	widths := make([]int, len(ws.I32))
	for i, w := range ws.I32 {
		widths[i] = int(w)
	}
	return widths, checkWidths(widths, outputs)
}

// Decode rebuilds a network from kind's sections, refusing any missing, duplicate, unknown or
// inconsistent one (model.ErrBounds).
func Decode(kind model.Kind, outputs int, secs []model.Section) (*Net, error) {
	byName, err := index(kind, secs)
	if err != nil {
		return nil, err
	}
	p := Params{}
	if p.Widths, err = widthsOf(byName, outputs); err != nil {
		return nil, err
	}
	dim := len(features.Schema)
	sec := func(name string, dt model.DType, shape ...int) *model.Section {
		if err != nil {
			return nil
		}
		var s *model.Section
		s, err = take(byName, name, dt, shape...)
		return s
	}
	mean, std, seen := sec(secMean, model.F32, dim), sec(secStd, model.F32, dim), sec(secSeen, model.U64, dim)
	for l := 0; l+1 < len(p.Widths) && err == nil; l++ {
		w := sec(weightName(l), model.F32, p.Widths[l], p.Widths[l+1])
		b := sec(biasName(l), model.F32, p.Widths[l+1])
		if err == nil {
			p.W, p.B = append(p.W, w.F32), append(p.B, b.F32)
		}
	}
	if err != nil {
		return nil, err
	}
	if len(byName) != 0 {
		return nil, bad("unknown sections %v", slices.Sorted(maps.Keys(byName)))
	}
	p.Mean, p.Std, p.Seen = mean.F32, std.F32, seen.U64
	return New(kind, outputs, &p)
}

// take removes name from byName, checking its dtype, shape (shape[0] < 0: any rank 1) and length.
func take(byName map[string]*model.Section, name string, dt model.DType, shape ...int) (*model.Section, error) {
	s, ok := byName[name]
	if !ok {
		return nil, bad("missing section %q", name)
	}
	delete(byName, name)
	if s.DType != dt {
		return nil, bad("section %q: dtype %d, want %d", name, s.DType, dt)
	}
	if shape[0] < 0 {
		if len(s.Shape) != 1 {
			return nil, bad("section %q: shape %v, want rank 1", name, s.Shape)
		}
		shape = s.Shape
	}
	if !slices.Equal(s.Shape, shape) {
		return nil, bad("section %q: shape %v, want %v", name, s.Shape, shape)
	}
	n := 1
	for _, d := range shape {
		n *= d
	}
	if l := max(len(s.F32), len(s.F64), len(s.I32), len(s.U64)); l != n ||
		len(s.F32)+len(s.F64)+len(s.I32)+len(s.U64) != n {
		return nil, bad("section %q: %d elements, want %d", name, l, n)
	}
	return s, nil
}

// Standardize writes (values - mean) / std into dst; a value missing from values counts as 0.
// Trainer and scorer share it, so both see the same inputs.
func Standardize(dst, values, mean, std []float32) {
	for i := range dst {
		var v float32
		if i < len(values) {
			v = values[i]
		}
		dst[i] = (v - mean[i]) / std[i]
	}
}

// Run is values standardized (z) and the network's output for it (y).
func (n *Net) Run(values []float32) (z, y []float32) {
	z = make([]float32, len(n.mean))
	Standardize(z, values, n.mean, n.std)
	return z, n.Forward(z)
}

// Forward is the network's output for an already standardized x.
func (n *Net) Forward(x []float32) []float32 {
	for l, ly := range n.layers {
		y := make([]float32, ly.out)
		for o := range y {
			s := ly.b[o]
			for i := range ly.in {
				s += x[i] * ly.w[i*ly.out+o]
			}
			if l < len(n.layers)-1 {
				s = float32(math.Tanh(float64(s)))
			}
			y[o] = s
		}
		x = y
	}
	return x
}

// Reasons are the features with the largest weights, each as its share of them all.
func (n *Net) Reasons(weights []float64) []model.Reason {
	weights, total := slices.Clone(weights), 0.0
	for i, w := range weights {
		if math.IsNaN(w) || math.IsInf(w, 0) {
			weights[i] = weightCap
		}
		total += weights[i]
	}
	if total <= 0 {
		return nil
	}
	idx := make([]int, len(weights))
	for i := range idx {
		idx[i] = i
	}
	slices.SortFunc(idx, func(a, b int) int {
		return cmp.Or(cmp.Compare(weights[b], weights[a]), cmp.Compare(a, b))
	})
	var out []model.Reason
	for _, k := range idx[:min(maxReasons, len(idx))] {
		if weights[k] == 0 {
			break
		}
		out = append(out, model.Reason{Kind: model.ReasonFeature, Weight: weights[k] / total, Feature: k,
			Seen: n.seen[k]})
	}
	return out
}
