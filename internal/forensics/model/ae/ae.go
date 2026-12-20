package ae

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
	// MaxLayers and MaxWidth cap a decoded network (Score cost is their product).
	MaxLayers = 8
	MaxWidth  = 512
	// errCap replaces a non-finite per-feature error: MaxWidth of them still sum finite.
	errCap     = 1e300
	maxReasons = 8
)

const (
	secWidths = "widths"
	secMean   = "mean"
	secStd    = "std"
	secSeen   = "seen"
)

var _ model.Decoder = Decode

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

// Model is a fitted autoencoder; Score is its mean squared reconstruction error in standardized
// space.
type Model struct {
	widths    []int
	mean, std []float32
	seen      []uint64
	layers    []layer
}

func bad(format string, a ...any) error {
	return fmt.Errorf("%w: ae: %s", model.ErrBounds, fmt.Sprintf(format, a...))
}

func finite(v []float32) bool {
	for _, x := range v {
		if math.IsNaN(float64(x)) || math.IsInf(float64(x), 0) {
			return false
		}
	}
	return true
}

func checkWidths(widths []int) error {
	dim, n := len(features.Schema), len(widths)
	if n < 2 || n > MaxLayers+1 || widths[0] != dim || widths[n-1] != dim {
		return bad("widths %v: want 1..%d layers from and to %d features", widths, MaxLayers, dim)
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

// New validates p and builds its model; p's slices are cloned.
func New(p *Params) (*Model, error) {
	if err := checkWidths(p.Widths); err != nil {
		return nil, err
	}
	if err := checkStandardization(p); err != nil {
		return nil, err
	}
	n := len(p.Widths) - 1
	if len(p.W) != n || len(p.B) != n {
		return nil, bad("%d weights, %d biases for %d layers", len(p.W), len(p.B), n)
	}
	m := &Model{widths: slices.Clone(p.Widths), mean: slices.Clone(p.Mean), std: slices.Clone(p.Std),
		seen: slices.Clone(p.Seen)}
	for l := range n {
		in, out := p.Widths[l], p.Widths[l+1]
		if len(p.W[l]) != in*out || len(p.B[l]) != out || !finite(p.W[l]) || !finite(p.B[l]) {
			return nil, bad("layer %d: %d weights, %d biases, want %d, %d finite", l, len(p.W[l]),
				len(p.B[l]), in*out, out)
		}
		m.layers = append(m.layers, layer{w: slices.Clone(p.W[l]), b: slices.Clone(p.B[l]), in: in, out: out})
	}
	return m, nil
}

// Kind is model.KindAE.
func (m *Model) Kind() model.Kind { return model.KindAE }

func weightName(l int) string { return "w" + strconv.Itoa(l) }
func biasName(l int) string   { return "b" + strconv.Itoa(l) }

// Sections are widths, mean, std, seen, then w<l>, b<l> per layer.
func (m *Model) Sections() []model.Section {
	dim := len(m.mean)
	widths := make([]int32, len(m.widths))
	for i, w := range m.widths {
		widths[i] = int32(w) //nolint:gosec // <= MaxWidth
	}
	f32 := func(name string, v []float32, shape ...int) model.Section {
		return model.Section{Kind: model.KindAE, Name: name, DType: model.F32, Shape: shape, F32: slices.Clone(v)}
	}
	secs := make([]model.Section, 0, 4+2*len(m.layers))
	secs = append(secs,
		model.Section{Kind: model.KindAE, Name: secWidths, DType: model.I32, Shape: []int{len(widths)}, I32: widths},
		f32(secMean, m.mean, dim), f32(secStd, m.std, dim),
		model.Section{Kind: model.KindAE, Name: secSeen, DType: model.U64, Shape: []int{dim}, U64: slices.Clone(m.seen)})
	for l, ly := range m.layers {
		secs = append(secs, f32(weightName(l), ly.w, ly.in, ly.out), f32(biasName(l), ly.b, ly.out))
	}
	return secs
}

func index(secs []model.Section) (map[string]*model.Section, error) {
	byName := make(map[string]*model.Section, len(secs))
	for i := range secs {
		s := &secs[i]
		if s.Kind != model.KindAE {
			return nil, bad("section %q has kind %v", s.Name, s.Kind)
		}
		if _, dup := byName[s.Name]; dup {
			return nil, bad("duplicate section %q", s.Name)
		}
		byName[s.Name] = s
	}
	return byName, nil
}

func widthsOf(byName map[string]*model.Section) ([]int, error) {
	ws, err := take(byName, secWidths, model.I32, -1)
	if err != nil {
		return nil, err
	}
	widths := make([]int, len(ws.I32))
	for i, w := range ws.I32 {
		widths[i] = int(w)
	}
	return widths, checkWidths(widths)
}

// Decode rebuilds a model from its sections, refusing any missing, duplicate, unknown or
// inconsistent one (model.ErrBounds).
func Decode(secs []model.Section) (model.Model, error) {
	byName, err := index(secs)
	if err != nil {
		return nil, err
	}
	p := Params{}
	if p.Widths, err = widthsOf(byName); err != nil {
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
	return New(&p)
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

// Reconstruct is values standardized (z) and the network's reconstruction of it (y).
func (m *Model) Reconstruct(values []float32) (z, y []float32) {
	z = make([]float32, len(m.mean))
	Standardize(z, values, m.mean, m.std)
	return z, m.forward(z)
}

func (m *Model) forward(x []float32) []float32 {
	for l, ly := range m.layers {
		y := make([]float32, ly.out)
		for o := range y {
			s := ly.b[o]
			for i := range ly.in {
				s += x[i] * ly.w[i*ly.out+o]
			}
			if l < len(m.layers)-1 {
				s = float32(math.Tanh(float64(s)))
			}
			y[o] = s
		}
		x = y
	}
	return x
}

// Score is the mean squared standardized reconstruction error; Reasons are the features with
// the largest squared errors, Weight = their share of the total.
func (m *Model) Score(s *model.Sample) (float64, []model.Reason) {
	var values []float32
	if s != nil {
		values = s.Vector.Values
	}
	z, y := m.Reconstruct(values)
	errs := make([]float64, len(z))
	total := 0.0
	for i := range z {
		d := float64(z[i] - y[i])
		e := d * d
		if math.IsNaN(e) || math.IsInf(e, 0) {
			e = errCap
		}
		errs[i] = e
		total += e
	}
	return total / float64(len(z)), m.reasons(errs, total)
}

func (m *Model) reasons(errs []float64, total float64) []model.Reason {
	if total <= 0 {
		return nil
	}
	idx := make([]int, len(errs))
	for i := range idx {
		idx[i] = i
	}
	slices.SortFunc(idx, func(a, b int) int { return cmp.Or(cmp.Compare(errs[b], errs[a]), cmp.Compare(a, b)) })
	var out []model.Reason
	for _, k := range idx[:min(maxReasons, len(idx))] {
		if errs[k] == 0 {
			break
		}
		out = append(out, model.Reason{Kind: model.ReasonFeature, Weight: errs[k] / total, Feature: k,
			Seen: m.seen[k]})
	}
	return out
}
