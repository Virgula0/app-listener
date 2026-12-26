// Package classifier recognizes episodes like the attacks it was shown: the findings the user marked
// malicious and the scripted attacks (package attacks). A small dense network gives the probability.
// It links no ML library; package classifiertrain fits it.
package classifier

import (
	"fmt"
	"math"
	"slices"

	"github.com/Virgula0/app-listener/internal/forensics/features"
	"github.com/Virgula0/app-listener/internal/forensics/model"
	"github.com/Virgula0/app-listener/internal/forensics/model/dense"
)

// MaxGroups bounds the attack groups a model can name.
const MaxGroups = 128

const (
	secBase   = "base"
	secGroups = "groups"
	secLikely = "likeness"
)

// maxReasons features are named, after the attack it looks like.
const maxReasons = 5

var _ model.Decoder = Decode

// Params are the network (one output, the logit of "malicious"), the mean harmless episode a feature
// is compared with, and each attack group's mean episode, all standardized.
type Params struct {
	Net    *dense.Net
	Base   []float32
	Groups []int32
	Likely []float32 // len(Groups) rows of the features
}

type Model struct{ p Params }

func bad(format string, a ...any) error {
	return fmt.Errorf("%w: classifier: %s", model.ErrBounds, fmt.Sprintf(format, a...))
}

// New validates p.
func New(p *Params) (*Model, error) {
	dim := len(features.Schema)
	switch {
	case len(p.Base) != dim:
		return nil, bad("%d base values", len(p.Base))
	case len(p.Groups) == 0 || len(p.Groups) > MaxGroups || len(p.Likely) != len(p.Groups)*dim:
		return nil, bad("%d groups, %d values", len(p.Groups), len(p.Likely))
	}
	for i, g := range p.Groups {
		if g < 0 || g >= MaxGroups || i > 0 && g <= p.Groups[i-1] {
			return nil, bad("group %d is %d", i, g)
		}
	}
	return &Model{*p}, nil
}

func (m *Model) Kind() model.Kind { return model.KindClassifier }

func (m *Model) Sections() []model.Section {
	dim, n := len(features.Schema), len(m.p.Groups)
	return append(m.p.Net.Sections(),
		model.Section{Kind: model.KindClassifier, Name: secBase, DType: model.F32, Shape: []int{dim}, F32: slices.Clone(m.p.Base)},
		model.Section{Kind: model.KindClassifier, Name: secGroups, DType: model.I32, Shape: []int{n}, I32: slices.Clone(m.p.Groups)},
		model.Section{Kind: model.KindClassifier, Name: secLikely, DType: model.F32, Shape: []int{n, dim},
			F32: slices.Clone(m.p.Likely)})
}

// Decode rebuilds a model from its sections (model.ErrBounds).
func Decode(secs []model.Section) (model.Model, error) {
	var p Params
	var net []model.Section
	seen := map[string]bool{}
	for i := range secs {
		s := &secs[i]
		into, dt := &p.Base, model.F32
		switch s.Name {
		case secBase:
		case secLikely:
			into = &p.Likely
		case secGroups:
			into, dt = nil, model.I32
		default:
			net = append(net, *s)
			continue
		}
		if seen[s.Name] || s.DType != dt || s.Kind != model.KindClassifier {
			return nil, bad("section %q", s.Name)
		}
		seen[s.Name] = true
		if into == nil {
			p.Groups = s.I32
		} else {
			*into = s.F32
		}
	}
	var err error
	if p.Net, err = dense.Decode(model.KindClassifier, 1, net); err != nil {
		return nil, err
	}
	m, err := New(&p)
	if err != nil {
		return nil, err
	}
	return m, nil
}

// Score is the probability, 0 to 1, that s is an attack; its reasons, given from model.Plausible on, are
// the attack group it looks most like, then the features that set it apart from a harmless episode.
func (m *Model) Score(s *model.Sample) (float64, []model.Reason) {
	var values []float32
	if s != nil {
		values = s.Vector.Values
	}
	z, y := m.p.Net.Run(values)
	logit := float64(y[0])
	p := 1 / (1 + math.Exp(-logit))
	if math.IsNaN(p) {
		p = 1 // a value that breaks the network must not hide its episode
	}
	if p < model.Plausible {
		return p, nil
	}
	return p, append([]model.Reason{{Kind: model.ReasonExample, Weight: 1, Example: m.nearest(z)}}, m.features(z, logit)...)
}

func (m *Model) nearest(z []float32) int {
	best, at := math.Inf(1), 0
	for g := range m.p.Groups {
		d := 0.0
		for k, x := range m.p.Likely[g*len(z) : (g+1)*len(z)] {
			e := float64(z[k] - x)
			d += e * e
		}
		if d < best {
			best, at = d, g
		}
	}
	return int(m.p.Groups[at])
}

// features weighs each feature by how far the score falls once it has the harmless episodes' mean.
func (m *Model) features(z []float32, logit float64) []model.Reason {
	falls := make([]float64, len(z))
	for k, x := range z {
		if x == m.p.Base[k] {
			continue
		}
		z[k] = m.p.Base[k]
		falls[k] = max(logit-float64(m.p.Net.Forward(z)[0]), 0)
		z[k] = x
	}
	why := m.p.Net.Reasons(falls)
	why = why[:min(len(why), maxReasons)]
	for i := range why {
		why[i].Seen = 0 // counted over the examples, not the baseline the reasons state
	}
	return why
}
