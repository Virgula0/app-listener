package ae

import (
	"math"

	"github.com/Virgula0/app-listener/internal/forensics/features"
	"github.com/Virgula0/app-listener/internal/forensics/model"
	"github.com/Virgula0/app-listener/internal/forensics/model/dense"
)

// errCap replaces a non-finite per-feature error: a network's outputs of them still sum finite.
const errCap = 1e300

var _ model.Decoder = Decode

// Model is a fitted autoencoder; Score is its mean squared reconstruction error in standardized
// space.
type Model struct{ net *dense.Net }

// New validates p and builds its model.
func New(p *dense.Params) (*Model, error) {
	net, err := dense.New(model.KindAE, len(features.Schema), p)
	if err != nil {
		return nil, err
	}
	return &Model{net}, nil
}

// Decode rebuilds a model from its sections (model.ErrBounds).
func Decode(secs []model.Section) (model.Model, error) {
	net, err := dense.Decode(model.KindAE, len(features.Schema), secs)
	if err != nil {
		return nil, err
	}
	return &Model{net}, nil
}

// Kind is model.KindAE.
func (m *Model) Kind() model.Kind { return model.KindAE }

func (m *Model) Sections() []model.Section { return m.net.Sections() }

// Score is the mean squared standardized reconstruction error; Reasons are the features with
// the largest squared errors, Weight = their share of the total.
func (m *Model) Score(s *model.Sample) (float64, []model.Reason) {
	var values []float32
	if s != nil {
		values = s.Vector.Values
	}
	z, y := m.net.Run(values)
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
	return total / float64(len(z)), m.net.Reasons(errs)
}
