package aetrain

import (
	"bytes"
	"context"
	"errors"
	"math"
	"math/rand/v2"
	"slices"
	"sync"
	"testing"

	"github.com/Virgula0/app-listener/internal/forensics/features"
	"github.com/Virgula0/app-listener/internal/forensics/model"
	"github.com/Virgula0/app-listener/internal/forensics/model/ae"
	"github.com/Virgula0/app-listener/internal/forensics/model/dense/densetrain"
)

var dim = len(features.Schema)

// manifold draws samples whose varying columns are a tanh mix of latent dims; the constant
// columns stay 0, like the real vector's never-firing features.
type manifold struct {
	mix      [][]float64
	constant map[int]bool
}

const latent = 4

func newManifold(r *rand.Rand) *manifold {
	m := &manifold{mix: make([][]float64, latent), constant: map[int]bool{}}
	for i := range m.mix {
		m.mix[i] = make([]float64, dim)
		for j := range m.mix[i] {
			m.mix[i][j] = r.NormFloat64() * 0.5
		}
	}
	for j := 0; j < dim; j += 7 {
		m.constant[j] = true
	}
	return m
}

func (m *manifold) values(r *rand.Rand) []float32 {
	z := make([]float64, latent)
	for i := range z {
		z[i] = r.NormFloat64()
	}
	v := make([]float32, dim)
	for j := range v {
		if m.constant[j] {
			continue
		}
		s := 0.0
		for i := range z {
			s += z[i] * m.mix[i][j]
		}
		v[j] = float32(math.Tanh(s) + r.NormFloat64()*0.01)
	}
	return v
}

func sampleOf(v []float32) model.Sample {
	return model.Sample{Vector: features.Vector{Schema: features.SchemaVersion, Values: v}}
}

func (m *manifold) corpus(r *rand.Rand, n int) []model.Sample {
	out := make([]model.Sample, n)
	for i := range out {
		out[i] = sampleOf(m.values(r))
	}
	return out
}

var fixture struct {
	once   sync.Once
	man    *manifold
	corpus []model.Sample
	res    model.Model
	err    error
}

const fixtureSeed = 7

func fitted(t *testing.T) (*manifold, []model.Sample, model.Model) {
	t.Helper()
	fixture.once.Do(func() {
		r := rand.New(rand.NewPCG(1, 2))
		fixture.man = newManifold(r)
		fixture.corpus = fixture.man.corpus(r, 1500)
		fixture.res, fixture.err = Fit(context.Background(), fixture.corpus, model.FitOptions{Seed: fixtureSeed})
	})
	if fixture.err != nil {
		t.Fatal(fixture.err)
	}
	return fixture.man, fixture.corpus, fixture.res
}

func encode(t *testing.T, m model.Model) []byte {
	t.Helper()
	blob, err := model.Encode(&model.Container{Sections: m.Sections()})
	if err != nil {
		t.Fatal(err)
	}
	return blob
}

func decoded(t *testing.T, m model.Model) model.Model {
	t.Helper()
	c, err := model.Decode(encode(t, m))
	if err != nil {
		t.Fatal(err)
	}
	got, err := ae.Decode(c.Of(model.KindAE))
	if err != nil {
		t.Fatal(err)
	}
	return got
}

func TestAE_ReconstructionErrorRanksOutlier(t *testing.T) {
	man, corpus, res := fitted(t)
	maxIn := 0.0
	for i := range corpus {
		raw, _ := res.Score(&corpus[i])
		maxIn = max(maxIn, raw)
	}
	r := rand.New(rand.NewPCG(9, 9))
	for k := range 20 {
		v := make([]float32, dim)
		for j := range v {
			if !man.constant[j] {
				v[j] = float32(r.Float64()*1.6 - 0.8) // within the inliers' range, off the manifold
			}
		}
		s := sampleOf(v)
		if raw, _ := res.Score(&s); raw <= maxIn {
			t.Fatalf("outlier %d scores %v, within the training samples' max %v", k, raw, maxIn)
		}
	}
}

func TestAE_AttributionNamesFeature(t *testing.T) {
	man, _, res := fitted(t)
	r := rand.New(rand.NewPCG(10, 10))
	for _, k := range []int{1, 7, 30, dim - 2} {
		v := man.values(r)
		v[k] += 1.5
		s := sampleOf(v)
		_, why := res.Score(&s)
		if len(why) == 0 || why[0].Kind != model.ReasonFeature || why[0].Feature != k {
			t.Fatalf("feature %d shifted: reasons %+v", k, why)
		}
		if want := uint64(0); man.constant[k] && why[0].Seen != want {
			t.Errorf("feature %d is never non-zero in training, Seen %d", k, why[0].Seen)
		}
	}
}

func TestAE_FitRoundTripScoresEqual(t *testing.T) {
	_, corpus, res := fitted(t)
	got := decoded(t, res)
	if got.Kind() != model.KindAE {
		t.Fatalf("kind %v", got.Kind())
	}
	for i := range 200 {
		a, wa := res.Score(&corpus[i])
		b, wb := got.Score(&corpus[i])
		if a != b || !slices.Equal(wa, wb) {
			t.Fatalf("sample %d: decoded %v %v, fitted %v %v", i, b, wb, a, wa)
		}
	}
	for _, s := range res.Sections() {
		if s.Kind != model.KindAE {
			t.Errorf("section %q kind %v", s.Name, s.Kind)
		}
	}
}

func TestAE_FitDeterministic(t *testing.T) {
	_, corpus, res := fitted(t)
	again, err := Fit(context.Background(), corpus, model.FitOptions{Seed: fixtureSeed})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(encode(t, res), encode(t, again)) {
		t.Fatal("two fits with the same seed encode differently")
	}
	par := model.FitOptions{Seed: fixtureSeed, Workers: 2}
	a, err := Fit(context.Background(), corpus, par)
	if err != nil {
		t.Fatal(err)
	}
	b, err := Fit(context.Background(), corpus, par)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(encode(t, a), encode(t, b)) {
		t.Fatal("two 2-worker fits with the same seed encode differently")
	}
	other, err := Fit(context.Background(), corpus, model.FitOptions{Seed: fixtureSeed + 1})
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(encode(t, res), encode(t, other)) {
		t.Error("another seed gave the same model")
	}
}

func TestAE_FitRefusesTinyOrMalformedCorpus(t *testing.T) {
	r := rand.New(rand.NewPCG(3, 3))
	man := newManifold(r)
	short := man.corpus(r, densetrain.MinCorpus)
	short[3].Vector.Values = short[3].Vector.Values[:dim-1]
	nan := man.corpus(r, densetrain.MinCorpus)
	nan[5].Vector.Values[2] = float32(math.NaN())
	for name, c := range map[string][]model.Sample{
		"empty": nil, "one": man.corpus(r, 1), "below min": man.corpus(r, densetrain.MinCorpus-1),
		"short vector": short, "nan value": nan,
	} {
		if m, err := Fit(context.Background(), c, model.FitOptions{}); err == nil {
			t.Errorf("%s: fitted %v", name, m)
		}
	}
	// A constant corpus is degenerate but legal: every std sits at the floor and Score stays finite.
	same := make([]model.Sample, densetrain.MinCorpus)
	for i := range same {
		same[i] = sampleOf(make([]float32, dim))
	}
	m, err := Fit(context.Background(), same, model.FitOptions{})
	if err != nil {
		t.Fatal(err)
	}
	probe := sampleOf(man.values(r))
	if raw, _ := m.Score(&probe); math.IsNaN(raw) || math.IsInf(raw, 0) || raw <= 0 {
		t.Fatalf("constant corpus model scores %v", raw)
	}
}

func TestAE_FitHonoursCancel(t *testing.T) {
	r := rand.New(rand.NewPCG(4, 4))
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := Fit(ctx, newManifold(r).corpus(r, 500), model.FitOptions{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("got %v, want context.Canceled", err)
	}
}
