package aetrain

import (
	"bytes"
	"context"
	"errors"
	"math"
	"math/rand/v2"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/gomlx/gomlx/core/tensors"
	gmodel "github.com/gomlx/gomlx/ml/model"

	"github.com/Virgula0/app-listener/internal/forensics/features"
	"github.com/Virgula0/app-listener/internal/forensics/model"
	"github.com/Virgula0/app-listener/internal/forensics/model/ae"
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
	res    *result
	err    error
}

const fixtureSeed = 7

func fitted(t *testing.T) (*manifold, []model.Sample, *result) {
	t.Helper()
	fixture.once.Do(func() {
		r := rand.New(rand.NewPCG(1, 2))
		fixture.man = newManifold(r)
		fixture.corpus = fixture.man.corpus(r, 1500)
		fixture.res, fixture.err = fit(context.Background(), fixture.corpus, model.FitOptions{Seed: fixtureSeed})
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
		raw, _ := res.model.Score(&corpus[i])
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
		if raw, _ := res.model.Score(&s); raw <= maxIn {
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
		_, why := res.model.Score(&s)
		if len(why) == 0 || why[0].Kind != model.ReasonFeature || why[0].Feature != k {
			t.Fatalf("feature %d shifted: reasons %+v", k, why)
		}
		if want := uint64(0); man.constant[k] && why[0].Seen != want {
			t.Errorf("feature %d is never non-zero in training, Seen %d", k, why[0].Seen)
		}
	}
}

// GoMLX's matmul sums in another order (and may fuse multiply-adds), so outputs agree to ε, not
// bit for bit.
const exportEps = 1e-5

func TestModelFile_GoMLXExportRoundTrip(t *testing.T) {
	_, corpus, res := fitted(t)
	m, ok := decoded(t, res.model).(*ae.Model)
	if !ok {
		t.Fatal("decoded model is not *ae.Model")
	}
	exe, err := gmodel.NewExec(res.backend, res.store, res.graphFn)
	if err != nil {
		t.Fatal(err)
	}
	defer exe.Finalize()
	const rows = 256
	flat := make([]float32, 0, rows*dim)
	var want [][]float32
	for i := range rows {
		z, y := m.Reconstruct(corpus[i].Vector.Values)
		flat = append(flat, z...)
		want = append(want, y)
	}
	outs, err := exe.Call(tensors.FromFlatDataAndDimensions(flat, rows, dim))
	if err != nil {
		t.Fatal(err)
	}
	got := tensors.MustCopyFlatData[float32](outs[0])
	worst := 0.0
	for i := range rows {
		for j := range dim {
			a, b := float64(want[i][j]), float64(got[i*dim+j])
			d := math.Abs(a - b)
			worst = max(worst, d)
			if d > exportEps*max(1, math.Abs(a)) {
				t.Fatalf("row %d col %d: evaluator %v, GoMLX %v", i, j, a, b)
			}
		}
	}
	t.Logf("max |evaluator - GoMLX| = %.3g", worst)
}

func TestAE_FitRoundTripScoresEqual(t *testing.T) {
	_, corpus, res := fitted(t)
	got := decoded(t, res.model)
	if got.Kind() != model.KindAE {
		t.Fatalf("kind %v", got.Kind())
	}
	for i := range 200 {
		a, wa := res.model.Score(&corpus[i])
		b, wb := got.Score(&corpus[i])
		if a != b || !slices.Equal(wa, wb) {
			t.Fatalf("sample %d: decoded %v %v, fitted %v %v", i, b, wb, a, wa)
		}
	}
	for _, s := range res.model.Sections() {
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
	if !bytes.Equal(encode(t, res.model), encode(t, again)) {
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
	if bytes.Equal(encode(t, res.model), encode(t, other)) {
		t.Error("another seed gave the same model")
	}
}

func TestAE_FitRefusesTinyOrMalformedCorpus(t *testing.T) {
	r := rand.New(rand.NewPCG(3, 3))
	man := newManifold(r)
	short := man.corpus(r, MinCorpus)
	short[3].Vector.Values = short[3].Vector.Values[:dim-1]
	nan := man.corpus(r, MinCorpus)
	nan[5].Vector.Values[2] = float32(math.NaN())
	for name, c := range map[string][]model.Sample{
		"empty": nil, "one": man.corpus(r, 1), "below min": man.corpus(r, MinCorpus-1),
		"short vector": short, "nan value": nan,
	} {
		if m, err := Fit(context.Background(), c, model.FitOptions{}); err == nil {
			t.Errorf("%s: fitted %v", name, m)
		}
	}
	// A constant corpus is degenerate but legal: every std sits at the floor and Score stays finite.
	same := make([]model.Sample, MinCorpus)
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

func listDeps(t *testing.T, tags string, pkgs ...string) []string {
	t.Helper()
	gomod, err := exec.Command("go", "env", "GOMOD").Output()
	if err != nil {
		t.Fatal(err)
	}
	args := append([]string{"list", "-deps", "-tags=" + tags}, pkgs...)
	cmd := exec.Command("go", args...)
	cmd.Dir = filepath.Dir(strings.TrimSpace(string(gomod)))
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("go list: %v", err)
	}
	return strings.Fields(string(out))
}

func nativeBackends(deps []string) []string {
	var bad []string
	for _, p := range deps {
		l := strings.ToLower(p)
		for _, w := range []string{"xla", "pjrt", "purego", "cuda", "onnx"} {
			if strings.Contains(l, w) {
				bad = append(bad, p)
				break
			}
		}
	}
	return bad
}

func TestTrain_DefaultBuildHasNoXLA(t *testing.T) {
	if bad := nativeBackends(listDeps(t, "", ".", "./internal/forensics/model/...")); len(bad) > 0 {
		t.Fatalf("default build links native ML backends: %v", bad)
	}
	// The detector's positive control: the opt-in build does link XLA.
	if len(nativeBackends(listDeps(t, "ml_xla", "./internal/forensics/model/ae/aetrain"))) == 0 {
		t.Fatal("the ml_xla build links no XLA package")
	}
}

func TestAE_ScorerLinksNoGoMLX(t *testing.T) {
	for _, p := range listDeps(t, "ml_xla", "./internal/forensics/model/ae") {
		if strings.HasPrefix(p, "github.com/gomlx/") {
			t.Fatalf("the scorer links %s", p)
		}
	}
}
