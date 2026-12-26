package densetrain

import (
	"math"
	"math/rand/v2"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/gomlx/gomlx/core/tensors"
	gmodel "github.com/gomlx/gomlx/ml/model"

	"github.com/Virgula0/app-listener/internal/forensics/features"
	"github.com/Virgula0/app-listener/internal/forensics/model"
	"github.com/Virgula0/app-listener/internal/forensics/model/dense"
)

var dim = len(features.Schema)

// labelled are n random episodes; class 1 has features 3 and 9 both positive, which neither
// shows alone.
func labelled(n int) (corpus []model.Sample, classes []float32) {
	r := rand.New(rand.NewPCG(1, 2))
	for range n {
		v := make([]float32, dim)
		for k := range v {
			v[k] = float32(r.NormFloat64())
		}
		c := float32(0)
		if v[3] > 0 && v[9] > 0 {
			c = 1
		}
		classes = append(classes, c)
		corpus = append(corpus, model.Sample{Vector: features.Vector{Schema: features.SchemaVersion, Values: v}})
	}
	return corpus, classes
}

func TestClasses_LearnsTwoConditions(t *testing.T) {
	corpus, classes := labelled(6000)
	c := &Config{Kind: model.KindClassifier, Hidden: []int{16}, Classes: classes[:5000], Weights: slices.Repeat([]float32{1}, 5000)}
	net, err := Fit(t.Context(), c, corpus[:5000], model.FitOptions{Seed: 7})
	if err != nil {
		t.Fatal(err)
	}
	right := 0
	for i := 5000; i < 6000; i++ {
		if _, y := net.Run(corpus[i].Vector.Values); y[0] > 0 == (classes[i] == 1) {
			right++
		}
	}
	if right < 820 {
		t.Errorf("%d of 1000 new episodes classified right; always answering 0 gives 750", right)
	}
}

func TestClasses_CountMismatchRefused(t *testing.T) {
	corpus, classes := labelled(40)
	for name, c := range map[string]*Config{
		"classes": {Kind: model.KindClassifier, Classes: classes[:39], Weights: classes},
		"weights": {Kind: model.KindClassifier, Classes: classes, Weights: classes[:39]},
	} {
		if _, err := Fit(t.Context(), c, corpus, model.FitOptions{}); err == nil {
			t.Errorf("%s: fitted", name)
		}
	}
}

// GoMLX's matmul sums in another order (and may fuse multiply-adds), so outputs agree to ε, not
// bit for bit.
const exportEps = 1e-5

func TestModelFile_GoMLXExportRoundTrip(t *testing.T) {
	corpus, classes := labelled(1500)
	for name, c := range map[string]*Config{
		"autoencoder": {Kind: model.KindAE, Hidden: []int{32, 8, 32}, Salt: 1},
		"classifier":  {Kind: model.KindClassifier, Hidden: []int{16}, Salt: 2, Classes: classes, Weights: slices.Repeat([]float32{1}, len(classes))},
	} {
		t.Run(name, func(t *testing.T) { exportRoundTrip(t, c, corpus) })
	}
}

func exportRoundTrip(t *testing.T, c *Config, corpus []model.Sample) {
	res, err := fit(t.Context(), c, corpus, model.FitOptions{Seed: 7})
	if err != nil {
		t.Fatal(err)
	}
	defer res.backend.Finalize()
	m, err := dense.Decode(c.Kind, c.outputs(), res.net.Sections())
	if err != nil {
		t.Fatal(err)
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
		z, y := m.Run(corpus[i].Vector.Values)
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
		for j := range c.outputs() {
			a, b := float64(want[i][j]), float64(got[i*c.outputs()+j])
			d := math.Abs(a - b)
			worst = max(worst, d)
			if d > exportEps*max(1, math.Abs(a)) {
				t.Fatalf("row %d col %d: evaluator %v, GoMLX %v", i, j, a, b)
			}
		}
	}
	t.Logf("max |evaluator - GoMLX| = %.3g", worst)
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

func TestTrain_LinksOnlyPureGoBackend(t *testing.T) {
	deps := listDeps(t, "", ".", "./internal/forensics/model/...")
	if bad := nativeBackends(deps); len(bad) > 0 {
		t.Fatalf("the build links native ML backends: %v", bad)
	}
	// Positive control: an empty list would pass the check above.
	if !slices.Contains(deps, "github.com/gomlx/compute/gobackend") {
		t.Fatal("the trainer does not link gobackend")
	}
}

func TestScorer_LinksNoGoMLX(t *testing.T) {
	for _, p := range listDeps(t, "", "./internal/forensics/model/ae", "./internal/forensics/model/classifier") {
		if strings.HasPrefix(p, "github.com/gomlx/") {
			t.Fatalf("the scorer links %s", p)
		}
	}
}
