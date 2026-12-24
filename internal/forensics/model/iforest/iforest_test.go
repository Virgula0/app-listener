package iforest

import (
	"bytes"
	"context"
	"errors"
	"math"
	"math/rand/v2"
	"testing"

	"github.com/Virgula0/app-listener/internal/forensics/features"
	"github.com/Virgula0/app-listener/internal/forensics/model"
)

var nf = len(features.Schema)

func sampleOf(v []float32) model.Sample {
	return model.Sample{Vector: features.Vector{Schema: features.SchemaVersion, Values: v}}
}

// manifold is n episodes on a 2-D plane embedded in the feature space, plus small noise.
func manifold(rng *rand.Rand, n int) []model.Sample {
	a, b := make([]float32, nf), make([]float32, nf)
	for j := range nf {
		a[j], b[j] = float32(rng.NormFloat64()), float32(rng.NormFloat64())
	}
	out := make([]model.Sample, n)
	for i := range out {
		u, w := rng.Float64(), rng.Float64()
		v := make([]float32, nf)
		for j := range v {
			v[j] = float32(u)*a[j] + float32(w)*b[j] + float32(0.01*rng.NormFloat64())
		}
		out[i] = sampleOf(v)
	}
	return out
}

func gaussian(rng *rand.Rand, n int) []model.Sample {
	out := make([]model.Sample, n)
	for i := range out {
		v := make([]float32, nf)
		for j := range v {
			v[j] = float32(rng.NormFloat64())
		}
		out[i] = sampleOf(v)
	}
	return out
}

func fit(t *testing.T, corpus []model.Sample, seed uint64, workers int) *Forest {
	t.Helper()
	m, err := Fit(context.Background(), corpus, model.FitOptions{Seed: seed, Workers: workers})
	if err != nil {
		t.Fatal(err)
	}
	return m.(*Forest)
}

func encode(t *testing.T, m model.Model) []byte {
	t.Helper()
	b, err := model.Encode(&model.Container{Sections: m.Sections()})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestIForest_OutlierRanksFirst(t *testing.T) {
	rng := rand.New(rand.NewPCG(1, 2))
	corpus := manifold(rng, 600)
	out := make([]float32, nf)
	for j := range out {
		out[j] = float32(4 * rng.NormFloat64())
	}
	outlier := sampleOf(out)
	f1, f2 := fit(t, corpus, 7, 1), fit(t, corpus, 7, 1)
	top, _ := f1.Score(&outlier)
	for i := range corpus {
		if s, _ := f1.Score(&corpus[i]); s >= top {
			t.Fatalf("corpus[%d] scores %v >= outlier %v", i, s, top)
		}
	}
	if s, _ := f2.Score(&outlier); s != top {
		t.Fatalf("second fit scores outlier %v, first %v", s, top)
	}
}

func TestIForest_AttributionNamesFeature(t *testing.T) {
	rng := rand.New(rand.NewPCG(3, 4))
	corpus := gaussian(rng, 1000)
	forests := make([]*Forest, 8)
	for i := range forests {
		forests[i] = fit(t, corpus, uint64(i), 2)
	}
	for _, k := range []int{0, 37, nf - 1} {
		v := make([]float32, nf)
		v[k] = 12
		s := sampleOf(v)
		var why []model.Reason
		missed := 0
		for _, f := range forests {
			_, r := f.Score(&s)
			if len(r) == 0 || r[0].Kind != model.ReasonFeature || r[0].Feature != k {
				missed++ // one forest in 50 has no split that isolates one column of 82
				continue
			}
			why = r
		}
		if missed > 1 {
			t.Fatalf("k=%d: %d of %d forests don't name it", k, missed, len(forests))
		}
		if why[0].Seen != 0 {
			t.Fatalf("k=%d: value past every training value has Seen %d", k, why[0].Seen)
		}
		if len(why) > maxReasons {
			t.Fatalf("%d reasons", len(why))
		}
		for i := 1; i < len(why); i++ {
			if why[i].Weight > why[i-1].Weight {
				t.Fatalf("reasons not sorted: %+v", why)
			}
		}
	}
}

func TestIForest_SeenCountsTail(t *testing.T) {
	corpus := make([]model.Sample, 500)
	for i := range corpus {
		v := make([]float32, nf)
		v[5] = float32(i)
		corpus[i] = sampleOf(v)
	}
	f := fit(t, corpus, 1, 1)
	for _, c := range []struct {
		x    float32
		want uint64
	}{{499, 1}, {495, 5}, {0, 1}, {3, 4}, {500, 0}, {-1, 0}} {
		if got := f.seen(5, c.x); got != c.want {
			t.Errorf("seen(%v) = %d, want %d", c.x, got, c.want)
		}
	}
	if got := f.seen(5, 250); got < 200 || got > 251 {
		t.Errorf("seen(median) = %d, want a lower bound near 250", got)
	}
}

func TestIForest_RoundTrip(t *testing.T) {
	rng := rand.New(rand.NewPCG(5, 6))
	corpus := gaussian(rng, 300)
	f := fit(t, corpus, 9, 3)
	c, err := model.Decode(encode(t, f))
	if err != nil {
		t.Fatal(err)
	}
	g, err := Decode(c.Of(model.KindIForest))
	if err != nil {
		t.Fatal(err)
	}
	probe := append(gaussian(rng, 20), corpus[:20]...)
	for i := range probe {
		a, ra := f.Score(&probe[i])
		b, rb := g.Score(&probe[i])
		if a != b || len(ra) != len(rb) {
			t.Fatalf("sample %d: %v %v vs %v %v", i, a, ra, b, rb)
		}
		for k := range ra {
			if ra[k] != rb[k] {
				t.Fatalf("sample %d reason %d: %+v vs %+v", i, k, ra[k], rb[k])
			}
		}
	}
	if g.Kind() != model.KindIForest {
		t.Fatal(g.Kind())
	}
}

func TestIForest_Deterministic(t *testing.T) {
	rng := rand.New(rand.NewPCG(7, 8))
	corpus := gaussian(rng, 400)
	a := encode(t, fit(t, corpus, 42, 1))
	if b := encode(t, fit(t, corpus, 42, 1)); !bytes.Equal(a, b) {
		t.Fatal("same seed, different bytes")
	}
	if b := encode(t, fit(t, corpus, 42, 8)); !bytes.Equal(a, b) {
		t.Fatal("Workers changed the model")
	}
	if b := encode(t, fit(t, corpus, 43, 1)); bytes.Equal(a, b) {
		t.Fatal("another seed gave the same forest")
	}
}

func TestIForest_TinyCorpus(t *testing.T) {
	for n := range 2 {
		if _, err := Fit(context.Background(), gaussian(rand.New(rand.NewPCG(1, 1)), n), model.FitOptions{}); err == nil {
			t.Fatalf("n=%d: no error", n)
		}
	}
	same := []model.Sample{sampleOf(make([]float32, nf)), sampleOf(make([]float32, nf))}
	f := fit(t, same, 0, 0)
	s, why := f.Score(&same[0])
	if s != 0.5 || len(why) != 0 {
		t.Fatalf("constant corpus: %v %v", s, why)
	}
	short := sampleOf(make([]float32, 3))
	if s, _ := f.Score(&short); math.IsNaN(s) {
		t.Fatal("NaN on a short vector")
	}
	nan := gaussian(rand.New(rand.NewPCG(1, 1)), 4)
	nan[2].Vector.Values[1] = float32(math.NaN())
	if _, err := Fit(context.Background(), nan, model.FitOptions{}); err == nil {
		t.Fatal("non-finite feature accepted")
	}
	wrong := []model.Sample{sampleOf(make([]float32, 3)), sampleOf(make([]float32, 3))}
	if _, err := Fit(context.Background(), wrong, model.FitOptions{}); err == nil {
		t.Fatal("short vectors accepted")
	}
}

func TestIForest_FitHonoursCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := Fit(ctx, gaussian(rand.New(rand.NewPCG(1, 1)), 50), model.FitOptions{Workers: 2})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v", err)
	}
}

func TestDecode_RejectsInconsistentSections(t *testing.T) {
	f := fit(t, gaussian(rand.New(rand.NewPCG(9, 9)), 100), 1, 1)
	firstInternal := func(secs []model.Section) int {
		for i, v := range find(secs, secFeature).I32 {
			if v >= 0 {
				return i
			}
		}
		t.Fatal("no internal node")
		return 0
	}
	cases := map[string]func([]model.Section) []model.Section{
		"missing section": func(s []model.Section) []model.Section { return s[1:] },
		"duplicate section": func(s []model.Section) []model.Section {
			return append(s, s[0])
		},
		"unknown section": func(s []model.Section) []model.Section {
			return append(s, i32("extra", []int32{1}))
		},
		"wrong kind": func(s []model.Section) []model.Section {
			s[0].Kind = model.KindAE
			return s
		},
		"feature out of range": func(s []model.Section) []model.Section {
			find(s, secFeature).I32[firstInternal(s)] = int32(nf)
			return s
		},
		"child backward": func(s []model.Section) []model.Section {
			i := firstInternal(s)
			find(s, secLeft).I32[i] = int32(i)
			return s
		},
		"child outside tree": func(s []model.Section) []model.Section {
			i := firstInternal(s)
			find(s, secRight).I32[i] = find(s, secTree).I32[1]
			return s
		},
		"tree offset past the nodes": func(s []model.Section) []model.Section {
			find(s, secTree).I32[1] = 1 << 30
			return s
		},
		"shared child": func(s []model.Section) []model.Section {
			i := firstInternal(s)
			find(s, secRight).I32[i] = find(s, secLeft).I32[i]
			return s
		},
		"leaf with child": func(s []model.Section) []model.Section {
			for i, v := range find(s, secFeature).I32 {
				if v < 0 {
					find(s, secLeft).I32[i] = int32(i + 1)
					break
				}
			}
			return s
		},
		"sizes disagree": func(s []model.Section) []model.Section {
			find(s, secSize).I32[firstInternal(s)]++
			return s
		},
		"short node array": func(s []model.Section) []model.Section {
			sp := find(s, secSplit)
			sp.F32 = sp.F32[1:]
			sp.Shape = []int{len(sp.F32)}
			return s
		},
		"bad offsets": func(s []model.Section) []model.Section {
			find(s, secTree).I32[1] = find(s, secTree).I32[2]
			return s
		},
		"wrong feature count": func(s []model.Section) []model.Section {
			find(s, secMeta).I32[2] = 5
			return s
		},
		"psi 1": func(s []model.Section) []model.Section {
			find(s, secMeta).I32[0] = 1
			return s
		},
		"grid shape": func(s []model.Section) []model.Section {
			q := find(s, secQuantile)
			q.Shape = []int{q.Shape[1], q.Shape[0]}
			return s
		},
		"grid unsorted": func(s []model.Section) []model.Section {
			q := find(s, secQuantile).F32
			q[0] = q[1] + 1
			return s
		},
		"rank past corpus": func(s []model.Section) []model.Section {
			r := find(s, secRank).I32
			r[len(r)-1] = 1 << 20
			return s
		},
	}
	if _, err := Decode(clone(f.Sections())); err != nil {
		t.Fatalf("intact sections refused: %v", err)
	}
	for name, mut := range cases {
		if _, err := Decode(mut(clone(f.Sections()))); !errors.Is(err, model.ErrBounds) {
			t.Errorf("%s: err = %v", name, err)
		}
	}
}

func find(secs []model.Section, name string) *model.Section {
	for i := range secs {
		if secs[i].Name == name {
			return &secs[i]
		}
	}
	return nil
}

func clone(secs []model.Section) []model.Section {
	out := make([]model.Section, len(secs))
	for i, s := range secs {
		s.Shape = append([]int(nil), s.Shape...)
		s.I32 = append([]int32(nil), s.I32...)
		s.F32 = append([]float32(nil), s.F32...)
		out[i] = s
	}
	return out
}
