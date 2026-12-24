package ae

import (
	"errors"
	"math"
	"math/rand/v2"
	"slices"
	"testing"

	"github.com/Virgula0/app-listener/internal/forensics/features"
	"github.com/Virgula0/app-listener/internal/forensics/model"
	"github.com/Virgula0/app-listener/internal/forensics/model/dense"
)

var dim = len(features.Schema)

func randParams(r *rand.Rand, widths []int) dense.Params {
	p := dense.Params{Widths: widths, Mean: make([]float32, dim), Std: make([]float32, dim), Seen: make([]uint64, dim)}
	for i := range dim {
		p.Mean[i] = float32(r.NormFloat64())
		p.Std[i] = float32(0.5 + r.Float64())
		p.Seen[i] = r.Uint64N(100)
	}
	for l := 0; l+1 < len(widths); l++ {
		w := make([]float32, widths[l]*widths[l+1])
		for i := range w {
			w[i] = float32(r.NormFloat64() * 0.2)
		}
		b := make([]float32, widths[l+1])
		for i := range b {
			b[i] = float32(r.NormFloat64() * 0.1)
		}
		p.W, p.B = append(p.W, w), append(p.B, b)
	}
	return p
}

func randModel(t *testing.T, seed uint64) *Model {
	t.Helper()
	p := randParams(rand.New(rand.NewPCG(seed, 1)), []int{dim, 16, 4, 16, dim})
	m, err := New(&p)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func randSample(r *rand.Rand) model.Sample {
	v := make([]float32, dim)
	for i := range v {
		v[i] = float32(r.NormFloat64())
	}
	return model.Sample{Vector: features.Vector{Schema: features.SchemaVersion, Values: v}}
}

func section(secs []model.Section, name string) int {
	return slices.IndexFunc(secs, func(s model.Section) bool { return s.Name == name })
}

func cloneSections(secs []model.Section) []model.Section {
	out := make([]model.Section, len(secs))
	for i, s := range secs {
		s.Shape = slices.Clone(s.Shape)
		s.F32, s.I32, s.U64 = slices.Clone(s.F32), slices.Clone(s.I32), slices.Clone(s.U64)
		out[i] = s
	}
	return out
}

func TestDecode_RejectsInconsistentSections(t *testing.T) {
	good := randModel(t, 1).Sections()
	if _, err := Decode(cloneSections(good)); err != nil {
		t.Fatalf("good sections refused: %v", err)
	}
	cases := map[string]func([]model.Section) []model.Section{
		"missing w1": func(s []model.Section) []model.Section { return slices.Delete(s, section(s, "w1"), section(s, "w1")+1) },
		"missing std": func(s []model.Section) []model.Section {
			return slices.Delete(s, section(s, "std"), section(s, "std")+1)
		},
		"duplicate b0": func(s []model.Section) []model.Section { return append(s, s[section(s, "b0")]) },
		"unknown name": func(s []model.Section) []model.Section {
			x := s[section(s, "b0")]
			x.Name = "b9"
			return append(s, x)
		},
		"other kind": func(s []model.Section) []model.Section { s[0].Kind = model.KindIForest; return s },
		"input width != schema": func(s []model.Section) []model.Section {
			s[section(s, "widths")].I32[0] = int32(dim - 1) //nolint:gosec // test
			return s
		},
		"output width != schema": func(s []model.Section) []model.Section {
			w := s[section(s, "widths")].I32
			w[len(w)-1]++
			return s
		},
		"hidden width out of range": func(s []model.Section) []model.Section {
			s[section(s, "widths")].I32[1] = dense.MaxWidth + 1
			return s
		},
		"zero hidden width": func(s []model.Section) []model.Section {
			s[section(s, "widths")].I32[2] = 0
			return s
		},
		"too deep": func(s []model.Section) []model.Section {
			w := &s[section(s, "widths")]
			w.I32 = make([]int32, dense.MaxLayers+2)
			for i := range w.I32 {
				w.I32[i] = int32(dim) //nolint:gosec // test
			}
			w.Shape = []int{len(w.I32)}
			return s
		},
		"w shape disagrees with widths": func(s []model.Section) []model.Section {
			w := &s[section(s, "w1")]
			w.Shape = []int{w.Shape[1], w.Shape[0]}
			return s
		},
		"w data short": func(s []model.Section) []model.Section {
			w := &s[section(s, "w2")]
			w.F32 = w.F32[:len(w.F32)-1]
			return s
		},
		"b wrong length": func(s []model.Section) []model.Section {
			b := &s[section(s, "b3")]
			b.F32 = append(b.F32, 0)
			b.Shape = []int{len(b.F32)}
			return s
		},
		"wrong dtype": func(s []model.Section) []model.Section {
			m := &s[section(s, "mean")]
			m.DType, m.F64, m.F32 = model.F64, make([]float64, len(m.F32)), nil
			return s
		},
		"std below floor": func(s []model.Section) []model.Section {
			s[section(s, "std")].F32[5] = dense.StdFloor / 2
			return s
		},
		"nan weight": func(s []model.Section) []model.Section {
			s[section(s, "w0")].F32[3] = float32(math.NaN())
			return s
		},
		"seen wrong length": func(s []model.Section) []model.Section {
			x := &s[section(s, "seen")]
			x.U64, x.Shape = x.U64[:3], []int{3}
			return s
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := Decode(mutate(cloneSections(good)))
			if !errors.Is(err, model.ErrBounds) {
				t.Fatalf("got %v, want ErrBounds", err)
			}
			t.Log(err)
		})
	}
}

func TestAE_SectionsRoundTripScoresEqual(t *testing.T) {
	m := randModel(t, 2)
	blob, err := model.Encode(&model.Container{Sections: m.Sections()})
	if err != nil {
		t.Fatal(err)
	}
	c, err := model.Decode(blob)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Decode(c.Of(model.KindAE))
	if err != nil {
		t.Fatal(err)
	}
	r := rand.New(rand.NewPCG(3, 4))
	for range 50 {
		s := randSample(r)
		a, wa := m.Score(&s)
		b, wb := got.Score(&s)
		if a != b || !slices.Equal(wa, wb) {
			t.Fatalf("decoded model scores %v %v, fitted %v %v", b, wb, a, wa)
		}
	}
	for _, s := range m.Sections() {
		if s.Kind != model.KindAE {
			t.Errorf("section %q kind %v", s.Name, s.Kind)
		}
	}
}

func TestAE_ScoreReasonsBoundedAndSorted(t *testing.T) {
	m := randModel(t, 5)
	s := randSample(rand.New(rand.NewPCG(6, 7)))
	raw, why := m.Score(&s)
	if raw <= 0 || math.IsInf(raw, 0) || math.IsNaN(raw) {
		t.Fatalf("raw %v", raw)
	}
	if len(why) == 0 || len(why) > 8 {
		t.Fatalf("%d reasons", len(why))
	}
	secs := m.Sections()
	seen := secs[section(secs, "seen")].U64
	sum := 0.0
	for i, r := range why {
		if r.Kind != model.ReasonFeature || r.Feature < 0 || r.Feature >= dim {
			t.Fatalf("reason %+v", r)
		}
		if i > 0 && r.Weight > why[i-1].Weight {
			t.Fatalf("reasons not sorted: %+v", why)
		}
		if r.Seen != seen[r.Feature] {
			t.Fatalf("reason %d Seen %d, want %d", i, r.Seen, seen[r.Feature])
		}
		sum += r.Weight
	}
	if sum > 1+1e-9 {
		t.Fatalf("weights sum to %v > 1", sum)
	}
}

func TestAE_ScoreFiniteOnHostileInput(t *testing.T) {
	m := randModel(t, 8)
	big := make([]float32, dim)
	for i := range big {
		big[i] = math.MaxFloat32
	}
	nan := slices.Clone(big)
	nan[0] = float32(math.NaN())
	for name, v := range map[string][]float32{"huge": big, "nan": nan, "short": {1}, "empty": nil} {
		s := model.Sample{Vector: features.Vector{Values: v}}
		raw, why := m.Score(&s)
		if math.IsNaN(raw) || math.IsInf(raw, 0) {
			t.Errorf("%s: raw %v", name, raw)
		}
		for _, r := range why {
			if math.IsNaN(r.Weight) || math.IsInf(r.Weight, 0) {
				t.Errorf("%s: weight %v", name, r.Weight)
			}
		}
	}
	if raw, _ := m.Score(nil); math.IsNaN(raw) {
		t.Errorf("nil sample: %v", raw)
	}
}
