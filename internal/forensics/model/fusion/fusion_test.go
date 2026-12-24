package fusion

import (
	"bytes"
	"errors"
	"math"
	"testing"

	"github.com/Virgula0/app-listener/internal/forensics/model"
)

func training() map[model.Kind][]float64 {
	r, m, f := make([]float64, 1000), make([]float64, 1000), make([]float64, 1000)
	for i := range 1000 {
		r[999-i] = float64(i)    // 0..999, unsorted on purpose
		m[i] = float64(i) / 1000 // 0..0.999
		f[i] = 0.3 + float64(i)*1e-4
	}
	return map[model.Kind][]float64{model.KindRarity: r, model.KindMarkov: m, model.KindIForest: f}
}

func mustFit(t *testing.T, raw map[model.Kind][]float64) *Fusion {
	t.Helper()
	f, err := Fit(raw)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func pct(t *testing.T, f *Fusion, k model.Kind, raw float64) float64 {
	t.Helper()
	p, ok := f.Percentile(k, raw)
	if !ok {
		t.Fatalf("kind %v missing", k)
	}
	return p
}

func TestFusion_MaxOfPercentiles(t *testing.T) {
	raw := training()
	f := mustFit(t, raw)
	if p := pct(t, f, model.KindRarity, 500); math.Abs(p-0.5) > 0.002 {
		t.Fatalf("rarity 500 -> %v, want ~0.5", p)
	}
	in := map[model.Kind]float64{model.KindRarity: 500, model.KindMarkov: 0.9, model.KindIForest: 0.35}
	score, by := f.Fuse(in)
	if by != model.KindMarkov || score != pct(t, f, model.KindMarkov, 0.9) {
		t.Fatalf("Fuse = %v by %v", score, by)
	}
	if math.Abs(score-0.9) > 0.002 {
		t.Fatalf("markov 0.9 -> %v, want ~0.9", score)
	}
	in[model.KindIForest] = 0.3999
	if score, by = f.Fuse(in); by != model.KindIForest {
		t.Fatalf("Fuse = %v by %v, want iforest", score, by)
	}
	trainMax := 0.0
	for k, xs := range raw {
		for _, x := range xs {
			trainMax = max(trainMax, pct(t, f, k, x))
		}
	}
	for k, xs := range raw {
		top := xs[0]
		for _, x := range xs {
			top = max(top, x)
		}
		for _, past := range []float64{math.Nextafter(top, math.Inf(1)), top + 1, top * 1e6} {
			if p := pct(t, f, k, past); p <= trainMax || p >= 1 {
				t.Fatalf("%v: raw %v past max -> %v, training max percentile %v", k, past, p, trainMax)
			}
		}
		if p, q := pct(t, f, k, top+1), pct(t, f, k, top+2); q <= p {
			t.Fatalf("%v: tail not increasing: %v, %v", k, p, q)
		}
		if p := pct(t, f, k, -1e9); p != 0 {
			t.Fatalf("%v: below min -> %v", k, p)
		}
	}
	if score, by := f.Fuse(map[model.Kind]float64{model.KindAE: 1e9}); score != 0 || by != 0 {
		t.Fatalf("kind outside the table: %v by %v", score, by)
	}
}

func TestFusion_BrokenModelIsMostAnomalous(t *testing.T) {
	f := mustFit(t, training())
	for _, bad := range []float64{math.NaN(), math.Inf(1), math.Inf(-1)} {
		score, by := f.Fuse(map[model.Kind]float64{model.KindRarity: 999, model.KindMarkov: bad})
		if score != 1 || by != model.KindMarkov {
			t.Fatalf("raw %v: Fuse = %v by %v, want 1 by markov", bad, score, by)
		}
	}
}

func TestFusion_TiesAndConstantTraining(t *testing.T) {
	zeros := make([]float64, 100)
	for i := 90; i < 100; i++ {
		zeros[i] = 1
	}
	f := mustFit(t, map[model.Kind][]float64{model.KindRarity: zeros, model.KindAE: {2}})
	if p := pct(t, f, model.KindRarity, 0); p != 0 {
		t.Fatalf("90%% zeros: p(0) = %v, want 0: nothing is below", p)
	}
	if p := pct(t, f, model.KindRarity, 1); math.Abs(p-0.9) > 0.02 {
		t.Fatalf("ten tied at the top: p(1) = %v, want ~0.9: a habit is not the rarest", p)
	}
	if p := pct(t, f, model.KindRarity, 1.1); p <= 100.0/101 {
		t.Fatalf("past the tie: p = %v", p)
	}
	if p := pct(t, f, model.KindAE, 2); p != 0 {
		t.Fatalf("single raw: p(raw) = %v, want 0", p)
	}
	if p := pct(t, f, model.KindAE, 2.5); p <= 0.5 || p >= 1 {
		t.Fatalf("single raw: p(past) = %v", p)
	}
	if p := pct(t, f, model.KindAE, 1); p != 0 {
		t.Fatalf("single raw: p(below) = %v", p)
	}
}

func TestFusion_FitRefuses(t *testing.T) {
	for name, raw := range map[string]map[model.Kind][]float64{
		"empty":       {},
		"no raws":     {model.KindRarity: nil},
		"nan raw":     {model.KindRarity: {1, math.NaN()}},
		"inf raw":     {model.KindRarity: {math.Inf(1)}},
		"fusion kind": {model.KindFusion: {1}},
		"unknown":     {model.Kind(99): {1}},
	} {
		if _, err := Fit(raw); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}

func encode(t *testing.T, f *Fusion) []byte {
	t.Helper()
	b, err := model.Encode(&model.Container{Sections: f.Sections()})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestFusion_RoundTrip(t *testing.T) {
	f := mustFit(t, training())
	if err := f.SetThreshold(0.97); err != nil {
		t.Fatal(err)
	}
	c, err := model.Decode(encode(t, f))
	if err != nil {
		t.Fatal(err)
	}
	g, err := Decode(c.Of(model.KindFusion))
	if err != nil {
		t.Fatal(err)
	}
	if g.Threshold() != 0.97 {
		t.Fatalf("threshold %v", g.Threshold())
	}
	for _, in := range []map[model.Kind]float64{
		{model.KindRarity: 3.3, model.KindMarkov: 0.5},
		{model.KindIForest: 0.31, model.KindMarkov: 2},
		{model.KindRarity: -4},
	} {
		a, ka := f.Fuse(in)
		b, kb := g.Fuse(in)
		if a != b || ka != kb {
			t.Fatalf("%v: %v %v vs %v %v", in, a, ka, b, kb)
		}
	}
}

func TestFusion_Deterministic(t *testing.T) {
	a := encode(t, mustFit(t, training()))
	for range 5 {
		if b := encode(t, mustFit(t, training())); !bytes.Equal(a, b) {
			t.Fatal("same raws, different bytes")
		}
	}
}

func TestFusion_SetThresholdRange(t *testing.T) {
	f := mustFit(t, training())
	for _, v := range []float64{-0.1, 1.1, math.NaN(), math.Inf(1)} {
		if f.SetThreshold(v) == nil {
			t.Errorf("threshold %v accepted", v)
		}
	}
}

func TestFusion_ThresholdMeetsBudget(t *testing.T) {
	ramp := make([]float64, 100)
	for i := range ramp {
		ramp[99-i] = float64(i) / 100
	}
	ties := []float64{0.9, 0.5, 0.9, 0.5, 0.9, 0.5, 0.9, 0.5, 0.9, 0.5}
	for _, c := range []struct {
		name          string
		held          []float64
		span, perDay  float64
		thr, expected float64
	}{
		// 30 allowed in 10 days: the 31st largest is the threshold, findings are scores above it.
		{"ramp", ramp, 10, DefaultPerDay, 0.69, 3},
		{"ramp fractional budget", ramp, 100, 0.29, 0.70, 0.29},
		{"ramp no findings", ramp, 10, 0, 0.99, 0},
		{"ties stay under budget", ties, 1, 3, 0.9, 0},
		{"ties budget fits all high", ties, 1, 5, 0.5, 5},
		{"budget above held-out", ties, 1, 50, 0, 10},
	} {
		thr, exp, err := ThresholdForBudget(c.held, c.span, c.perDay)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if math.Abs(thr-c.thr) > 1e-12 || math.Abs(exp-c.expected) > 1e-12 {
			t.Fatalf("%s: threshold %v expected %v, want %v %v", c.name, thr, exp, c.thr, c.expected)
		}
		if got := ExpectedPerDay(c.held, c.span, thr); got != exp || got > c.perDay {
			t.Fatalf("%s: ExpectedPerDay %v, reported %v, budget %v", c.name, got, exp, c.perDay)
		}
		if thr > 0 {
			if below := ExpectedPerDay(c.held, c.span, math.Nextafter(thr, 0)); below <= c.perDay {
				t.Fatalf("%s: a lower threshold also fits the budget (%v)", c.name, below)
			}
		}
	}
	for name, c := range map[string]struct {
		held         []float64
		span, perDay float64
	}{
		"empty":        {nil, 1, 3},
		"zero span":    {ramp, 0, 3},
		"neg span":     {ramp, -1, 3},
		"nan span":     {ramp, math.NaN(), 3},
		"inf span":     {ramp, math.Inf(1), 3},
		"neg budget":   {ramp, 1, -1},
		"nan budget":   {ramp, 1, math.NaN()},
		"score > 1":    {[]float64{0.5, 1.5}, 1, 3},
		"score is nan": {[]float64{math.NaN()}, 1, 3},
	} {
		if _, _, err := ThresholdForBudget(c.held, c.span, c.perDay); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}

func TestDecodeFusion_RejectsInconsistentSections(t *testing.T) {
	f := mustFit(t, training())
	cases := map[string]func([]model.Section) []model.Section{
		"missing section":   func(s []model.Section) []model.Section { return s[1:] },
		"duplicate section": func(s []model.Section) []model.Section { return append(s, s[0]) },
		"unknown section": func(s []model.Section) []model.Section {
			return append(s, model.Section{Kind: model.KindFusion, Name: "x", DType: model.F64, Shape: []int{1}, F64: []float64{0}})
		},
		"wrong kind": func(s []model.Section) []model.Section {
			s[0].Kind = model.KindRarity
			return s
		},
		"table unsorted": func(s []model.Section) []model.Section {
			tb := find(s, secTable).F64
			tb[3] = tb[4] + 1
			return s
		},
		"table shape": func(s []model.Section) []model.Section {
			tb := find(s, secTable)
			tb.Shape = []int{tb.Shape[1], tb.Shape[0]}
			return s
		},
		"kinds unsorted": func(s []model.Section) []model.Section {
			k := find(s, secKinds).I32
			k[0], k[1] = k[1], k[0]
			return s
		},
		"kind is fusion": func(s []model.Section) []model.Section {
			find(s, secKinds).I32[2] = int32(model.KindFusion)
			return s
		},
		"kind out of range": func(s []model.Section) []model.Section {
			find(s, secKinds).I32[2] = 1 << 20
			return s
		},
		"zero count": func(s []model.Section) []model.Section {
			find(s, secCount).U64[0] = 0
			return s
		},
		"count shape": func(s []model.Section) []model.Section {
			c := find(s, secCount)
			c.U64, c.Shape = c.U64[1:], []int{len(c.U64) - 1}
			return s
		},
		"threshold above 1": func(s []model.Section) []model.Section {
			find(s, secThreshold).F64[0] = 1.5
			return s
		},
		"threshold below 0": func(s []model.Section) []model.Section {
			find(s, secThreshold).F64[0] = -0.5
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
		s.F64 = append([]float64(nil), s.F64...)
		s.U64 = append([]uint64(nil), s.U64...)
		out[i] = s
	}
	return out
}
