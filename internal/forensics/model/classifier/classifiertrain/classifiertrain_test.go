package classifiertrain

import (
	"context"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"

	"github.com/Virgula0/app-listener/internal/forensics/features"
	"github.com/Virgula0/app-listener/internal/forensics/model"
	"github.com/Virgula0/app-listener/internal/forensics/model/classifier"
	"github.com/Virgula0/app-listener/internal/forensics/model/fusion"
)

var opts = model.FitOptions{Seed: 3, Workers: 4}

// episodes are n of noise; an attack also has a high value in feature 2+group%2.
func episodes(n int, label *model.Label, seed uint64) []model.Sample {
	r := rand.New(rand.NewPCG(seed, 1))
	out := make([]model.Sample, n)
	for i := range out {
		v := make([]float32, len(features.Schema))
		for k := range v {
			v[k] = float32(r.NormFloat64())
		}
		if label != nil {
			l := *label
			out[i].Label = &l
			if l.Malicious {
				v[2+l.Group%2] += 6
			}
		}
		out[i].Vector = features.Vector{Schema: features.SchemaVersion, Values: v}
	}
	return out
}

func labelled() []model.Sample {
	var ex []model.Sample
	for g := range 6 {
		ex = append(ex, episodes(30, &model.Label{Malicious: true, Group: g}, uint64(10+g))...)
	}
	return append(ex, episodes(60, &model.Label{Group: 1 << 16}, 9)...)
}

func TestSupervised_LearnsMaliciousVerdicts(t *testing.T) {
	m, rep, err := Fit(context.Background(), episodes(1500, nil, 1), labelled(), opts)
	if err != nil {
		t.Fatal(err)
	}
	if rep.AUC < 0.95 || rep.Caught < 0.8 || rep.False > 0.05 {
		t.Errorf("report %+v", rep)
	}
	again, err := classifier.Decode(m.Sections())
	if err != nil {
		t.Fatal(err)
	}
	caught, misnamed := 0, 0
	for _, s := range episodes(100, &model.Label{Malicious: true, Group: 4}, 77) {
		p, why := m.Score(&s)
		if q, _ := again.Score(&s); q != p {
			t.Fatalf("decoded, it scores %v, not %v", q, p)
		}
		if (p >= model.Plausible) != (why != nil) {
			t.Errorf("reasons %v at %v", why, p)
		}
		if p < model.Likely {
			continue
		}
		caught++
		if why[0].Kind != model.ReasonExample || why[1].Kind != model.ReasonFeature || why[1].Feature != 2 {
			t.Errorf("reasons %+v, want an attack, then its feature", why)
		}
		if why[0].Example%2 != 0 {
			misnamed++
		}
	}
	false0 := 0
	for _, s := range episodes(400, nil, 78) {
		if p, _ := m.Score(&s); p >= model.Likely {
			false0++
		}
	}
	if misnamed > 5 {
		t.Errorf("%d attacks look most like one of another kind", misnamed)
	}
	if caught < 85 || false0 > 12 {
		t.Errorf("%d of 100 attacks and %d of 400 harmless episodes above one half", caught, false0)
	}
}

func TestSupervised_RefusesTooFewLabels(t *testing.T) {
	normal := episodes(500, nil, 1)
	bad := func(n int) []model.Sample { return episodes(n, &model.Label{Malicious: true}, 2) }
	good := func(n int) []model.Sample { return episodes(n, &model.Label{Group: 1 << 16}, 3) }
	for name, c := range map[string]struct {
		ex   []model.Sample
		want string
	}{
		"few malicious": {slices.Concat(bad(MinEach-1), good(50)), "9 malicious and 50 benign"},
		"few benign":    {slices.Concat(bad(50), good(MinEach-1)), "50 malicious and 9 benign"},
		"none":          {nil, "0 malicious and 0 benign"},
		"one attack":    {slices.Concat(bad(50), good(50)), "all of one attack"},
		"no label":      {episodes(50, nil, 4), "without a valid label"},
		"group past the end": {slices.Concat(good(20), episodes(20, &model.Label{Malicious: true, Group: classifier.MaxGroups}, 5)),
			"without a valid label"},
	} {
		if m, _, err := Fit(context.Background(), normal, c.ex, opts); err == nil || m != nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", name, err, c.want)
		}
	}
}

// Attacks that look like anything else teach nothing: better no classifier than a coin toss.
func TestSupervised_RefusesNoise(t *testing.T) {
	var ex []model.Sample
	for g := range 6 {
		for _, s := range episodes(20, nil, uint64(20+g)) {
			s.Label = &model.Label{Malicious: true, Group: g}
			ex = append(ex, s)
		}
	}
	ex = append(ex, episodes(60, &model.Label{Group: 1 << 16}, 9)...)
	if m, rep, err := Fit(context.Background(), episodes(800, nil, 1), ex, opts); err == nil || m != nil {
		t.Errorf("accepted noise: %+v", rep)
	}
}

func TestSupervised_SameSeedSameModel(t *testing.T) {
	one := func() []model.Section {
		m, _, err := Fit(context.Background(), episodes(500, nil, 1), labelled(), opts)
		if err != nil {
			t.Fatal(err)
		}
		return m.Sections()
	}
	a, b := one(), one()
	for i := range a {
		if !slices.Equal(a[i].F32, b[i].F32) || !slices.Equal(a[i].I32, b[i].I32) {
			t.Errorf("section %s differs", a[i].Name)
		}
	}
}

func TestSupervised_ImplausibleIsZero(t *testing.T) {
	f, err := fusion.Fit(map[model.Kind][]float64{model.KindClassifier: {0.01, 0.02, 0.03, 0.04}})
	if err != nil {
		t.Fatal(err)
	}
	if p, _ := f.Percentile(model.KindClassifier, 0.09); p != 0 {
		t.Errorf("0.09, above every calibration score, is percentile %v", p)
	}
	if p, _ := f.Percentile(model.KindClassifier, model.Plausible); p < 0.8 {
		t.Errorf("a plausible attack is percentile %v", p)
	}
}

func TestDecode_RejectsHostileSections(t *testing.T) {
	m, _, err := Fit(context.Background(), episodes(300, nil, 1), labelled(), opts)
	if err != nil {
		t.Fatal(err)
	}
	for name, edit := range map[string]func(s []model.Section) []model.Section{
		"no groups":     func(s []model.Section) []model.Section { return drop(s, "groups") },
		"no base":       func(s []model.Section) []model.Section { return drop(s, "base") },
		"no likeness":   func(s []model.Section) []model.Section { return drop(s, "likeness") },
		"twice":         func(s []model.Section) []model.Section { return append(s, s[len(s)-1]) },
		"group order":   func(s []model.Section) []model.Section { at(s, "groups").I32[1] = 0; return s },
		"group range":   func(s []model.Section) []model.Section { at(s, "groups").I32[5] = classifier.MaxGroups; return s },
		"group below 0": func(s []model.Section) []model.Section { at(s, "groups").I32[0] = -1; return s },
		"short row": func(s []model.Section) []model.Section {
			at(s, "likeness").F32 = at(s, "likeness").F32[1:]
			return s
		},
	} {
		if _, err := classifier.Decode(edit(m.Sections())); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func at(s []model.Section, name string) *model.Section {
	return &s[slices.IndexFunc(s, func(x model.Section) bool { return x.Name == name })]
}

func drop(s []model.Section, name string) []model.Section {
	return slices.DeleteFunc(s, func(x model.Section) bool { return x.Name == name })
}
