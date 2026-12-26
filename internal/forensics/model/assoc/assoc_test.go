package assoc

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"math/rand/v2"
	"slices"
	"testing"

	"github.com/Virgula0/app-listener/internal/forensics/model"
)

// it is exe doing edge to object.
func it(exe uint64, edge uint8, object uint64) model.Tuple {
	return model.Tuple{Exe: exe, Edge: edge, Object: object}
}

func smp(items ...model.Tuple) model.Sample {
	s := model.Sample{Tuples: slices.Clone(items)}
	for i := range s.Tuples {
		s.Tuples[i].Count = uint32(i + 1) // counts must not matter
	}
	return s
}

func times(n int, items ...model.Tuple) []model.Sample {
	return slices.Repeat([]model.Sample{smp(items...)}, n)
}

func setKey(items []model.Tuple) string {
	s := slices.SortedFunc(slices.Values(items), compareTuples)
	return fmt.Sprint(s)
}

func fit(t *testing.T, corpus []model.Sample) Rules {
	t.Helper()
	rs, err := Fit(t.Context(), corpus)
	if err != nil {
		t.Fatal(err)
	}
	return rs
}

// bruteForce counts every set of up to three items.
func bruteForce(corpus []model.Sample, minN uint64) map[string]uint64 {
	n := map[string]uint64{}
	for i := range corpus {
		ts := slices.SortedFunc(maps.Keys(episodeOf(&corpus[i]).tuples), compareTuples)
		for a := range ts {
			n[setKey(ts[a:a+1])]++
			for b := a + 1; b < len(ts); b++ {
				n[setKey([]model.Tuple{ts[a], ts[b]})]++
				for c := b + 1; c < len(ts); c++ {
					n[setKey([]model.Tuple{ts[a], ts[b], ts[c]})]++
				}
			}
		}
	}
	maps.DeleteFunc(n, func(_ string, v uint64) bool { return v < minN })
	return n
}

func TestFPGrowth_KnownItemsets(t *testing.T) {
	// The example of the FP-growth paper (Han, Pei, Yin 2000), minimum support 3.
	var paper []model.Sample
	for _, row := range []string{"facdgimp", "abcflmo", "bfhjo", "bcksp", "afcelpmn"} {
		var s model.Sample
		for _, c := range row {
			s.Tuples = append(s.Tuples, it(uint64(c), 1, 1))
		}
		paper = append(paper, s)
	}
	known := map[string]uint64{}
	for set, n := range map[string]uint64{"f": 4, "c": 4, "a": 3, "b": 3, "m": 3, "p": 3, "fc": 3, "fa": 3, "fm": 3,
		"ca": 3, "cm": 3, "am": 3, "cp": 3, "fca": 3, "fcm": 3, "fam": 3, "cam": 3} {
		var items []model.Tuple
		for _, c := range set {
			items = append(items, it(uint64(c), 1, 1))
		}
		known[setKey(items)] = n
	}
	r := rand.New(rand.NewPCG(1, 1))
	var random []model.Sample
	for range 400 {
		var s model.Sample
		for range r.IntN(12) {
			x := r.Uint64N(6) * r.Uint64N(6)
			s.Tuples = append(s.Tuples, it(x%3+1, uint8(x%5), x)) // may repeat an item
		}
		random = append(random, s)
	}
	for name, tc := range map[string]struct {
		corpus []model.Sample
		minN   uint64
		want   map[string]uint64
	}{
		"paper":  {paper, 3, known},
		"random": {random, 15, bruteForce(random, 15)},
	} {
		t.Run(name, func(t *testing.T) {
			got := map[string]uint64{}
			items, sup := commonItems(tc.corpus, tc.minN)
			err := frequent(t.Context(), tc.corpus, items, sup, tc.minN, 3, defaultBudget, func(set []int32, n uint64) {
				var s []model.Tuple
				for _, i := range set {
					s = append(s, items[i])
				}
				k := setKey(s)
				if _, dup := got[k]; dup {
					t.Errorf("%s twice", k)
				}
				got[k] = n
			})
			if err != nil {
				t.Fatal(err)
			}
			if len(tc.want) == 0 || !maps.Equal(got, tc.want) {
				t.Errorf("got  %v\nwant %v", got, tc.want)
			}
		})
	}
}

var (
	gitRunsSSH = it(1, 1, 2)
	sshKey     = it(2, 3, 50)
	sshKeyStat = it(2, 6, 50)
	sshConnect = it(2, 17, 60)
	other      = it(9, 3, 90)
)

func TestFit_Rules(t *testing.T) {
	for name, tc := range map[string]struct {
		corpus []model.Sample
		want   Rules
	}{
		"both ways": {times(30, sshKey, sshConnect), Rules{
			{If: []model.Tuple{sshKey}, Then: sshConnect, Of: 30, Held: 30},
			{If: []model.Tuple{sshConnect}, Then: sshKey, Of: 30, Held: 30}}},
		"one way": {slices.Concat(times(30, sshKey, sshConnect), times(5, sshConnect)), Rules{
			{If: []model.Tuple{sshKey}, Then: sshConnect, Of: 30, Held: 30}}},
		"too few episodes": {times(19, sshKey, sshConnect), nil},
		"broken too often": {slices.Concat(times(97, sshKey, sshConnect), times(2, sshKey), times(2, sshConnect)), nil},
		"one in a hundred": {slices.Concat(times(99, sshKey, sshConnect), times(1, sshKey), times(5, sshConnect)), Rules{
			{If: []model.Tuple{sshKey}, Then: sshConnect, Of: 100, Held: 99}}},
		// Two operations on one object say how it is used, not what goes with it.
		"one object": {times(30, sshKey, sshKeyStat), nil},
		"only together": {slices.Concat(times(30, gitRunsSSH, sshKey, sshConnect), times(5, gitRunsSSH), times(5, sshKey),
			times(5, sshConnect), times(5, gitRunsSSH, sshConnect), times(5, sshKey, sshConnect)), Rules{
			{If: []model.Tuple{gitRunsSSH, sshKey}, Then: sshConnect, Of: 30, Held: 30}}},
		"empty": {nil, nil},
	} {
		t.Run(name, func(t *testing.T) {
			got := fit(t, tc.corpus)
			if !slices.EqualFunc(got, tc.want, equal) {
				t.Errorf("got  %+v\nwant %+v", got, tc.want)
			}
		})
	}
}

func equal(a, b Rule) bool {
	return slices.Equal(a.If, b.If) && a.Then == b.Then && a.Of == b.Of && a.Held == b.Held
}

// A longer rule that a shorter one already implies says nothing new, and neither does the same rule
// about another operation on the same objects.
func TestFit_DropsRedundant(t *testing.T) {
	got := fit(t, slices.Concat(times(40, gitRunsSSH, sshKey, sshKeyStat, sshConnect), times(10, sshConnect)))
	seen := map[string]bool{}
	for _, r := range got {
		if len(r.If) != 1 {
			t.Errorf("%+v is implied by a shorter rule", r)
		}
		k := fmt.Sprint(r.If[0].Exe, r.If[0].Object, r.Then.Exe, r.Then.Object)
		if seen[k] {
			t.Errorf("%+v repeats another one", r)
		}
		seen[k] = true
	}
	if len(got) != 4 { // run-key both ways, run-connect, key-connect
		t.Errorf("%d rules: %+v", len(got), got)
	}
}

func TestFit_AtMostMaxRulesStrongestFirst(t *testing.T) {
	var corpus []model.Sample
	for x := range uint64(150) {
		corpus = append(corpus, times(20+int(x), it(x+1, 1, 1), it(x+1, 1, 2))...)
	}
	got := fit(t, corpus)
	if len(got) != MaxRules {
		t.Fatalf("%d rules", len(got))
	}
	for i, r := range got {
		if want := uint64(169 - i/2); r.Of != want {
			t.Fatalf("rule %d rests on %d episodes, want %d", i, r.Of, want)
		}
	}
}

// Over budget, fewer episodes are combined, not fewer items: the common ones are noise, and rules are
// about what one program does. The counts are still those of all episodes.
func TestFit_Budget(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 1))
	corpus := make([]model.Sample, 2000)
	for i := range corpus {
		if i%5 == 0 {
			corpus[i] = smp(sshKey, sshConnect)
		}
		for x := range uint64(60) {
			if r.IntN(2) == 0 {
				corpus[i].Tuples = append(corpus[i].Tuples, it(x+100, 1, x))
			}
		}
	}
	corpus[0] = smp(sshKey)
	for name, b := range map[string]budget{"nodes": {10_000, 1 << 30}, "hops": {1 << 20, 1_000_000}} {
		items, sup := commonItems(corpus, minHeld)
		if err := frequent(t.Context(), corpus, items, sup, minHeld, 3, b, func([]int32, uint64) {}); !errors.Is(err, errBudget) {
			t.Fatalf("%s: control: %v", name, err)
		}
		rs, err := fitWith(t.Context(), corpus, b)
		want := Rule{If: []model.Tuple{sshKey}, Then: sshConnect, Of: 400, Held: 399}
		if err != nil || !slices.ContainsFunc(rs, func(r Rule) bool { return equal(r, want) }) {
			t.Errorf("%s: %v, %d rules, without %+v", name, err, len(rs), want)
		}
	}
	if rs, err := fitWith(t.Context(), corpus, budget{}); err != nil || len(rs) != 0 {
		t.Errorf("no budget at all: %v, %d rules", err, len(rs))
	}
}

func TestFit_CancelAndOrder(t *testing.T) {
	r := rand.New(rand.NewPCG(3, 1))
	var corpus []model.Sample
	for range 300 {
		x := r.Uint64N(4) + 1
		corpus = append(corpus, smp(it(x, 1, 1), it(x, 1, 2), it(x, 1, 3)))
	}
	want := fit(t, corpus)
	r.Shuffle(len(corpus), func(i, j int) { corpus[i], corpus[j] = corpus[j], corpus[i] })
	if got := fit(t, corpus); len(want) == 0 || !slices.EqualFunc(got, want, equal) {
		t.Errorf("the episodes' order changed the rules:\n%+v\n%+v", got, want)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := Fit(ctx, corpus); !errors.Is(err, context.Canceled) {
		t.Errorf("canceled: %v", err)
	}
}

func testRules() Rules {
	return Rules{
		{If: []model.Tuple{sshKey}, Then: sshConnect, Of: 400, Held: 399},
		{If: []model.Tuple{gitRunsSSH, sshKey}, Then: other, Of: 30, Held: 30},
		{If: []model.Tuple{gitRunsSSH}, Then: sshConnect, Of: 25, Held: 25},
	}
}

func TestBroken(t *testing.T) {
	rs := testRules()
	for name, tc := range map[string]struct {
		s    model.Sample
		want []int
		bad  [][]int
	}{
		"held":        {smp(sshKey, sshConnect), nil, [][]int{{0}, {1}, {-1}, {3}}},
		"broken":      {smp(sshKey), []int{0}, [][]int{{1}, {2}, {0, 0}}},
		"half met":    {smp(gitRunsSSH, sshConnect), nil, [][]int{{1}}},
		"missing one": {smp(gitRunsSSH, sshKey), []int{0, 1}, [][]int{{1, 0}, {0, 0}}}, // 2 misses what 0 does
		"nothing":     {smp(), nil, [][]int{{0}}},
		// It tried, and was denied: the thing isn't missing.
		"another operation": {smp(sshKey, it(sshConnect.Exe, 16, sshConnect.Object)), nil, [][]int{{0}}},
	} {
		t.Run(name, func(t *testing.T) {
			if got := rs.Broken(&tc.s); !slices.Equal(got, tc.want) {
				t.Errorf("broken %v, want %v", got, tc.want)
			}
			if !rs.Valid(tc.want, &tc.s) {
				t.Error("the right answer is refused")
			}
			for _, b := range tc.bad {
				if rs.Valid(b, &tc.s) {
					t.Errorf("%v is accepted", b)
				}
			}
		})
	}
	var many Rules
	for x := range uint64(20) {
		many = append(many, Rule{If: []model.Tuple{sshKey}, Then: it(7, 1, x), Of: 30, Held: 30})
	}
	s := smp(sshKey)
	if got := many.Broken(&s); len(got) != MaxBroken || many.Valid([]int{0, 1, 2, 3, 4, 5, 6, 7, 8}, &s) {
		t.Errorf("%d broken rules named, at most %d allowed", len(got), MaxBroken)
	}
}

func TestCodec(t *testing.T) {
	rs := testRules()
	if len(rs.Sections()) == 0 {
		t.Fatal("no sections")
	}
	blob, err := model.Encode(&model.Container{Sections: rs.Sections()})
	if err != nil {
		t.Fatal(err)
	}
	c, err := model.Decode(blob)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Decode(c.Of(model.KindAssoc))
	if err != nil || !slices.EqualFunc(got, rs, equal) {
		t.Fatalf("%v\n%+v", err, got)
	}
	if none, err := Decode(nil); err != nil || none != nil || len(Rules(nil).Sections()) != 0 {
		t.Errorf("a model without rules: %v, %v", none, err)
	}
	for name, edit := range map[string]func(Rules) Rules{
		"no condition":         func(r Rules) Rules { r[0].If = []model.Tuple{{}}; return r },
		"no consequence":       func(r Rules) Rules { r[0].Then = model.Tuple{}; return r },
		"itself":               func(r Rules) Rules { r[0].Then = r[0].If[0]; return r },
		"same condition twice": func(r Rules) Rules { r[1].If[1] = r[1].If[0]; return r },
		"weak":                 func(r Rules) Rules { r[0].Held = 390; return r },
		"rare":                 func(r Rules) Rules { r[0].Of, r[0].Held = 19, 19; return r },
		"held more than seen":  func(r Rules) Rules { r[0].Held = 401; return r },
		"overflow":             func(r Rules) Rules { r[0].Of, r[0].Held = 1<<63, 1<<63; return r },
		"too many":             func(r Rules) Rules { return slices.Repeat(r[:1], MaxRules+1) },
	} {
		if _, err := Decode(edit(testRules()).Sections()); !errors.Is(err, model.ErrBounds) {
			t.Errorf("%s: %v", name, err)
		}
	}
	good := rs.Sections()
	for name, edit := range map[string]func(s []model.Section) []model.Section{
		"missing":   func(s []model.Section) []model.Section { return s[:1] },
		"duplicate": func(s []model.Section) []model.Section { return append(s, s[0]) },
		"unknown":   func(s []model.Section) []model.Section { s[0].Name = "x"; return s },
		"shape":     func(s []model.Section) []model.Section { s[0].Shape = []int{len(s[0].U64)}; return s },
		"type":      func(s []model.Section) []model.Section { s[0].DType = model.F64; return s },
		"edge": func(s []model.Section) []model.Section {
			s[0].U64 = slices.Clone(s[0].U64)
			s[0].U64[1] = 256
			return s
		},
		"other length": func(s []model.Section) []model.Section { s[1].U64, s[1].Shape = s[1].U64[:2], []int{1, 2}; return s },
	} {
		if _, err := Decode(edit(slices.Clone(good))); !errors.Is(err, model.ErrBounds) {
			t.Errorf("%s: %v", name, err)
		}
	}
}
