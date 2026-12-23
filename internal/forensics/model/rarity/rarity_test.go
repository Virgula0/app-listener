package rarity

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"math"
	"math/rand/v2"
	"reflect"
	"slices"
	"testing"

	"github.com/Virgula0/app-listener/internal/forensics/features"
	"github.com/Virgula0/app-listener/internal/forensics/model"
)

// Edge indexes into model's edgeOrder (append-only).
const (
	edgeExec    = 1
	edgeRead    = 3
	edgeConnect = 17
)

// Ids are opaque to the model.
const (
	exeA     uint64 = 0x9d1c7a40e2b35f86
	exeB     uint64 = 0x3e58b1f6074ac92d
	resR     uint64 = 0xc4702d9be81f563a
	netKnown uint64 = 0x5ab6e30f91c84d27
	netNovel uint64 = 0xe80f4c5d2a7396b1
)

func sample(tuples ...model.Tuple) model.Sample {
	return model.Sample{Vector: features.Vector{Values: make([]float32, len(features.Schema))}, Tuples: tuples}
}

func fit(t *testing.T, corpus []model.Sample, seed uint64) model.Model {
	t.Helper()
	m, err := Fit(context.Background(), corpus, model.FitOptions{Seed: seed, Workers: 1})
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// baseCorpus: A only ever reads R; B connects to a few endpoint prefixes.
func baseCorpus() []model.Sample {
	var c []model.Sample
	for i := range 200 {
		c = append(c, sample(
			model.Tuple{Exe: exeA, Edge: edgeRead, Object: resR, Count: uint32(1 + i%7)},
			model.Tuple{Exe: exeB, Edge: edgeConnect, Object: netKnown, Count: 3},
		))
	}
	return c
}

func TestRarity_UnseenPairScoresHigh(t *testing.T) {
	corpus := baseCorpus()
	m := fit(t, corpus, 1)
	novel := model.Tuple{Exe: exeA, Edge: edgeConnect, Object: netNovel, Count: 2}
	s := sample(model.Tuple{Exe: exeA, Edge: edgeRead, Object: resR, Count: 1}, novel)
	raw, why := m.Score(&s)
	for i := range corpus {
		if tr, _ := m.Score(&corpus[i]); tr >= raw {
			t.Fatalf("training sample %d scores %v >= novel %v", i, tr, raw)
		}
	}
	if len(why) == 0 {
		t.Fatal("no reasons")
	}
	if r := why[0]; r.Kind != model.ReasonTuple || r.Tuple != novel || r.Exe != exeA || r.Seen != 0 {
		t.Fatalf("first reason = %+v, want the unseen tuple %+v with Seen 0", r, novel)
	}
}

func TestRarity_LongCommonEpisodeBelowShortUnseen(t *testing.T) {
	var corpus []model.Sample
	common := make([]model.Tuple, 300)
	for i := range common {
		common[i] = model.Tuple{Exe: exeA, Edge: edgeRead, Object: uint64(i), Count: 1}
	}
	for range 100 {
		corpus = append(corpus, sample(common...), sample(common[:2]...))
	}
	m := fit(t, corpus, 1)
	long := sample(common...)
	short := sample(common[0], model.Tuple{Exe: exeA, Edge: edgeConnect, Object: 9999, Count: 1})
	lr, _ := m.Score(&long)
	sr, _ := m.Score(&short)
	if lr >= sr {
		t.Fatalf("long common episode %v >= short with one unseen pair %v", lr, sr)
	}
}

func randomCorpus(seed uint64, n int) []model.Sample {
	r := rand.New(rand.NewPCG(seed, 7))
	out := make([]model.Sample, n)
	for i := range out {
		var ts []model.Tuple
		for range 1 + r.IntN(40) {
			ts = append(ts, model.Tuple{Exe: uint64(r.IntN(12)), Edge: uint8(r.IntN(28)),
				Object: uint64(r.IntN(60)), Count: uint32(1 + r.IntN(9))})
		}
		out[i] = sample(ts...)
	}
	return out
}

func encodeModel(t *testing.T, m model.Model) []byte {
	t.Helper()
	b, err := model.Encode(&model.Container{Header: model.Header{Schema: features.SchemaVersion,
		SchemaHash: features.SchemaHash(), SampleVersion: model.SampleVersion}, Sections: m.Sections()})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestRarity_RoundTrip(t *testing.T) {
	corpus := randomCorpus(3, 500)
	m := fit(t, corpus, 1)
	c, err := model.Decode(encodeModel(t, m))
	if err != nil {
		t.Fatal(err)
	}
	got, err := Decode(c.Of(model.KindRarity))
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range append(randomCorpus(4, 100), corpus[:50]...) {
		wr, ww := m.Score(&s)
		gr, gw := got.Score(&s)
		if math.Float64bits(wr) != math.Float64bits(gr) || !reflect.DeepEqual(ww, gw) {
			t.Fatalf("decoded score %v %v, want %v %v", gr, gw, wr, ww)
		}
		if math.IsNaN(wr) || math.IsInf(wr, 0) || len(ww) > 8 {
			t.Fatalf("score %v with %d reasons", wr, len(ww))
		}
		if !slices.IsSortedFunc(ww, func(a, b model.Reason) int { return cmp.Compare(b.Weight, a.Weight) }) {
			t.Fatalf("reasons not by weight: %+v", ww)
		}
	}
}

func TestRarity_Deterministic(t *testing.T) {
	corpus := randomCorpus(5, 300)
	a, b := encodeModel(t, fit(t, corpus, 9)), encodeModel(t, fit(t, corpus, 9))
	if !bytes.Equal(a, b) {
		t.Fatal("same corpus and seed encode differently")
	}
}

func TestDecode_RejectsInconsistentSections(t *testing.T) {
	secs := fit(t, baseCorpus(), 1).Sections()
	edit := func(name string, f func(s *model.Section)) []model.Section {
		out := make([]model.Section, 0, len(secs))
		for _, s := range secs {
			s.Shape, s.U64 = slices.Clone(s.Shape), slices.Clone(s.U64)
			if s.Name == name {
				if f == nil {
					continue
				}
				f(&s)
			}
			out = append(out, s)
		}
		return out
	}
	cases := map[string][]model.Section{
		"missing":   edit(tabPool+".n", nil),
		"duplicate": append(edit("", nil), secs[0]),
		"unknown":   append(edit("", nil), model.Section{Kind: model.KindRarity, Name: "x", DType: model.U64, Shape: []int{1}, U64: []uint64{1}}),
		"wrong shape": edit(tabTuple+".key", func(s *model.Section) {
			s.Shape = []int{len(s.U64) / 2, 2}
		}),
		"wrong dtype": edit(secMeta, func(s *model.Section) { s.DType, s.U64, s.F64 = model.F64, nil, []float64{1} }),
		"wrong kind":  edit(secMeta, func(s *model.Section) { s.Kind = model.KindMarkov }),
		"count mismatch": edit(tabTuple+".n", func(s *model.Section) {
			s.U64 = append(s.U64, 1)
			s.Shape = []int{len(s.U64)}
		}),
		"exe out of range":  edit(tabTuple+".key", func(s *model.Section) { s.U64[0] = 12345 }),
		"edge out of range": edit(tabTuple+".key", func(s *model.Section) { s.U64[1] = 300 }),
		"df over exe":       edit(tabExe+".n", func(s *model.Section) { s.U64[0] = 1 }),
		"df over n":         edit(tabPool+".n", func(s *model.Section) { s.U64[0] = 1 << 40 }),
		"zero count":        edit(tabPool+".n", func(s *model.Section) { s.U64[0] = 0 }),
		"zero episodes":     edit(secMeta, func(s *model.Section) { s.U64[0] = 0 }),
		"unsorted": edit(tabExe+".key", func(s *model.Section) {
			s.U64[0], s.U64[1] = s.U64[1], s.U64[0]
		}),
	}
	for name, cs := range cases {
		if _, err := Decode(cs); !errors.Is(err, model.ErrBounds) {
			t.Errorf("%s: err = %v, want ErrBounds", name, err)
		}
	}
	if _, err := Decode(secs); err != nil {
		t.Fatalf("unedited sections refused: %v", err)
	}
}

func TestRarity_EmptyAndTinyCorpus(t *testing.T) {
	for _, c := range [][]model.Sample{nil, {sample()}} {
		if _, err := Fit(context.Background(), c, model.FitOptions{}); err == nil {
			t.Fatalf("corpus %v fitted", c)
		}
	}
	m := fit(t, []model.Sample{sample(model.Tuple{Exe: exeA, Edge: edgeExec, Object: exeB, Count: 1})}, 0)
	for _, s := range []model.Sample{sample(), sample(model.Tuple{Exe: 77, Edge: edgeRead, Object: 1}), randomCorpus(1, 1)[0]} {
		if raw, _ := m.Score(&s); math.IsNaN(raw) || math.IsInf(raw, 0) || raw < 0 {
			t.Fatalf("tiny model scores %v", raw)
		}
	}
}

func TestRarity_CancelledFit(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := Fit(ctx, baseCorpus(), model.FitOptions{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want Canceled", err)
	}
}

// Ranking the training episodes themselves: one whose exe ran nowhere else must stand out, though
// that exe did nothing but what it was counted doing.
func TestRarity_LeaveOneOutFindsTheOneOff(t *testing.T) {
	var corpus []model.Sample
	for range 50 {
		corpus = append(corpus, model.Sample{Tuples: []model.Tuple{{Exe: 1, Edge: 2, Object: 3, Count: 1}}})
	}
	odd := model.Sample{Tuples: []model.Tuple{{Exe: 9, Edge: 8, Object: 7, Count: 1}}}
	corpus = append(corpus, odd)
	fitted, err := Fit(t.Context(), corpus, model.FitOptions{})
	if err != nil {
		t.Fatal(err)
	}
	loo := fitted.(*Model).LeaveOneOut()
	got, why := loo.Score(&odd)
	common, _ := loo.Score(&corpus[0])
	unseen, _ := fitted.Score(&model.Sample{Tuples: []model.Tuple{{Exe: 10, Edge: 8, Object: 6, Count: 1}}})
	if got <= 2*common || got < unseen*0.9 || why[0].Seen != 0 {
		t.Errorf("one-off scores %v (seen %d), a common pair %v, an unseen one %v", got, why[0].Seen, common, unseen)
	}
}
