package markov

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

// tok is a Token as model's sampler builds it: edgeOrder index << 3 | class bits.
func tok(edge, class uint16) model.Token { return model.Token(edge<<3 | class) }

const classSecret = 1

var (
	openSecret = tok(2, classSecret)
	readSecret = tok(3, classSecret)
	statSecret = tok(6, classSecret)
	connect    = tok(17, 0)
	send       = tok(18, 0)
	exeA       = uint64(0x9d1c7a40e2b35f86)
	exeB       = uint64(0x3e58b1f6074ac92d)
)

func sample(seqs ...model.Seq) model.Sample {
	return model.Sample{Vector: features.Vector{Values: make([]float32, len(features.Schema))}, Seqs: seqs}
}

func fit(t *testing.T, corpus []model.Sample, seed uint64) model.Model {
	t.Helper()
	m, err := Fit(context.Background(), corpus, model.FitOptions{Seed: seed, Workers: 1})
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// baseCorpus: A always opens, reads and stats a secret; B connects and sends.
func baseCorpus() []model.Sample {
	var c []model.Sample
	for range 100 {
		c = append(c, sample(
			model.Seq{Exe: exeA, Tokens: []model.Token{openSecret, readSecret, statSecret}},
			model.Seq{Exe: exeB, Tokens: []model.Token{connect, send}},
		))
	}
	return c
}

func TestMarkov_UnseenTransitionScoresHigh(t *testing.T) {
	corpus := baseCorpus()
	m := fit(t, corpus, 1)
	s := sample(model.Seq{Exe: exeA, Tokens: []model.Token{openSecret, readSecret, connect}})
	raw, why := m.Score(&s)
	for i := range corpus {
		if tr, _ := m.Score(&corpus[i]); tr >= raw {
			t.Fatalf("training sample %d scores %v >= novel %v", i, tr, raw)
		}
	}
	if len(why) == 0 {
		t.Fatal("no reasons")
	}
	if r := why[0]; r.Kind != model.ReasonTransition || r.Exe != exeA || r.From != readSecret ||
		r.To != connect || r.Seen != 0 {
		t.Fatalf("first reason = %+v (%v -> %v), want %v -> %v with Seen 0", r, r.From, r.To, readSecret, connect)
	}
}

func TestMarkov_ShortSequenceDoesNotOutrankLong(t *testing.T) {
	m := fit(t, baseCorpus(), 1)
	// An exe and tokens never seen: every transition but Start->x is equally surprising.
	x := tok(20, 0)
	short := sample(model.Seq{Exe: 7, Tokens: []model.Token{x}})
	long := sample(model.Seq{Exe: 7, Tokens: []model.Token{x, tok(21, 0), tok(22, 0), tok(23, 0), tok(24, 0), tok(25, 0)}})
	sr, _ := m.Score(&short)
	lr, _ := m.Score(&long)
	if sr >= lr {
		t.Fatalf("short sequence %v >= long one of equally rare transitions %v", sr, lr)
	}
}

func randomCorpus(seed uint64, n int) []model.Sample {
	r := rand.New(rand.NewPCG(seed, 11))
	out := make([]model.Sample, n)
	for i := range out {
		var seqs []model.Seq
		for range 1 + r.IntN(6) {
			sq := model.Seq{Exe: uint64(r.IntN(10))}
			for range 1 + r.IntN(30) {
				sq.Tokens = append(sq.Tokens, tok(uint16(r.IntN(28)), uint16(r.IntN(4))))
			}
			seqs = append(seqs, sq)
		}
		out[i] = sample(seqs...)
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

func TestMarkov_RoundTrip(t *testing.T) {
	corpus := randomCorpus(3, 400)
	m := fit(t, corpus, 1)
	c, err := model.Decode(encodeModel(t, m))
	if err != nil {
		t.Fatal(err)
	}
	got, err := Decode(c.Of(model.KindMarkov))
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

func TestMarkov_Deterministic(t *testing.T) {
	corpus := randomCorpus(5, 300)
	if !bytes.Equal(encodeModel(t, fit(t, corpus, 9)), encodeModel(t, fit(t, corpus, 9))) {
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
		"missing":     edit(tabPool+".n", nil),
		"duplicate":   append(edit("", nil), secs[0]),
		"unknown":     append(edit("", nil), model.Section{Kind: model.KindMarkov, Name: "x", DType: model.U64, Shape: []int{1}, U64: []uint64{1}}),
		"wrong shape": edit(tabExe+".key", func(s *model.Section) { s.Shape = []int{len(s.U64)} }),
		"wrong kind":  edit(tabPool+".n", func(s *model.Section) { s.Kind = model.KindRarity }),
		"count mismatch": edit(tabPool+".n", func(s *model.Section) {
			s.U64 = append(s.U64, 1)
			s.Shape = []int{len(s.U64)}
		}),
		"token out of range": edit(tabPool+".key", func(s *model.Section) { s.U64[len(s.U64)-1] = 1 << 40 }),
		"from End":           edit(tabPool+".key", func(s *model.Section) { s.U64[len(s.U64)-1] = pair(model.SeqEnd, connect) }),
		"to Start":           edit(tabExe+".key", func(s *model.Section) { s.U64[len(s.U64)-1] = pair(model.SeqStart, model.SeqStart) }),
		"zero count":         edit(tabExe+".n", func(s *model.Section) { s.U64[0] = 0 }),
		"huge count":         edit(tabExe+".n", func(s *model.Section) { s.U64[0] = 1 << 40 }),
		"unsorted": edit(tabExe+".key", func(s *model.Section) {
			s.U64[0], s.U64[2] = s.U64[2], s.U64[0]
			s.U64[1], s.U64[3] = s.U64[3], s.U64[1]
			s.U64[0]++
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

func TestMarkov_EmptyAndTinyCorpus(t *testing.T) {
	for _, c := range [][]model.Sample{nil, {sample()}, {sample(model.Seq{Exe: exeA})}} {
		if _, err := Fit(context.Background(), c, model.FitOptions{}); err == nil {
			t.Fatalf("corpus %v fitted", c)
		}
	}
	m := fit(t, []model.Sample{sample(model.Seq{Exe: exeA, Tokens: []model.Token{readSecret}})}, 0)
	for _, s := range []model.Sample{sample(), sample(model.Seq{Exe: 9}), randomCorpus(1, 1)[0],
		sample(model.Seq{Exe: exeA, Tokens: []model.Token{model.SeqStart, model.SeqEnd, 0x1234}})} {
		if raw, _ := m.Score(&s); math.IsNaN(raw) || math.IsInf(raw, 0) || raw < 0 {
			t.Fatalf("tiny model scores %v", raw)
		}
	}
}

func TestMarkov_CancelledFit(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := Fit(ctx, baseCorpus(), model.FitOptions{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want Canceled", err)
	}
}
