// Package markov scores each process's token sequence under its exe's bigram transition model,
// backed off to a pooled all-exe model, with Start and End states so a one-token sequence and an
// abrupt end count as transitions.
package markov

import (
	"cmp"
	"context"
	"errors"
	"math"
	"slices"

	"github.com/Virgula0/app-listener/internal/forensics/model"
	"github.com/Virgula0/app-listener/internal/forensics/model/counts"
)

// Start and End frame every sequence; the sampler's tokens stay below 1<<8.
const (
	Start model.Token = 0xFFFE
	End   model.Token = 0xFFFF
)

const (
	// MaxRows caps each table; past it the lowest counts are dropped and score as unseen (rare
	// anyway: the cap fails noisy, never quiet).
	MaxRows = 1 << 20
	// vocab is the pooled prior's next-state count: every 8-bit token plus End.
	vocab = 1<<8 + 1
	// beta is the pooled model's prior weight in an exe's estimate.
	beta = 1.0
	// shortLen shrinks a short sequence's mean toward 0 (see Score).
	shortLen = 4
)

var errNoData = errors.New("markov: corpus has no sequences")

// Model holds, per exe and pooled, in how many training sequences each transition occurs; the
// .out tables (per from-state sums) are derived, never stored.
type Model struct {
	exe     counts.Table // exe, from<<16|to
	pool    counts.Table // from<<16|to
	exeOut  counts.Table // exe, from
	poolOut counts.Table // from
}

type exeKey struct{ exe, pair uint64 }

func pair(from, to model.Token) uint64 { return uint64(from)<<16 | uint64(to) }

// Fit counts each transition once per sequence, so one looping process can't make a transition
// common. Seed and Workers are unused: counting is deterministic and fast single-threaded.
func Fit(ctx context.Context, corpus []model.Sample, _ model.FitOptions) (model.Model, error) {
	exes, pools := map[exeKey]uint64{}, map[uint64]uint64{}
	seen := map[uint64]bool{}
	for i := range corpus {
		if i%256 == 0 {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
		}
		for _, sq := range corpus[i].Seqs {
			if len(sq.Tokens) == 0 {
				continue
			}
			clear(seen)
			forTransitions(sq.Tokens, func(from, to model.Token) {
				if p := pair(from, to); !seen[p] {
					seen[p] = true
					exes[exeKey{sq.Exe, p}]++
					pools[p]++
				}
			})
		}
	}
	if len(exes) == 0 {
		return nil, errNoData
	}
	ek, en := counts.Top(exes, MaxRows, func(a, b exeKey) int {
		return cmp.Or(cmp.Compare(a.exe, b.exe), cmp.Compare(a.pair, b.pair))
	})
	m := &Model{exe: counts.Table{Width: 2, Counts: en}, pool: counts.Table{Width: 1}}
	for _, k := range ek {
		m.exe.Keys = append(m.exe.Keys, k.exe, k.pair)
	}
	m.pool.Keys, m.pool.Counts = counts.Top(pools, MaxRows, cmp.Compare[uint64])
	m.derive()
	return m, nil
}

func forTransitions(toks []model.Token, f func(from, to model.Token)) {
	prev := Start
	for _, t := range toks {
		f(prev, t)
		prev = t
	}
	f(prev, End)
}

// derive sums each from-state's outgoing counts: rows sorted by (exe, from, to) group by
// (exe, from) contiguously, so the sums come out sorted too.
func (m *Model) derive() {
	m.exeOut, m.poolOut = counts.Table{Width: 2}, counts.Table{Width: 1}
	for i, n := range m.exe.Counts {
		r := m.exe.Row(i)
		addOut(&m.exeOut, n, r[0], r[1]>>16)
	}
	for i, n := range m.pool.Counts {
		addOut(&m.poolOut, n, m.pool.Row(i)[0]>>16)
	}
}

func addOut(t *counts.Table, n uint64, key ...uint64) {
	if last := len(t.Counts) - 1; last >= 0 && slices.Equal(t.Row(last), key) {
		t.Counts[last] += n
		return
	}
	t.Keys = append(t.Keys, key...)
	t.Counts = append(t.Counts, n)
}

func (m *Model) Kind() model.Kind { return model.KindMarkov }

func reasonKey(a, b *model.Reason) int {
	return cmp.Or(cmp.Compare(a.Exe, b.Exe), cmp.Compare(a.From, b.From), cmp.Compare(a.To, b.To))
}

// Score is the most anomalous sequence's max surprisal plus its summed surprisal over
// (transitions + shortLen): the mean, shrunk toward 0 for short sequences so a two-transition
// run can't dominate through noise. The max alone is length-free.
func (m *Model) Score(s *model.Sample) (float64, []model.Reason) {
	top := counts.Reasons{Key: reasonKey}
	raw := 0.0
	for _, sq := range s.Seqs {
		if len(sq.Tokens) == 0 {
			continue
		}
		var sum, worst float64
		forTransitions(sq.Tokens, func(from, to model.Token) {
			w, seen := m.surprisal(sq.Exe, from, to)
			sum += w
			worst = max(worst, w)
			top.Add(&model.Reason{Kind: model.ReasonTransition, Weight: w, Exe: sq.Exe, From: from, To: to, Seen: seen})
		})
		raw = max(raw, worst+sum/float64(len(sq.Tokens)+1+shortLen))
	}
	return raw, top.List()
}

// surprisal is -log P(to | from, exe), P = (c + beta*Ppool) / (n + beta) with the pooled
// Ppool = (c' + 1/vocab) / (n' + 1): never 0, and an exe unseen in training (or with few
// transitions from this state) leans on Ppool. Counts sum to their .out rows, so P <= 1.
func (m *Model) surprisal(exe uint64, from, to model.Token) (w float64, seen uint64) {
	p := pair(from, to)
	c, n := m.exe.Get(exe, p), m.exeOut.Get(exe, uint64(from))
	pc, pn := m.pool.Get(p), m.poolOut.Get(uint64(from))
	pp := (float64(pc) + 1.0/vocab) / (float64(pn) + 1)
	return max(0, -math.Log((float64(c)+beta*pp)/(float64(n)+beta))), c
}
