package model

import (
	"cmp"
	"slices"

	"github.com/Virgula0/app-listener/internal/forensics"
	"github.com/Virgula0/app-listener/internal/forensics/features"
	"github.com/Virgula0/app-listener/internal/forensics/graph"
	"github.com/Virgula0/app-listener/internal/forensics/rules"
)

type exeAt struct {
	wall int64
	exe  forensics.InodeKey
}

// Builder assembles episodes' feature inputs and samples from resolved records: the analysis
// service (scorer side) and Stream (trainer side) both use it, so they cannot disagree.
type Builder struct {
	sel  *graph.Selector
	exes map[forensics.ProcKey][]exeAt
	hist *rules.HistoryIndex
	ctx  features.ExeContext
}

// NewBuilder indexes resolved (graph.ResolveProcs output); hist is the dataset's baseline index
// (nil: no baseline), exeCtx may be nil.
func NewBuilder(resolved []forensics.Record, hist *rules.HistoryIndex, exeCtx features.ExeContext) *Builder {
	b := &Builder{sel: graph.NewSelector(resolved), exes: map[forensics.ProcKey][]exeAt{}, hist: hist, ctx: exeCtx}
	for i := range resolved {
		r := &resolved[i]
		if !r.Exe.IsZero() {
			b.exes[r.Proc] = append(b.exes[r.Proc], exeAt{r.Wall, r.Exe})
		}
	}
	for _, v := range b.exes {
		slices.SortStableFunc(v, func(a, b exeAt) int { return cmp.Compare(a.wall, b.wall) })
	}
	return b
}

// procExe is p's exe as of at: its last record up to then, else its first up to until. The
// until bound keeps the answer the same whatever records follow the episode.
func (b *Builder) procExe(at, until int64) func(forensics.ProcKey) forensics.InodeKey {
	return func(p forensics.ProcKey) forensics.InodeKey {
		v := b.exes[p]
		i, _ := slices.BinarySearchFunc(v, at+1, func(e exeAt, t int64) int { return cmp.Compare(e.wall, t) })
		switch {
		case i > 0:
			return v[i-1].exe
		case len(v) > 0 && v[0].wall <= until:
			return v[0].exe
		}
		return forensics.InodeKey{}
	}
}

// Input is ep's feature input, judged against the baseline before ep.Start.
func (b *Builder) Input(ep *graph.Episode) features.Input {
	in := features.Input{Episode: ep, Records: b.sel.Select(ep), ProcExe: b.procExe(ep.Start, ep.End),
		Context: b.ctx}
	if b.hist != nil {
		if base := b.hist.Before(ep.Start); base != nil {
			in.Baseline = base
		}
	}
	return in
}

// Sample is ep's sample, its ids under h.
func (b *Builder) Sample(ep *graph.Episode, h *Hasher) Sample {
	in := b.Input(ep)
	return SampleOf(&in, h)
}
