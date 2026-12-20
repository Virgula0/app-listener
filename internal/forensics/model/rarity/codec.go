package rarity

import (
	"math"
	"slices"

	"github.com/Virgula0/app-listener/internal/forensics/model"
	"github.com/Virgula0/app-listener/internal/forensics/model/counts"
)

// Section names: "<table>.key" and "<table>.n" per table, plus meta ([1]: training episodes).
const (
	secMeta  = "meta"
	tabExe   = "exe"
	tabTuple = "tuple"
	tabPool  = "pool"
)

var widths = map[string]int{tabExe: 1, tabTuple: 3, tabPool: 2}

var (
	_ model.Fitter  = Fit
	_ model.Decoder = Decode
)

func (m *Model) Sections() []model.Section {
	k := model.KindRarity
	out := []model.Section{{Kind: k, Name: secMeta, DType: model.U64, Shape: []int{1}, U64: []uint64{m.n}}}
	out = append(out, m.exe.Sections(k, tabExe)...)
	out = append(out, m.tup.Sections(k, tabTuple)...)
	return append(out, m.pool.Sections(k, tabPool)...)
}

// Decode rebuilds a Model; beyond counts.Decode it refuses a count over the training episodes,
// an edge over uint8, and a tuple whose exe is absent or counts fewer episodes (P would pass 1).
func Decode(secs []model.Section) (model.Model, error) {
	k := model.KindRarity
	tabs, sc, err := counts.Decode(k, secs, widths, secMeta)
	if err != nil {
		return nil, err
	}
	meta := sc[secMeta]
	if len(meta) != 1 || meta[0] == 0 || meta[0] > counts.MaxCount {
		return nil, counts.Bad(k, "meta %v", meta)
	}
	m := &Model{n: meta[0], exe: *tabs[tabExe], tup: *tabs[tabTuple], pool: *tabs[tabPool]}
	for _, t := range []*counts.Table{&m.exe, &m.tup, &m.pool} {
		if slices.Max(t.Counts) > m.n {
			return nil, counts.Bad(k, "a count exceeds the %d training episodes", m.n)
		}
	}
	for i, df := range m.tup.Counts {
		row := m.tup.Row(i)
		if edf := m.exe.Get(row[0]); row[1] > math.MaxUint8 || df > edf {
			return nil, counts.Bad(k, "tuple row %d: edge %d, df %d over its exe's %d", i, row[1], df, edf)
		}
	}
	for i := range m.pool.Counts {
		if e := m.pool.Row(i)[0]; e > math.MaxUint8 {
			return nil, counts.Bad(k, "pool row %d: edge %d", i, e)
		}
	}
	return m, nil
}
