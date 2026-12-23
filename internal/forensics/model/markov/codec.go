package markov

import (
	"github.com/Virgula0/app-listener/internal/forensics/model"
	"github.com/Virgula0/app-listener/internal/forensics/model/counts"
)

// Section names: "<table>.key" and "<table>.n" per stored table.
const (
	tabExe  = "exe"
	tabPool = "pool"
)

var widths = map[string]int{tabExe: 2, tabPool: 1}

var (
	_ model.Fitter  = Fit
	_ model.Decoder = Decode
)

func (m *Model) Sections() []model.Section {
	return append(m.exe.Sections(model.KindMarkov, tabExe), m.pool.Sections(model.KindMarkov, tabPool)...)
}

// Decode rebuilds a Model; beyond counts.Decode it refuses a pair that isn't two tokens, starts
// at model.SeqEnd or ends at model.SeqStart.
func Decode(secs []model.Section) (model.Model, error) {
	k := model.KindMarkov
	tabs, _, err := counts.Decode(k, secs, widths)
	if err != nil {
		return nil, err
	}
	m := &Model{exe: *tabs[tabExe], pool: *tabs[tabPool]}
	for _, t := range []*counts.Table{&m.exe, &m.pool} {
		for i := range t.Counts {
			if p := t.Row(i)[t.Width-1]; p>>32 != 0 || model.Token(p>>16) == model.SeqEnd || model.Token(p) == model.SeqStart {
				return nil, counts.Bad(k, "row %d: transition %#x", i, p)
			}
		}
	}
	m.derive()
	return m, nil
}
