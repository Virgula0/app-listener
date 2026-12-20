package fusion

import (
	"fmt"
	"slices"

	"github.com/Virgula0/app-listener/internal/forensics/model"
)

const (
	secKinds     = "kinds" // I32 [K], ascending
	secTable     = "table" // F64 [K, GridPoints]
	secCount     = "count" // U64 [K], training scores per kind
	secThreshold = "threshold"
)

// Sections is f in container form.
func (f *Fusion) Sections() []model.Section {
	kinds := make([]int32, len(f.kinds))
	for i, k := range f.kinds {
		kinds[i] = int32(k)
	}
	k := len(f.kinds)
	return []model.Section{
		{Kind: model.KindFusion, Name: secKinds, DType: model.I32, Shape: []int{k}, I32: kinds},
		{Kind: model.KindFusion, Name: secTable, DType: model.F64, Shape: []int{k, GridPoints}, F64: f.table},
		{Kind: model.KindFusion, Name: secCount, DType: model.U64, Shape: []int{k}, U64: f.count},
		{Kind: model.KindFusion, Name: secThreshold, DType: model.F64, Shape: []int{1}, F64: []float64{f.threshold}},
	}
}

func bad(format string, a ...any) error {
	return fmt.Errorf("%w: fusion: %s", model.ErrBounds, fmt.Sprintf(format, a...))
}

// Decode rebuilds a Fusion, refusing anything Percentile could mis-rank on: unknown, missing or
// duplicate sections, kinds not ascending scorer kinds, shapes that disagree, unsorted tables, a
// zero count, a threshold outside [0, 1].
func Decode(secs []model.Section) (*Fusion, error) {
	by, err := collect(secs)
	if err != nil {
		return nil, err
	}
	ks, tb, cn, th := by[secKinds], by[secTable], by[secCount], by[secThreshold]
	if !shapesAgree(ks, tb, cn, th) {
		return nil, bad("shapes")
	}
	f := &Fusion{table: tb.F64, count: cn.U64}
	for i, v := range ks.I32 {
		kind := model.Kind(v) //nolint:gosec // range-checked against scorers below
		if v < 0 || v > 255 || !slices.Contains(scorers, kind) || (i > 0 && v <= ks.I32[i-1]) {
			return nil, bad("kinds %v", ks.I32)
		}
		f.kinds = append(f.kinds, kind)
		if err := f.checkRow(i); err != nil {
			return nil, err
		}
	}
	if err := f.SetThreshold(th.F64[0]); err != nil {
		return nil, bad("%v", err)
	}
	return f, nil
}

func shapesAgree(ks, tb, cn, th *model.Section) bool {
	k := len(ks.I32)
	return k >= 1 && len(ks.Shape) == 1 && len(tb.Shape) == 2 && tb.Shape[0] == k &&
		tb.Shape[1] == GridPoints && len(tb.F64) == k*GridPoints && len(cn.Shape) == 1 &&
		len(cn.U64) == k && len(th.F64) == 1
}

func (f *Fusion) checkRow(i int) error {
	if f.count[i] == 0 {
		return bad("%v has no training scores", f.kinds[i])
	}
	row := f.table[i*GridPoints : (i+1)*GridPoints]
	for j := 1; j < len(row); j++ {
		if row[j] < row[j-1] {
			return bad("%v table not sorted", f.kinds[i])
		}
	}
	return nil
}

func collect(secs []model.Section) (map[string]*model.Section, error) {
	want := map[string]model.DType{secKinds: model.I32, secTable: model.F64, secCount: model.U64,
		secThreshold: model.F64}
	by := map[string]*model.Section{}
	for i := range secs {
		s := &secs[i]
		dt, ok := want[s.Name]
		switch {
		case s.Kind != model.KindFusion || !ok:
			return nil, bad("unknown section %v/%q", s.Kind, s.Name)
		case by[s.Name] != nil:
			return nil, bad("duplicate section %q", s.Name)
		case s.DType != dt:
			return nil, bad("section %q type", s.Name)
		}
		by[s.Name] = s
	}
	if len(by) != len(want) {
		return nil, bad("missing section")
	}
	return by, nil
}
