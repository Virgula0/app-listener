// Package counts is the count table the rarity and Markov models store: fixed-width uint64 key
// rows sorted ascending with one count each, binary searched (no map reaches the container).
package counts

import (
	"cmp"
	"fmt"
	"slices"

	"github.com/Virgula0/app-listener/internal/forensics/model"
)

// MaxCount bounds every count: sums over a container's rows (< 2^24 of them) can't overflow.
const MaxCount = 1 << 32

// Table holds len(Counts) rows of Width keys each.
type Table struct {
	Keys   []uint64
	Counts []uint64
	Width  int
}

// Get is the count of the row equal to key (len Width), 0 when absent.
func (t *Table) Get(key ...uint64) uint64 {
	w := t.Width
	lo, hi := 0, len(t.Counts)
	for lo < hi {
		mid := int(uint(lo+hi) >> 1)
		switch c := slices.Compare(t.Keys[mid*w:mid*w+w], key); {
		case c == 0:
			return t.Counts[mid]
		case c < 0:
			lo = mid + 1
		default:
			hi = mid
		}
	}
	return 0
}

// Row is row i's keys.
func (t *Table) Row(i int) []uint64 { return t.Keys[i*t.Width : (i+1)*t.Width] }

// Top is the limit largest counts (ties: lowest key), sorted by key; counts saturate at MaxCount.
func Top[K comparable](m map[K]uint64, limit int, compare func(a, b K) int) (keys []K, ns []uint64) {
	type kv struct {
		k K
		n uint64
	}
	all := make([]kv, 0, len(m))
	for k, n := range m {
		all = append(all, kv{k, min(n, MaxCount)})
	}
	if len(all) > limit {
		slices.SortFunc(all, func(a, b kv) int { return cmp.Or(cmp.Compare(b.n, a.n), compare(a.k, b.k)) })
		all = all[:limit]
	}
	slices.SortFunc(all, func(a, b kv) int { return compare(a.k, b.k) })
	keys, ns = make([]K, len(all)), make([]uint64, len(all))
	for i, e := range all {
		keys[i], ns[i] = e.k, e.n
	}
	return keys, ns
}

// Sections are t as "<name>.key" ([rows, Width], or [rows] when Width is 1) and "<name>.n".
func (t *Table) Sections(kind model.Kind, name string) []model.Section {
	shape := []int{len(t.Counts)}
	if t.Width > 1 {
		shape = []int{len(t.Counts), t.Width}
	}
	return []model.Section{
		{Kind: kind, Name: name + ".key", DType: model.U64, Shape: shape, U64: t.Keys},
		{Kind: kind, Name: name + ".n", DType: model.U64, Shape: []int{len(t.Counts)}, U64: t.Counts},
	}
}

// Bad wraps model.ErrBounds with kind's message.
func Bad(kind model.Kind, format string, a ...any) error {
	return fmt.Errorf("%w: %s: %s", model.ErrBounds, kind, fmt.Sprintf(format, a...))
}

// Decode is the tables named in widths (name -> row width) plus the U64 scalar arrays named in
// scalars, from secs of kind: exactly those sections, each once, keys strictly ascending, counts
// in [1, MaxCount]. Score-specific checks are the caller's.
func Decode(kind model.Kind, secs []model.Section, widths map[string]int, scalars ...string) (
	tables map[string]*Table, arrays map[string][]uint64, err error,
) {
	want := map[string]int{} // section -> width, 0 for a scalar array
	for name, w := range widths {
		want[name+".key"], want[name+".n"] = w, 1
	}
	for _, name := range scalars {
		want[name] = 0
	}
	got := map[string][]uint64{}
	for i := range secs {
		s := &secs[i]
		w, ok := want[s.Name]
		if !ok {
			return nil, nil, Bad(kind, "unknown section %q", s.Name)
		}
		if _, dup := got[s.Name]; dup {
			return nil, nil, Bad(kind, "duplicate section %q", s.Name)
		}
		if s.Kind != kind || s.DType != model.U64 || !shapeOK(s, w) {
			return nil, nil, Bad(kind, "section %q: kind %v, dtype %d, shape %v", s.Name, s.Kind, s.DType, s.Shape)
		}
		got[s.Name] = s.U64
	}
	for name := range want {
		if _, ok := got[name]; !ok {
			return nil, nil, Bad(kind, "missing section %q", name)
		}
	}
	tables = map[string]*Table{}
	for name, w := range widths {
		t := &Table{Keys: got[name+".key"], Counts: got[name+".n"], Width: w}
		if err = t.validate(); err != nil {
			return nil, nil, Bad(kind, "%s: %v", name, err)
		}
		tables[name] = t
	}
	arrays = map[string][]uint64{}
	for _, name := range scalars {
		arrays[name] = got[name]
	}
	return tables, arrays, nil
}

func shapeOK(s *model.Section, width int) bool {
	if len(s.U64) == 0 {
		return false
	}
	if width <= 1 {
		return len(s.Shape) == 1 && s.Shape[0] == len(s.U64)
	}
	return len(s.Shape) == 2 && s.Shape[1] == width && s.Shape[0]*width == len(s.U64)
}

func (t *Table) validate() error {
	if len(t.Keys) != len(t.Counts)*t.Width {
		return fmt.Errorf("%d keys for %d counts", len(t.Keys)/t.Width, len(t.Counts))
	}
	for i, n := range t.Counts {
		if n == 0 || n > MaxCount {
			return fmt.Errorf("row %d: count %d outside [1, %d]", i, n, uint64(MaxCount))
		}
		if i > 0 && slices.Compare(t.Row(i-1), t.Row(i)) >= 0 {
			return fmt.Errorf("keys not strictly ascending at row %d", i)
		}
	}
	return nil
}

// MaxReasons is the most Reasons a Score returns.
const MaxReasons = 8

// Reasons keeps the MaxReasons heaviest with Weight > 0, Weight descending. Key orders ties and
// names a cause: a second Reason with an equal key is dropped.
type Reasons struct {
	Key func(a, b *model.Reason) int
	r   [MaxReasons]model.Reason
	n   int
}

func (t *Reasons) less(a, b *model.Reason) bool {
	return cmp.Or(cmp.Compare(b.Weight, a.Weight), t.Key(a, b)) < 0
}

// Add offers r.
func (t *Reasons) Add(r *model.Reason) {
	if r.Weight <= 0 {
		return
	}
	for i := range t.n {
		if t.Key(&t.r[i], r) == 0 {
			return
		}
	}
	i := t.n
	if i == MaxReasons {
		if !t.less(r, &t.r[i-1]) {
			return
		}
		i--
	} else {
		t.n++
	}
	for ; i > 0 && t.less(r, &t.r[i-1]); i-- {
		t.r[i] = t.r[i-1]
	}
	t.r[i] = *r
}

// List is the kept Reasons, heaviest first.
func (t *Reasons) List() []model.Reason { return slices.Clone(t.r[:t.n]) }

// TopSum is w1 + w2/2 + ... + wk/2^(k-1) over the k heaviest kept: at most twice the heaviest.
func (t *Reasons) TopSum(k int) float64 {
	sum, scale := 0.0, 1.0
	for i := range min(t.n, k) {
		sum += t.r[i].Weight * scale
		scale /= 2
	}
	return sum
}
