package counts

import (
	"cmp"
	"slices"
	"testing"

	"github.com/Virgula0/app-listener/internal/forensics/model"
)

func TestTop_KeepsMostFrequent(t *testing.T) {
	keys, ns := Top(map[uint64]uint64{5: 2, 1: 1, 9: 2, 3: 7, 4: 1}, 3, cmp.Compare[uint64])
	if !slices.Equal(keys, []uint64{3, 5, 9}) || !slices.Equal(ns, []uint64{7, 2, 2}) {
		t.Fatalf("Top = %v %v", keys, ns)
	}
	if keys, _ = Top(map[uint64]uint64{8: 1, 2: 1, 6: 1}, 2, cmp.Compare[uint64]); !slices.Equal(keys, []uint64{2, 6}) {
		t.Fatalf("tie-break kept %v, want the lowest keys", keys)
	}
	if _, ns = Top(map[uint64]uint64{1: 1 << 40}, 1, cmp.Compare[uint64]); ns[0] != MaxCount {
		t.Fatalf("count %d not saturated", ns[0])
	}
}

func TestTable_Get(t *testing.T) {
	tab := Table{Keys: []uint64{1, 2, 1, 5, 3, 0}, Counts: []uint64{10, 20, 30}, Width: 2}
	for key, want := range map[[2]uint64]uint64{{1, 2}: 10, {1, 5}: 20, {3, 0}: 30, {1, 3}: 0, {0, 0}: 0, {9, 9}: 0} {
		if got := tab.Get(key[0], key[1]); got != want {
			t.Errorf("Get(%v) = %d, want %d", key, got, want)
		}
	}
}

func TestReasons_KeepsHeaviestDistinct(t *testing.T) {
	r := Reasons{Key: func(a, b *model.Reason) int { return cmp.Compare(a.Exe, b.Exe) }}
	for i := range uint64(20) {
		r.Add(&model.Reason{Exe: i % 12, Weight: float64(i % 12)})
	}
	r.Add(&model.Reason{Exe: 99, Weight: 0})
	got := r.List()
	if len(got) != MaxReasons || got[0].Exe != 11 || got[MaxReasons-1].Exe != 4 {
		t.Fatalf("kept %+v", got)
	}
	if s := r.TopSum(2); s != 11+10.0/2 {
		t.Fatalf("TopSum(2) = %v", s)
	}
}
