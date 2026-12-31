package guard

import (
	"path/filepath"
	"slices"
	"testing"
)

func TestFindLeftGuards(t *testing.T) {
	dir := t.TempDir()
	// A reload moved the shared pins to g2; the self guard's resource pin stayed in g1. g3 died before its maps were pinned.
	touchPins(t, dir, "al-g1-aaaaaaaaaaaa-res-id", "al-g2-shared-exe-actions", "al-g2-shared-exe-events", "al-g2-shared-owner",
		"al-g2-shared-file-open", "al-g2-bbbbbbbbbbbb-res-id", "al-g3-shared-file-open", "other-tool")
	l, err := FindLeftGuards(dir)
	if err != nil {
		t.Fatal(err)
	}
	want := []leftResource{{"g1", filepath.Join(dir, "al-g1-aaaaaaaaaaaa-")}, {"g2", filepath.Join(dir, "al-g2-bbbbbbbbbbbb-")}}
	if !slices.Equal(l.shared, []string{"g2"}) || !slices.Equal(l.res, want) {
		t.Errorf("shared %v, resources %v; want [g2], %v", l.shared, l.res, want)
	}

	for _, base := range []string{"", filepath.Join(dir, "none")} {
		l, err := FindLeftGuards(base)
		if err != nil {
			t.Fatalf("%q: %v", base, err)
		}
		if known, err := l.Knows(); err != nil || !known {
			t.Errorf("%q: Knows = %v, %v; nothing is left to be admitted to", base, known, err)
		}
	}
}
