package guard

import (
	"path/filepath"
	"testing"
)

func TestPinnedGuardOver(t *testing.T) {
	dir := t.TempDir()
	resID := func(gen, path string) string { return filepath.Base(PinPrefix(dir, gen, path)) + ResIDPinName }
	touchPins(t, dir, "al-g1-shared-file-open", resID("g1", "/v/data"), resID("g1", EphemeralPinPath("/grouped")),
		resID("g2", "/linkless")) // g2 left no link: nothing enforces it
	for path, want := range map[string]bool{
		"/v/data": true, "/v/data/": true, "/v/data/in": true, "/grouped/in": true, "/v": false, "/v/data2": false,
		"/linkless": false, "/": false,
	} {
		if got, err := PinnedGuardOver(dir, path); err != nil || got != want {
			t.Errorf("PinnedGuardOver(%q) = %v, %v; want %v", path, got, err, want)
		}
	}
	for _, base := range []string{"", filepath.Join(dir, "missing")} {
		if got, err := PinnedGuardOver(base, "/v/data"); err != nil || got {
			t.Errorf("base %q: %v, %v; want no guard", base, got, err)
		}
	}
}
