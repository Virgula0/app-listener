package doc

import "testing"

// A score just past the threshold must not read like it, nor either of them like certainty.
func TestPercentileText_NeverRoundsUp(t *testing.T) {
	for x, want := range map[float64]string{0: "p0", 0.5: "p50", 0.9: "p90", 0.997: "p99.7", 0.9912345: "p99.1234",
		0.999997: "p99.9997", 0.9999999: "p99.9999", 1 - 1e-12: "p99.9999", 1: "p100", 0.29: "p29", 0.57: "p57"} {
		if got := PercentileText(x); got != want {
			t.Errorf("%v: %s, want %s", x, got, want)
		}
	}
}
