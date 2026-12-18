package install

import (
	"math/rand"
	"slices"
	"strings"
	"testing"

	"github.com/pmezard/go-difflib/difflib"
)

const threeSections = "[watch /a]\n\n\"/usr/bin/a\"\n\nneed_encryption: true\n\n" +
	"[watch /n]\n\n\"/usr/bin/n\"\n\nneed_encryption: true\n\n" +
	"[watch /c]\n\n\"/usr/bin/c\"\n\nneed_encryption: true\n"

func changedLines(diff, prefix string) []string {
	var out []string
	for _, l := range strings.Split(diff, "\n") {
		if strings.HasPrefix(l, prefix) && !strings.HasPrefix(l, prefix+prefix+prefix) {
			out = append(out, l[1:])
		}
	}
	return out
}

func TestUnifiedDiffRemovedSectionStartsAtItsHeader(t *testing.T) {
	removed := strings.Replace(threeSections, "[watch /n]\n\n\"/usr/bin/n\"\n\nneed_encryption: true\n\n", "", 1)
	got := changedLines(UnifiedDiff(threeSections, removed), "-")
	want := []string{"[watch /n]", "", `"/usr/bin/n"`, "", "need_encryption: true", ""}
	if !slices.Equal(got, want) {
		t.Errorf("removed lines = %q, want %q", got, want)
	}
}

func TestUnifiedDiffInsertedSectionStartsAtItsHeader(t *testing.T) {
	without := strings.Replace(threeSections, "[watch /n]\n\n\"/usr/bin/n\"\n\nneed_encryption: true\n\n", "", 1)
	got := changedLines(UnifiedDiff(without, threeSections), "+")
	want := []string{"[watch /n]", "", `"/usr/bin/n"`, "", "need_encryption: true", ""}
	if !slices.Equal(got, want) {
		t.Errorf("added lines = %q, want %q", got, want)
	}
}

func TestUnifiedDiffMatchesDifflibWithoutHeaders(t *testing.T) {
	cases := [][2]string{
		{"", ""},
		{"a\n", "a\n"},
		{"", "a\nb\n"},
		{"a\nb\n", ""},
		{"a\nb\nc\n", "a\nx\nc\n"},
		{"1\n2\n3\n4\n5\n6\n7\n8\n9\n10\n11\n12\n", "1\nx\n3\n4\n5\n6\n7\n8\n9\n10\ny\n12\n"},
		{"a\nb\nb\nc\n", "a\nb\nc\n"},
	}
	for _, c := range cases {
		want, err := difflib.GetUnifiedDiffString(difflib.UnifiedDiff{A: difflib.SplitLines(c[0]),
			B: difflib.SplitLines(c[1]), FromFile: "existing", ToFile: "new", Context: 3})
		if err != nil {
			t.Fatal(err)
		}
		if got := UnifiedDiff(c[0], c[1]); got != want {
			t.Errorf("%q -> %q:\ngot:\n%s\nwant:\n%s", c[0], c[1], got, want)
		}
	}
}

// The slid opcodes must still describe both files exactly.
func TestSlideToHeadersKeepsAValidEdit(t *testing.T) {
	rng := rand.New(rand.NewSource(1))
	alphabet := []string{"[h]\n", "\n", "x\n", "y\n", "[k]\n"}
	gen := func() []string {
		out := make([]string, rng.Intn(14))
		for i := range out {
			out[i] = alphabet[rng.Intn(len(alphabet))]
		}
		return out
	}
	for range 3000 {
		a, b := gen(), gen()
		ops := slideToHeaders(difflib.NewMatcher(a, b).GetOpCodes(), a, b)
		var ra, rb []string
		ai, bj := 0, 0
		for _, c := range ops {
			if c.I1 != ai || c.J1 != bj {
				t.Fatalf("%q -> %q: non-contiguous ops %v", a, b, ops)
			}
			if c.Tag == 'e' && !slices.Equal(a[c.I1:c.I2], b[c.J1:c.J2]) {
				t.Fatalf("%q -> %q: equal op %v spans differing lines", a, b, c)
			}
			ra, rb = append(ra, a[c.I1:c.I2]...), append(rb, b[c.J1:c.J2]...)
			ai, bj = c.I2, c.J2
		}
		if !slices.Equal(ra, a) || !slices.Equal(rb, b) {
			t.Fatalf("%q -> %q: ops %v do not rebuild both sides", a, b, ops)
		}
	}
}
