package install

import (
	"slices"
	"strings"
	"testing"
)

const turnOffConf = `[settings]
max_inodes: 1000

[watch "/a"]
/bin/a

[watch "/v data"]
watch: /v data/x
# reviewed: "/bin/v" none

/bin/v
need_encryption: true

[narrow "/v data/x/bin"]
/bin/n

[watch "/z"]
/bin/z
`

func keysIn(sections []ConfigSection) []string {
	var out []string
	for _, s := range sections {
		out = append(out, s.Key)
	}
	return out
}

func TestTurnOffSections(t *testing.T) {
	v := ConfigSection{Kind: SectionWatch, Key: "/v data", Paths: []string{"/v data", "/v data/x"}}
	off := TurnOffSections(turnOffConf, []ConfigSection{v})
	if got := keysIn(ListSections(off)); !slices.Equal(got, []string{"/a", "/z"}) || strings.Contains(off, "\n[narrow") {
		t.Fatalf("live sections %q, want the picked one and its [narrow] commented out:\n%s", got, off)
	}
	listed := ListTurnedOff(off)
	if len(listed) != 1 || !listed[0].Off || listed[0].Key != v.Key || !slices.Equal(listed[0].Paths, v.Paths) {
		t.Fatalf("ListTurnedOff = %+v, want %+v", listed, v)
	}
	// As the note tells the user to do by hand.
	var back []string
	in := false
	for _, l := range strings.Split(off, "\n") {
		switch {
		case isTurnedOffStart(l), l == turnedOffEnd:
			in = isTurnedOffStart(l)
		case in:
			back = append(back, strings.TrimPrefix(strings.TrimPrefix(l, "#"), " "))
		default:
			back = append(back, l)
		}
	}
	if got := strings.Join(back, "\n"); got != turnOffConf {
		t.Errorf("turned on again:\n%s\nwant:\n%s", got, turnOffConf)
	}
	// The section before it ends where the turned-off one starts.
	if left := RemoveSections(off, []ConfigSection{{Kind: SectionWatch, Key: "/a", Paths: []string{"/a"}}}); len(ListTurnedOff(left)) != 1 {
		t.Errorf("removing the previous section lost the turned-off one:\n%s", left)
	}
	if left := RemoveSections(off, listed); strings.Contains(left, "/v data") || strings.Contains(left, turnedOffStart) ||
		!slices.Equal(keysIn(ListSections(left)), []string{"/a", "/z"}) {
		t.Errorf("removing the turned-off section left:\n%s", left)
	}
}

func TestListTurnedOffWithoutEndMarker(t *testing.T) {
	text := turnedOffStart + "\n# [watch /v]\n# /bin/v\n\n# a note\n[watch /a]\n/bin/a\n"
	if got := keysIn(ListTurnedOff(text)); !slices.Equal(got, []string{"/v"}) {
		t.Errorf("turned off = %q, want /v", got)
	}
	left := RemoveSections(text, []ConfigSection{{Kind: SectionWatch, Key: "/v", Paths: []string{"/v"}}})
	if !strings.Contains(left, "# a note\n[watch /a]") || strings.Contains(left, "/v") {
		t.Errorf("left:\n%s", left)
	}
}
