package daemonconfig

import (
	"path/filepath"
	"strings"

	ebpf "github.com/Virgula0/app-listener/internal/infrastructure"
)

// reviewedKey starts the comment recording that the user took access away from a catalog line:
// `# reviewed: "<path>" none|EVENT,…`. A comment, so older versions ignore it.
const reviewedKey = "reviewed:"

// ReviewedLine is what a review left the binary at Path in one section. No Events is no access: the
// opposite of a BinaryRule's.
type ReviewedLine struct {
	Path   string
	Events []ebpf.EventType
}

// ParseReviewed parses a `# reviewed:` comment. An unknown event name grants nothing.
func ParseReviewed(line string) (ReviewedLine, bool) {
	comment, ok := strings.CutPrefix(strings.TrimSpace(line), "#")
	if !ok {
		return ReviewedLine{}, false
	}
	value, ok := strings.CutPrefix(strings.TrimSpace(comment), reviewedKey)
	if !ok {
		return ReviewedLine{}, false
	}
	path, rest, err := splitPathAndRest(strings.TrimSpace(value))
	if err != nil || !filepath.IsAbs(path) {
		return ReviewedLine{}, false
	}
	r := ReviewedLine{Path: path}
	for name := range strings.SplitSeq(rest, ",") {
		if e, ok := ebpf.ParseEventType(strings.TrimSpace(name)); ok {
			r.Events = append(r.Events, e)
		}
	}
	return r, true
}

// String is the comment ParseReviewed reads. Path must hold no quote or control character.
func (r ReviewedLine) String() string {
	events := "none"
	if len(r.Events) > 0 {
		names := make([]string, len(r.Events))
		for i, e := range r.Events {
			names[i] = e.String()
		}
		events = strings.Join(names, ",")
	}
	return "# " + reviewedKey + ` "` + r.Path + `" ` + events
}
