package install

import (
	"path/filepath"
	"strconv"
	"strings"

	"github.com/Virgula0/app-listener/internal/daemonconfig"
)

// SectionKind is the header kind of a top-level daemon.conf section.
type SectionKind int

const (
	SectionWatch SectionKind = iota
	SectionPort
	SectionSecret
)

// ConfigSection is one top-level [watch], [port] or [secret] section of daemon.conf text.
type ConfigSection struct {
	Kind SectionKind
	// Key is the watch root, "tcp/<n>" or the secret scope name.
	Key string
	// Paths are a [watch] section's root and `watch:` paths: the trees it guards.
	Paths []string
	// Off: commented out by TurnOffSections; its vault is still encrypted.
	Off bool
}

// Label is the section's header as a user reads it.
func (s *ConfigSection) Label() string {
	switch s.Kind {
	case SectionPort:
		return "[port " + s.Key + "]"
	case SectionSecret:
		return "[secret " + s.Key + "]"
	}
	return s.Key
}

// ListSections returns the [watch], [port] and [secret] sections of confText in order. [narrow],
// [readable] and the daemon-wide blocks are not listed: a nested section goes with its parent.
func ListSections(confText string) []ConfigSection {
	lines := strings.Split(confText, "\n")
	var out []ConfigSection
	for i, line := range lines {
		s, ok := topLevelSection(line)
		if !ok {
			continue
		}
		if s.Kind == SectionWatch {
			s.Paths = append(s.Paths, s.Key)
			s.Paths = append(s.Paths, sectionWatchPaths(lines[i+1:findSectionEnd(lines, i)])...)
		}
		out = append(out, s)
	}
	return out
}

func topLevelSection(line string) (ConfigSection, bool) {
	t := strings.TrimSpace(line)
	if p, ok := ParseSectionHeaderPath(t); ok && p != "" {
		return ConfigSection{Kind: SectionWatch, Key: p}, true
	}
	if port, ok, err := daemonconfig.ParsePortSection(t); ok && err == nil {
		return ConfigSection{Kind: SectionPort, Key: portKey(port)}, true
	}
	if name, ok, err := daemonconfig.ParseSecretSection(t); ok && err == nil {
		return ConfigSection{Kind: SectionSecret, Key: name}, true
	}
	return ConfigSection{}, false
}

func portKey(port uint16) string { return "tcp/" + strconv.Itoa(int(port)) }

func sectionWatchPaths(body []string) []string {
	var out []string
	for _, l := range body {
		t := strings.TrimSpace(l)
		if !isWatchDirectiveText(t) {
			continue
		}
		p := daemonconfig.UnquotePath(strings.TrimSpace(strings.TrimPrefix(strings.TrimPrefix(t, "watch:"), "watch")))
		if p != "" {
			out = append(out, filepath.Clean(p))
		}
	}
	return out
}

// RemoveSections deletes each picked section's span from confText, plus every [narrow] and
// [readable] section inside a removed [watch] tree: its parent is gone, and the daemon would
// refuse it (or re-parent it under an outer tree it never narrowed). Turned-off copies go too.
func RemoveSections(confText string, picked []ConfigSection) string {
	lines := strings.Split(confText, "\n")
	keep := make([]bool, len(lines))
	for i := range keep {
		keep[i] = true
	}
	for _, s := range pickedSpans(lines, picked) {
		clear(keep[s.start:s.end])
	}
	for _, b := range turnedOffBlocks(lines) {
		if len(pickedSpans(b.body, picked)) > 0 {
			clear(keep[b.start:b.end])
		}
	}
	return joinKept(lines, keep)
}

type lineSpan struct{ start, end int }

// pickedSpans are the spans of the picked sections and of the nested sections that go with them.
func pickedSpans(lines []string, picked []ConfigSection) []lineSpan {
	drop := make(map[sectionID]bool, len(picked))
	var trees []string
	for i := range picked {
		drop[sectionID{picked[i].Kind, picked[i].Key}] = true
		if picked[i].Kind == SectionWatch {
			trees = append(trees, picked[i].Paths...)
		}
	}
	var out []lineSpan
	for i, line := range lines {
		if removedHeader(line, drop, trees) {
			out = append(out, lineSpan{i, findSectionEnd(lines, i)})
		}
	}
	return out
}

type sectionID struct {
	kind SectionKind
	key  string
}

func removedHeader(line string, drop map[sectionID]bool, trees []string) bool {
	if s, ok := topLevelSection(line); ok {
		return drop[sectionID{s.Kind, s.Key}]
	}
	p, _, ok, err := daemonconfig.ParseNestedSection(strings.TrimSpace(line))
	if !ok || err != nil {
		return false
	}
	for _, t := range trees {
		if p == t || isInsidePath(p, t) {
			return true
		}
	}
	return false
}

// RemoveLibraryBlock deletes the `[libraries <name>]` block from confText; absent = unchanged.
func RemoveLibraryBlock(confText, name string) string {
	lines := strings.Split(confText, "\n")
	keep := make([]bool, len(lines))
	for i := range keep {
		keep[i] = true
	}
	for i, l := range lines {
		if n, ok := parseLibrariesHeaderName(l); ok && n == name {
			for j := i; j < findSectionEnd(lines, i); j++ {
				keep[j] = false
			}
		}
	}
	return joinKept(lines, keep)
}

// joinKept joins the kept lines, collapsing only the blank run at the seam of a removed span: the
// rest of the file stays byte-for-byte.
func joinKept(lines []string, keep []bool) string {
	out := make([]string, 0, len(lines))
	seam := false
	for i, l := range lines {
		if !keep[i] {
			seam = true
			continue
		}
		blank := strings.TrimSpace(l) == ""
		if seam && blank && i < len(lines)-1 && len(out) > 0 && strings.TrimSpace(out[len(out)-1]) == "" {
			continue
		}
		seam = seam && blank
		out = append(out, l)
	}
	return strings.Join(out, "\n")
}
