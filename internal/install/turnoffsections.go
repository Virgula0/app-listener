package install

import "strings"

// A turned-off section is one commented out between two marker lines. daemon.conf stays the only
// place naming its vault, which is still encrypted: ListTurnedOff keeps the orphan cleanup from
// deleting that vault's policy, without which it never unlocks again.
const (
	turnedOffStart = "# turned-off:"
	turnedOffEnd   = "# turned-off-end"
	turnedOffNote  = turnedOffStart + ` encrypted, no longer guarded. To guard it again, delete this line, the "# " ` +
		`before each line below and the turned-off-end line.`
)

func isTurnedOffStart(line string) bool {
	return strings.HasPrefix(strings.TrimSpace(line), turnedOffStart)
}

// TurnOffSections comments out the picked sections of confText and the nested sections inside them.
func TurnOffSections(confText string, picked []ConfigSection) string {
	lines := strings.Split(confText, "\n")
	out := make([]string, 0, len(lines))
	next := 0
	for _, s := range pickedSpans(lines, picked) {
		out = append(out, lines[next:s.start]...)
		next = s.end
		end := s.end
		for end > s.start && strings.TrimSpace(lines[end-1]) == "" {
			end--
		}
		out = append(out, turnedOffNote)
		for _, l := range lines[s.start:end] {
			out = append(out, strings.TrimRight("# "+l, " \t"))
		}
		out = append(out, turnedOffEnd)
		out = append(out, lines[end:s.end]...)
	}
	return strings.Join(append(out, lines[next:]...), "\n")
}

// ListTurnedOff returns the sections TurnOffSections commented out of confText.
func ListTurnedOff(confText string) []ConfigSection {
	var out []ConfigSection
	for _, b := range turnedOffBlocks(strings.Split(confText, "\n")) {
		for _, s := range ListSections(strings.Join(b.body, "\n")) {
			s.Off = true
			out = append(out, s)
		}
	}
	return out
}

// turnedOffBlock is one commented-out section: its lines with the markers, and its body uncommented.
type turnedOffBlock struct {
	lineSpan
	body []string
}

// turnedOffBlocks: a block whose end marker is gone ends at its first line that isn't a comment.
func turnedOffBlocks(lines []string) []turnedOffBlock {
	var out []turnedOffBlock
	for i := 0; i < len(lines); i++ {
		if !isTurnedOffStart(lines[i]) {
			continue
		}
		var b turnedOffBlock
		b.start = i
		for i++; i < len(lines); i++ {
			l, comment := strings.CutPrefix(strings.TrimSpace(lines[i]), "#")
			if !comment || isTurnedOffStart(lines[i]) {
				i--
				break
			}
			if strings.TrimSpace(lines[i]) == turnedOffEnd {
				break
			}
			b.body = append(b.body, strings.TrimPrefix(l, " "))
		}
		b.end = min(i+1, len(lines))
		out = append(out, b)
	}
	return out
}
