package install

import (
	"errors"
	"fmt"
	"path/filepath"
	"reflect"
	"slices"
	"strings"

	"github.com/Virgula0/app-listener/internal/daemonconfig"
	"github.com/Virgula0/app-listener/internal/forensics/doc"
	"github.com/Virgula0/app-listener/internal/guard"
	ebpf "github.com/Virgula0/app-listener/internal/infrastructure"
)

// RestrictLines applies edits to confText and records each as a `# reviewed:` comment, so a catalog
// refresh doesn't undo it. It fails unless the result grants strictly less and nothing else changed.
func RestrictLines(confText string, edits []doc.RuleEdit) (string, error) {
	text := confText
	for _, e := range edits {
		var err error
		if text, err = restrictLine(text, e); err != nil {
			return "", fmt.Errorf("%s in [watch %s]: %w", e.Line, e.Section, err)
		}
	}
	if err := grantsLess(confText, text); err != nil {
		return "", err
	}
	return text, nil
}

func restrictLine(text string, e doc.RuleEdit) (string, error) {
	if !filepath.IsAbs(e.Line) || !ConfSafePath(e.Line) {
		return "", errors.New("not a path daemon.conf can hold")
	}
	events, err := eventTypes(e.Events)
	if err != nil {
		return "", err
	}
	lines := strings.Split(text, "\n")
	start := findSectionStart(lines, e.Section)
	if start == -1 {
		return "", errors.New("the configuration has no such section")
	}
	out := slices.Clone(lines[:start+1])
	out = append(out, daemonconfig.ReviewedLine{Path: e.Line, Events: events}.String())
	end := findSectionEnd(lines, start)
	found, others := false, false
	for _, l := range lines[start+1 : end] {
		if r, ok := daemonconfig.ParseReviewed(l); ok && r.Path == e.Line {
			continue // this review replaces it
		}
		rule, ok := whitelistLine(l)
		if !ok || rule.Path != e.Line {
			others = others || ok
			out = append(out, l)
			continue
		}
		found = true
		if len(events) > 0 {
			out = append(out, keepIndent(l, quotePath(e.Line)+" "+strings.Join(e.Events, ",")))
		}
	}
	switch {
	case !found:
		return "", errors.New("the section no longer lists it")
	case len(events) == 0 && !others:
		return "", errors.New("it is the section's last program: without it everything there is denied; " +
			"remove it by hand if you mean that")
	}
	return strings.Join(append(out, lines[end:]...), "\n"), nil
}

// whitelistLine parses one whitelist line of a section's body.
func whitelistLine(line string) (BinaryRule, bool) {
	t := strings.TrimSpace(line)
	if !isWhitelistLineText(t) {
		return BinaryRule{}, false
	}
	path, rest, _ := strings.Cut(t, " ")
	if quoted, ok := strings.CutPrefix(t, `"`); ok {
		if path, rest, ok = strings.Cut(quoted, `"`); !ok {
			return BinaryRule{}, false
		}
	}
	r := BinaryRule{Path: path}
	if rest = strings.TrimSpace(rest); rest != "" {
		r.Events = strings.Split(rest, ",")
	}
	return r, true
}

func eventTypes(names []string) ([]ebpf.EventType, error) {
	var out []ebpf.EventType
	for _, n := range names {
		e, ok := ebpf.ParseEventType(strings.TrimSpace(n))
		if !ok {
			return nil, fmt.Errorf("unknown event %q", n)
		}
		out = append(out, e)
	}
	return out, nil
}

// grantsLess parses both texts as the daemon does: every resource must be the same but for whitelist
// lines gone or with fewer events.
func grantsLess(before, after string) error {
	a, err := daemonconfig.Parse([]byte(before))
	if err != nil {
		return fmt.Errorf("the configuration does not parse: %w", err)
	}
	b, err := daemonconfig.Parse([]byte(after))
	if err != nil {
		return fmt.Errorf("the edited configuration does not parse: %w", err)
	}
	changed := errors.New("the edit would change more than those lines: not applied")
	if len(a.Resources) != len(b.Resources) {
		return changed
	}
	less := false
	for i := range a.Resources {
		within, fewer := resourceWithin(b.Resources[i], a.Resources[i])
		if !within {
			return changed
		}
		less = less || fewer
	}
	a.Raw, b.Raw, a.Resources, b.Resources = nil, nil, nil, nil
	switch {
	case !reflect.DeepEqual(a, b):
		return changed
	case !less:
		return errors.New("the edit takes no access away: nothing to apply")
	}
	return nil
}

// resourceWithin reports whether r is limit with whitelist lines removed or limited, and whether any was.
func resourceWithin(r, limit daemonconfig.Resource) (within, less bool) { //nolint:gocritic // copies: their lists are cleared below
	left := slices.Concat(r.Binaries, r.PendingBinaries)
	for _, was := range slices.Concat(limit.Binaries, limit.PendingBinaries) {
		if len(left) == 0 {
			less = true
			break
		}
		is, events := left[0], was.Events
		was.Events, is.Events = nil, nil
		if !reflect.DeepEqual(is, was) {
			less = true // removed
			continue
		}
		ok, fewer := guard.WithinEvents(left[0].Events, events)
		if !ok {
			return false, false
		}
		less = less || fewer
		left = left[1:]
	}
	for _, x := range []*daemonconfig.Resource{&r, &limit} {
		x.Binaries, x.PendingBinaries, x.Reviewed = nil, nil, nil
	}
	return len(left) == 0 && reflect.DeepEqual(r, limit), less
}

// applyReviews keeps what the user's reviews took away in section out of fresh: a reviewed line the
// config still holds keeps its own events, one it doesn't comes back only as far as the review allows.
func applyReviews(confText, section string, fresh []BinaryRule) []BinaryRule {
	reviewed := sectionReviews(confText, section)
	if len(reviewed) == 0 {
		return fresh
	}
	held := map[string]BinaryRule{}
	sectionBody(confText, section, func(t string) {
		if r, ok := whitelistLine(t); ok {
			held[r.Path] = r
		}
	})
	var out []BinaryRule
	for _, b := range fresh {
		if h, ok := held[b.Path]; ok {
			if slices.ContainsFunc(reviewed, func(r daemonconfig.ReviewedLine) bool { return r.Path == b.Path }) {
				b.Events = h.Events
			}
			out = append(out, b)
			continue
		}
		events, err := eventTypes(b.Events)
		if err != nil {
			continue // not a line the daemon could read
		}
		left, ok := guard.CapReviewed(reviewed, b.Path, events)
		if !ok {
			continue
		}
		b.Events = nil
		for _, e := range left {
			b.Events = append(b.Events, e.String())
		}
		out = append(out, b)
	}
	return out
}

func sectionReviews(confText, section string) []daemonconfig.ReviewedLine {
	var out []daemonconfig.ReviewedLine
	sectionBody(confText, section, func(t string) {
		if r, ok := daemonconfig.ParseReviewed(t); ok {
			out = append(out, r)
		}
	})
	return out
}

// keepReviews puts back the review comments of section that rewriting its lines dropped (those
// between them).
func keepReviews(before, after, section string) string {
	have := sectionReviews(after, section)
	lines := strings.Split(after, "\n")
	start := findSectionStart(lines, section)
	for _, r := range sectionReviews(before, section) {
		if start != -1 && !slices.ContainsFunc(have, func(h daemonconfig.ReviewedLine) bool { return h.Path == r.Path }) {
			lines = slices.Insert(lines, start+1, r.String())
		}
	}
	return strings.Join(lines, "\n")
}
