package install

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/Virgula0/app-listener/internal/daemonconfig"
)

func scopedLine(r ScopedRule) string {
	line := daemonconfig.DirectiveScopedBinary + " " + quotePath(r.Watch) + " " + quotePath(r.Path)
	if len(r.Events) > 0 {
		line += " " + strings.Join(r.Events, ",")
	}
	return line
}

func writeScoped(b *strings.Builder, rules []ScopedRule) {
	for _, r := range rules {
		b.WriteString(scopedLine(r))
		b.WriteString("\n")
	}
}

// sectionBody calls fn with each trimmed body line of the [watch path] section of confText.
func sectionBody(confText, path string, fn func(t string)) {
	lines := strings.Split(confText, "\n")
	start := findSectionStart(lines, path)
	if start == -1 {
		return
	}
	for _, l := range lines[start+1 : findSectionEnd(lines, start)] {
		fn(strings.TrimSpace(l))
	}
}

// SectionWatchPaths lists the `watch:` paths of the [watch path] section of confText.
func SectionWatchPaths(confText, path string) []string {
	var out []string
	sectionBody(confText, path, func(t string) {
		if isWatchDirectiveText(t) {
			p := strings.TrimSpace(strings.TrimPrefix(strings.TrimPrefix(t, "watch:"), "watch"))
			out = append(out, filepath.Clean(daemonconfig.UnquotePath(p)))
		}
	})
	return out
}

// ParseSectionScoped lists the scoped_binary lines of the [watch path] section of confText, as
// written (a line that doesn't split is left out: the daemon refuses it anyway).
func ParseSectionScoped(confText, path string) []ScopedRule {
	var out []ScopedRule
	sectionBody(confText, path, func(t string) {
		value, ok := daemonconfig.CutDirective(t, daemonconfig.DirectiveScopedBinary)
		if !ok {
			return
		}
		scope, bin, rest, err := daemonconfig.SplitScopedBinary(value)
		if err != nil {
			return
		}
		r := ScopedRule{Watch: scope, Path: bin}
		if rest != "" {
			r.Events = strings.Split(rest, ",")
		}
		out = append(out, r)
	})
	return out
}

// SetSectionScoped replaces the scoped_binary lines of the [watch path] section with rules, written
// after its last whitelist line (else where its first would go).
func SetSectionScoped(confText, path string, rules []ScopedRule) (string, error) {
	lines := strings.Split(confText, "\n")
	start := findSectionStart(lines, path)
	if start == -1 {
		return "", fmt.Errorf("section for %q not found in configuration", path)
	}
	end := findSectionEnd(lines, start)
	section := []string{lines[start]}
	for _, l := range lines[start+1 : end] {
		if _, ok := daemonconfig.CutDirective(strings.TrimSpace(l), daemonconfig.DirectiveScopedBinary); !ok {
			section = append(section, l)
		}
	}
	at, indent := sectionTail(section, 0, len(section)), ""
	for i := 1; i < len(section); i++ {
		if isWhitelistLineText(strings.TrimSpace(section[i])) {
			at, indent = i+1, keepIndent(section[i], "")
		}
	}
	add := make([]string, 0, len(rules))
	for _, r := range rules {
		if !ConfSafePath(r.Watch) || !ConfSafePath(r.Path) {
			return "", fmt.Errorf("refusing to write %q into the configuration: it holds a quote or control "+
				"character", r.Watch+" "+r.Path)
		}
		add = append(add, indent+scopedLine(r))
	}
	section = slices.Insert(section, at, add...)
	return strings.Join(slices.Concat(lines[:start], section, lines[end:]), "\n"), nil
}

// scopeFits: scope is one of the section's watchPaths, or with none strictly inside its path.
func scopeFits(scope, sectionPath string, watchPaths []string) bool {
	if len(watchPaths) > 0 {
		return slices.Contains(watchPaths, scope)
	}
	return strings.HasPrefix(scope, sectionPath+"/")
}

// scopeDir: p is a real directory (no symlink at its end), as a whole-tree scope must be.
func scopeDir(p string) bool {
	fi, err := os.Lstat(p)
	return err == nil && fi.IsDir() && ConfSafePath(p)
}

// refreshScoped computes a refreshed section's scoped_binary lines from the catalog's fresh ones
// (FilterExistingScoped) and the section's current ones, under the same rules as its whitelist: a
// new line needs Admit, KeepExisting keeps a current line whose binary exists, and a retired line
// goes. Every line keeps to a scope the section can hold (scopeFits).
func refreshScoped(fresh, old []ScopedRule, sectionPath string, watchPaths []string, entry *CandidateDir, u User,
	opts RefreshOptions) []ScopedRule {
	same := func(a, b ScopedRule) bool { return a.Watch == b.Watch && a.Path == b.Path }
	var out []ScopedRule
	for _, r := range fresh {
		if opts.Admit == nil || slices.ContainsFunc(old, func(o ScopedRule) bool { return same(o, r) }) ||
			opts.Admit(u, r.BinaryRule) {
			out = append(out, r)
		}
	}
	if opts.KeepExisting {
		for _, r := range old {
			if _, err := os.Stat(r.Path); err == nil && !slices.ContainsFunc(out, func(o ScopedRule) bool { return same(o, r) }) {
				out = append(out, r)
			}
		}
	}
	return slices.DeleteFunc(out, func(r ScopedRule) bool {
		return !scopeFits(r.Watch, sectionPath, watchPaths) || entry.retiredScoped(u, r) ||
			entry.withdrawn(opts.Leaving, u, r.Path, scopedPatterns(u, r.Watch))
	})
}

// retiredScoped: a Retired pattern, or a crash reporter the entry doesn't scope to that watch path.
func (c *CandidateDir) retiredScoped(u User, r ScopedRule) bool {
	for rel, bins := range c.ScopedWhitelist {
		if filepath.Join(u.Home, expandPlaceholders(rel, u.Name, u.Home)) != r.Watch {
			continue
		}
		for pattern := range bins {
			if ok, err := filepath.Match(expandPlaceholders(pattern, u.Name, u.Home), r.Path); err == nil && ok {
				return c.retiredPattern(u, r.Path)
			}
		}
	}
	return c.retired(u, r.Path)
}

// scopedChanges lists the lines of a missing from b, each as "<binary> (<watch path> only)".
func scopedChanges(a, b []ScopedRule) []string {
	var out []string
	for _, r := range a {
		if !slices.ContainsFunc(b, func(o ScopedRule) bool { return o.Watch == r.Watch && o.Path == r.Path }) {
			out = append(out, r.Path+" ("+r.Watch+" only)")
		}
	}
	return out
}

// scanSection re-expands a catalog section's whitelist and scoped lines through opts.Scan (which
// may unlock the vault around it), the scoped ones refreshed against the section's current ones;
// present is which nested targets exist, seen in the same (unlocked) window.
func scanSection(confText, sectionPath string, r *daemonconfig.Resource, c *Candidate,
	opts RefreshOptions) (fresh []BinaryRule, scoped []ScopedRule, present NestedPresence, encrypted bool, err error) {
	watchPaths := SectionWatchPaths(confText, sectionPath)
	fresh, encrypted, err = opts.Scan(r, func() []BinaryRule {
		scoped = c.FilterExistingScoped(watchPaths)
		present = c.Entry.NestedPresent(sectionPath)
		return c.FilterExistingWhitelist()
	})
	if err != nil {
		return nil, nil, nil, false, err
	}
	scoped = refreshScoped(scoped, ParseSectionScoped(confText, sectionPath), sectionPath, watchPaths, &c.Entry,
		c.User, opts)
	return fresh, scoped, present, encrypted, nil
}

// setSectionLines writes a section's whitelist, then its scoped lines after it.
func setSectionLines(confText, sectionPath string, fresh []BinaryRule, scoped []ScopedRule) (string, error) {
	text, err := SetSectionWhitelist(confText, sectionPath, fresh)
	if err != nil {
		return "", err
	}
	return SetSectionScoped(text, sectionPath, scoped)
}

// lineChanges lists the whitelist and scoped lines a refresh admitted and dropped.
func lineChanges(fresh []BinaryRule, old []string, scoped, oldScoped []ScopedRule) (admitted, dropped []string) {
	freshPaths := make([]string, 0, len(fresh))
	for _, b := range fresh {
		freshPaths = append(freshPaths, b.Path)
	}
	admitted = append(missingFrom(freshPaths, old), scopedChanges(scoped, oldScoped)...)
	dropped = append(missingFrom(old, freshPaths), scopedChanges(oldScoped, scoped)...)
	return admitted, dropped
}
