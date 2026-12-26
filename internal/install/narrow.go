package install

import (
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"

	"github.com/Virgula0/app-listener/internal/daemonconfig"
)

// NarrowSection is one `[narrow <path>]` section, or `[readable <path>]` when Readable: a subtree of
// its parent section judged by Allow, a subset of the parent's whitelist
// (daemonconfig.ParseNestedSection).
type NarrowSection struct {
	Path     string
	Allow    []BinaryRule
	Readable bool
}

func (n NarrowSection) text() string {
	var b strings.Builder
	if n.Readable {
		b.WriteString("\n[readable ")
	} else {
		b.WriteString("\n[narrow ")
	}
	b.WriteString(quotePath(n.Path))
	b.WriteString("]\n\n")
	writeAllow(&b, n.Allow)
	return b.String()
}

// NarrowSectionsFor is c's Narrowed subtrees and Readable paths of location that exist, each granted
// the lines of allow (the location's whitelist) its spec names. A missing one is skipped: daemon.conf
// refuses a [narrow] target that doesn't exist, and would skip a [readable] one.
func (c *CandidateDir) NarrowSectionsFor(location string, allow []BinaryRule) []NarrowSection {
	return c.narrowSectionsAt(location, allow, c.NestedPresent(location))
}

// NestedPresence is which of an entry's [narrow]/[readable] targets of a location exist, as
// NestedPresent saw them.
type NestedPresence map[string]bool

// NestedPresent records which of c's nested targets of location exist now. A refresh takes it while
// the vault is unlocked: once it re-locks, every target inside looks missing.
func (c *CandidateDir) NestedPresent(location string) NestedPresence {
	present := NestedPresence{}
	for rel := range c.Narrowed {
		p := filepath.Join(location, rel)
		if fi, err := os.Lstat(p); err == nil && fi.IsDir() && ConfSafePath(p) {
			present[p] = true
		}
	}
	inputs, _ := c.configInputs(location)
	for rel, dir := range inputs {
		p := filepath.Join(location, rel)
		if fi, err := os.Lstat(p); err == nil && fi.IsDir() == dir && readableTarget(p) {
			present[p] = true
		}
	}
	for rel := range c.Readable {
		if p := filepath.Join(location, rel); readableTarget(p) {
			present[p] = true
		}
	}
	return present
}

func (c *CandidateDir) narrowSectionsAt(location string, allow []BinaryRule, present NestedPresence) []NarrowSection {
	var out []NarrowSection
	for _, rel := range slices.Sorted(maps.Keys(c.Narrowed)) {
		if p := filepath.Join(location, rel); present[p] {
			out = append(out, NarrowSection{Path: p, Allow: narrowAllow(allow, c.Narrowed[rel])})
		}
	}
	inputs, _ := c.configInputs(location)
	for _, rel := range slices.Sorted(maps.Keys(inputs)) {
		if p := filepath.Join(location, rel); present[p] {
			out = append(out, NarrowSection{Path: p, Allow: narrowAllow(allow, c.ConfigReaders)})
		}
	}
	for _, rel := range slices.Sorted(maps.Keys(c.Readable)) {
		if p := filepath.Join(location, rel); present[p] {
			out = append(out, NarrowSection{Path: p, Allow: readableAllow(allow, c.Readable[rel]), Readable: true})
		}
	}
	return out
}

// readableTarget: p is a directory or a single-link regular file (what daemonconfig accepts).
func readableTarget(p string) bool {
	fi, err := os.Lstat(p)
	if err != nil || !ConfSafePath(p) {
		return false
	}
	if fi.IsDir() {
		return true
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	return fi.Mode().IsRegular() && ok && st.Nlink == 1
}

// SeedNarrowed makes c's missing Narrowed directories, whole-tree scopes and ConfigInputs of location
// (inside u's home) as u. One made later, by the app, would sit under the location's wider whitelist until a catalog
// refresh; a config input made by a whitelisted binary would carry what that binary wrote.
func (c *CandidateDir) SeedNarrowed(u User, location string) error {
	seeds := map[string]string{}
	for rel := range c.Narrowed {
		seeds[rel] = ""
	}
	for rel := range c.wholeTreeScopes(u, location) {
		seeds[rel] = ""
	}
	inputs, _ := c.configInputs(location)
	for rel, dir := range inputs {
		seeds[rel] = "\n" // seedPath makes a file holding it; "" makes a directory
		if dir {
			seeds[rel] = ""
		}
	}
	for _, rel := range slices.Sorted(maps.Keys(seeds)) {
		homeRel, err := filepath.Rel(u.Home, filepath.Join(location, rel))
		if err != nil || homeRel == ".." || strings.HasPrefix(homeRel, "../") {
			continue // a system location: nothing to make as the user
		}
		if err := seedPath(u, homeRel, seeds[rel]); err != nil {
			return fmt.Errorf("seeding %s: %w", filepath.Join(location, rel), err)
		}
	}
	return nil
}

// configInputs is c.ConfigInputs at location; none without the hook.
func (c *CandidateDir) configInputs(location string) (map[string]bool, error) {
	if c.ConfigInputs == "" {
		return nil, nil
	}
	hook, ok := configInputHooks[c.ConfigInputs]
	if !ok {
		return nil, fmt.Errorf("unknown config inputs hook %q", c.ConfigInputs)
	}
	return hook(location)
}

// vetConfigInputs refuses a location whose config inputs no section can guard (see ConfigInputs).
func (c *CandidateDir) vetConfigInputs(location string) error {
	if _, err := c.configInputs(location); err != nil {
		return fmt.Errorf("%w: anyone could write a file %s reads as configuration. Keep it and every file it "+
			"includes as regular files inside %s, then run install (or a catalog refresh) again", err,
			filepath.Base(location), location)
	}
	return nil
}

// narrowAllow keeps the lines of allow whose basename spec names, with spec's events where it
// lists some (intersected with the line's own: a narrow only takes access away).
func narrowAllow(allow []BinaryRule, spec map[string][]string) []BinaryRule {
	var out []BinaryRule
	for _, r := range allow {
		events, ok := spec[filepath.Base(r.Path)]
		if !ok {
			continue
		}
		if ev, keep := intersectEvents(r.Events, events); keep {
			out = append(out, BinaryRule{Path: r.Path, Events: ev})
		}
	}
	return out
}

// readableAllow keeps the lines of allow whose basename spec names, only where the line has no event
// list, and writes none: a [readable] line takes no events (daemonconfig readableLinesErr).
func readableAllow(allow []BinaryRule, spec map[string][]string) []BinaryRule {
	var out []BinaryRule
	for _, r := range allow {
		if _, ok := spec[filepath.Base(r.Path)]; ok && len(r.Events) == 0 {
			out = append(out, BinaryRule{Path: r.Path})
		}
	}
	return out
}

// intersectEvents is the narrower of two event lists (nil = every event); keep false when they
// share none.
func intersectEvents(parent, child []string) ([]string, bool) {
	switch {
	case len(child) == 0:
		return slices.Clone(parent), true
	case len(parent) == 0:
		return slices.Clone(child), true
	}
	var out []string
	for _, e := range child {
		if slices.ContainsFunc(parent, func(p string) bool { return strings.EqualFold(p, e) }) {
			out = append(out, e)
		}
	}
	return out, len(out) > 0
}

// SyncNarrows brings the [narrow] and [readable] sections inside sectionPath in line with its new
// whitelist fresh, so a refresh never leaves daemon.conf refusing to load: entry's own are
// regenerated from fresh (added after the section when their target exists in present, a
// [readable] dropped when it no longer does), any other keeps only the lines fresh still grants,
// events narrowed to fresh's. A nil present looks now.
func SyncNarrows(confText, sectionPath string, entry *CandidateDir, fresh []BinaryRule, present NestedPresence) string {
	own := map[string]NarrowSection{}
	if entry != nil {
		if present == nil {
			present = entry.NestedPresent(sectionPath)
		}
		for _, n := range entry.narrowSectionsAt(sectionPath, fresh, present) {
			own[n.Path] = n
		}
	}
	lines := strings.Split(confText, "\n")
	var out []string
	for i := 0; i < len(lines); {
		p, readable, ok, err := daemonconfig.ParseNestedSection(strings.TrimSpace(lines[i]))
		if !ok || err != nil || !isInsidePath(p, sectionPath) {
			out = append(out, lines[i])
			i++
			continue
		}
		end := findSectionEnd(lines, i)
		_, isOwn := own[p]
		switch {
		case !isOwn && readable && entry.readableAt(sectionPath, p):
			// The entry's [readable] whose target is gone: the daemon would only warn and skip it.
		case isOwn:
			n := own[p]
			delete(own, p)
			out = append(out, strings.Split(strings.TrimPrefix(n.text(), "\n"), "\n")...)
			out = trimTrailingBlank(out)
			out = append(out, "")
		default:
			out = append(out, lines[i])
			for _, l := range lines[i+1 : end] {
				if kept, keep := pruneNarrowLine(l, fresh, readable); keep {
					out = append(out, kept)
				}
			}
		}
		i = end
	}
	text := strings.Join(out, "\n")
	if len(own) == 0 {
		return text
	}
	return insertAfterSection(text, sectionPath, own)
}

// readableAt: p is one of c's Readable paths of location.
func (c *CandidateDir) readableAt(location, p string) bool {
	if c == nil {
		return false
	}
	rel, err := filepath.Rel(location, p)
	_, ok := c.Readable[rel]
	return err == nil && ok
}

// pruneNarrowLine keeps a [narrow] body line: comments and blanks as they are, a binary line only
// while fresh lists it, with events narrowed to fresh's. A [readable] line stays only while fresh's
// has no event list.
func pruneNarrowLine(line string, fresh []BinaryRule, readable bool) (string, bool) {
	t := strings.TrimSpace(line)
	if t == "" || strings.HasPrefix(t, "#") {
		return line, true
	}
	path, rest := splitAllowLine(t)
	i := slices.IndexFunc(fresh, func(r BinaryRule) bool { return r.Path == path })
	if i < 0 || (readable && len(fresh[i].Events) > 0) {
		return "", false
	}
	var events []string
	if rest != "" {
		events = strings.Split(rest, ",")
		for j := range events {
			events[j] = strings.TrimSpace(events[j])
		}
	}
	ev, keep := intersectEvents(fresh[i].Events, events)
	if !keep {
		return "", false
	}
	var b strings.Builder
	writeAllow(&b, []BinaryRule{{Path: path, Events: ev}})
	return keepIndent(line, strings.TrimSuffix(b.String(), "\n")), true
}

func splitAllowLine(t string) (path, rest string) {
	if strings.HasPrefix(t, `"`) {
		if end := strings.IndexByte(t[1:], '"'); end != -1 {
			return t[1 : 1+end], strings.TrimSpace(t[2+end:])
		}
	}
	fields := strings.Fields(t)
	return fields[0], strings.TrimSpace(t[len(fields[0]):])
}

// insertAfterSection puts the narrows right after the [watch sectionPath] body: a [narrow] must
// follow its parent.
func insertAfterSection(text, sectionPath string, narrows map[string]NarrowSection) string {
	lines := strings.Split(text, "\n")
	start := findSectionStart(lines, sectionPath)
	if start < 0 {
		return text
	}
	end := findSectionEnd(lines, start)
	var add []string
	for _, p := range slices.Sorted(maps.Keys(narrows)) {
		add = append(add, strings.Split(strings.TrimSuffix(narrows[p].text(), "\n"), "\n")...)
	}
	head := trimTrailingBlank(slices.Clone(lines[:end]))
	merged := slices.Concat(head, add, []string{""}, lines[end:])
	return strings.Join(merged, "\n")
}

func trimTrailingBlank(lines []string) []string {
	for len(lines) > 0 && strings.TrimSpace(lines[len(lines)-1]) == "" {
		lines = lines[:len(lines)-1]
	}
	return lines
}

// wholeTreeScopes are c's ScopedWhitelist paths inside location, relative to it, when c guards its
// locations whole (no WatchRelPaths): each a directory its scoped binary needs to exist up front, as
// that binary can't make it in the guarded parent.
func (c *CandidateDir) wholeTreeScopes(u User, location string) map[string]bool {
	if len(c.WatchRelPaths) > 0 {
		return nil
	}
	out := map[string]bool{}
	for rel := range c.ScopedWhitelist {
		scope := filepath.Join(u.Home, expandPlaceholders(rel, u.Name, u.Home))
		if in, err := filepath.Rel(location, scope); err == nil && in != "." && in != ".." &&
			!strings.HasPrefix(in, "../") {
			out[in] = true
		}
	}
	return out
}
