package install

import (
	"maps"
	"path/filepath"
	"slices"
	"strings"

	"github.com/Virgula0/app-listener/internal/daemonconfig"
)

// decider is a catalog entry that sets a section's programs, for one user.
type decider struct {
	entry *CandidateDir
	user  User
}

// deciders returns who sets the programs of s in cat, nil for the operator's own section.
func (cat *Catalog) deciders(s *ConfigSection, users []User) []decider {
	if s.Kind == SectionWatch {
		if e, u := cat.ResolveEntry(s.Key, users); e != nil {
			return []decider{{e, *u}}
		}
	}
	var out []decider
	for i := range cat.entries {
		e := &cat.entries[i]
		for _, u := range users {
			if e.decidesUnwatched(s, u) {
				out = append(out, decider{e, u})
			}
		}
	}
	return out
}

// decidesUnwatched is for the sections ResolveEntry doesn't know: runtime, port and secret.
func (c *CandidateDir) decidesUnwatched(s *ConfigSection, u User) bool {
	switch s.Kind {
	case SectionWatch:
		return c.IsRuntime() && c.RuntimePath(u) == s.Key
	case SectionPort:
		return slices.ContainsFunc(c.Ports, func(p uint16) bool { return portKey(p) == s.Key })
	case SectionSecret:
		return c.IsSecret() && c.Secret == s.Key
	}
	return false
}

// programLine splits a trimmed section line naming a program; patterns selects what admits it.
func programLine(t string, u User) (path string, patterns func(*CandidateDir) []string, ok bool) {
	if value, scoped := daemonconfig.CutDirective(t, daemonconfig.DirectiveScopedBinary); scoped {
		watch, bin, _, err := daemonconfig.SplitScopedBinary(value)
		return bin, scopedPatterns(u, watch), err == nil
	}
	if keyword, bin, lib := parseLibDirLine(t); lib {
		return bin, func(c *CandidateDir) []string { return c.LibDirWriters }, keyword == daemonconfig.DirectiveLibBinary
	}
	r, ok := whitelistLine(t)
	return r.Path, func(c *CandidateDir) []string { return slices.Collect(maps.Keys(c.Whitelist)) }, ok
}

// admits reports whether one of ds has a pattern for the program of line t.
func admits(ds []decider, t string) bool {
	return slices.ContainsFunc(ds, func(d decider) bool {
		path, patterns, ok := programLine(t, d.user)
		return ok && slices.ContainsFunc(patterns(d.entry), func(p string) bool {
			match, err := filepath.Match(expandPlaceholders(p, d.user.Name, d.user.Home), path)
			return err == nil && match
		})
	})
}

// Withdraw takes out of confText every program line that leaving admits and cat doesn't: a rollback's
// first step, as cat has no launch rules for those programs. It goes by the text, so a section whose
// folder is missing now counts, and by who decides the section, so one cat has no entry for counts too
// (it stays, guarded). users are all of ListAccounts.
func (cat *Catalog) Withdraw(confText string, leaving *Catalog, users []User) (string, []SectionChange) {
	var changes []SectionChange
	lines := strings.Split(confText, "\n")
	keep := make([]bool, len(lines))
	var trees []string // [watch] sections that lost a line: their [narrow] and [readable] must too
	for i := range lines {
		keep[i] = true
	}
	for i := range lines {
		name, was, now := cat.sectionDeciders(lines[i], leaving, users)
		if len(was) == 0 {
			continue
		}
		change := SectionChange{Section: name}
		for j := i + 1; j < findSectionEnd(lines, i); j++ {
			if t := strings.TrimSpace(lines[j]); admits(was, t) && !admits(now, t) {
				path, _, _ := programLine(t, User{})
				change.Dropped = append(change.Dropped, path)
				keep[j] = false
			}
		}
		if len(change.Dropped) > 0 {
			changes = append(changes, change)
			trees = append(trees, name)
		}
	}
	if len(changes) == 0 {
		return confText, nil
	}
	text := joinKept(lines, keep)
	for _, path := range trees {
		if findSectionStart(strings.Split(text, "\n"), path) != -1 {
			text = SyncNarrows(text, path, nil, sectionRules(text, path), nil)
		}
	}
	return text, changes
}

// sectionDeciders returns who decides the section or library block header opens, in leaving and in cat.
func (cat *Catalog) sectionDeciders(header string, leaving *Catalog, users []User) (name string, was, now []decider) {
	if s, ok := topLevelSection(header); ok {
		return s.Label(), leaving.deciders(&s, users), cat.deciders(&s, users)
	}
	if name, ok := parseLibrariesHeaderName(header); ok {
		return name, leaving.blockDeciders(name, users), cat.blockDeciders(name, users)
	}
	return "", nil, nil
}

// blockDeciders returns the entries whose [libraries] block for a user is called name.
func (cat *Catalog) blockDeciders(name string, users []User) []decider {
	var out []decider
	for i := range cat.entries {
		for _, u := range append([]User{{}}, users...) {
			if e := &cat.entries[i]; e.libraryBlockName(u.Name) == name {
				out = append(out, decider{e, u})
			}
		}
	}
	return out
}

func sectionRules(confText, path string) []BinaryRule {
	var out []BinaryRule
	sectionBody(confText, path, func(t string) {
		if r, ok := whitelistLine(t); ok {
			out = append(out, r)
		}
	})
	return out
}
