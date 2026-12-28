package install

import (
	"path/filepath"
	"slices"
	"strings"
)

// ResolveEntry reverse-looks-up which catalog entry an absolute path from the existing
// daemon.conf came from. AbsPaths entries match exactly; RelPaths entries via PathsFor for each
// known user (any location matches the shared whitelist); WatchRelPaths entries also match their
// watch sub-paths (~/.config/discord/Local Storage -> Discord), so a refresh re-expands every
// grouped section. Returns nil for a user-added section.
func (cat *Catalog) ResolveEntry(resourcePath string, users []User) (*CandidateDir, *User) {
	if entry, user := cat.findRoot(resourcePath, users); entry != nil {
		return entry, user
	}
	return cat.findWatchSubPath(resourcePath, users)
}

// catalogEntryMatch returns the user whose expansion of entry contains a path satisfying match, or
// nil. System entries yield the zero user.
func catalogEntryMatch(entry *CandidateDir, users []User, match func(catalogPath string) bool) *User {
	if entry.IsSystem() {
		if slices.ContainsFunc(entry.PathsFor("", ""), match) {
			return &User{}
		}
		return nil
	}
	for j := range users {
		u := &users[j]
		if slices.ContainsFunc(entry.PathsFor(u.Home, u.Name), match) {
			return u
		}
	}
	return nil
}

// findRoot matches one of the entry's own watch roots exactly.
func (cat *Catalog) findRoot(resourcePath string, users []User) (*CandidateDir, *User) {
	for i := range cat.entries {
		entry := &cat.entries[i]
		if u := catalogEntryMatch(entry, users, func(p string) bool { return matchesLocation(p, resourcePath) }); u != nil {
			return entry, u
		}
	}
	return nil, nil
}

// matchesLocation: path is the catalog location pattern, or a match of its globs.
func matchesLocation(pattern, path string) bool {
	if pattern == path {
		return true
	}
	ok, err := filepath.Match(pattern, path)
	return err == nil && ok
}

// findWatchSubPath matches grouped watch sub-paths: a resource path strictly inside a
// catalog root resolves to that entry, so refreshes re-expand every grouped section.
func (cat *Catalog) findWatchSubPath(resourcePath string, users []User) (*CandidateDir, *User) {
	for i := range cat.entries {
		entry := &cat.entries[i]
		if u := catalogEntryMatch(entry, users, func(p string) bool { return isInsidePath(resourcePath, p) }); u != nil {
			return entry, u
		}
	}
	return nil, nil
}

func isInsidePath(path, dir string) bool {
	return path != dir && strings.HasPrefix(path+"/", dir+"/")
}

// SystemWhitelist returns the entry's absolute Whitelist patterns (fixed paths or globs, never
// %HOME%-relative), sorted, for the daemon's live admission of system binaries.
func (c *CandidateDir) SystemWhitelist() []BinaryRule {
	var out []BinaryRule
	for _, r := range c.ExpandWhitelist("", "") {
		if _, raw := c.Whitelist[r.Path]; raw && filepath.IsAbs(r.Path) {
			out = append(out, r) // unchanged by expansion: no %HOME%/%USER%
		}
	}
	return out
}

// WatchPatterns returns the entry's patterns for user expanded to absolute paths: the binaries
// (Whitelist and LibDirWriters, fixed or glob) and the lib dirs (LibDirRelPaths) a catalog refresh
// would admit. The daemon watches their roots for new matches.
func (c *CandidateDir) WatchPatterns(user, home string) (binaries, dirs []string) {
	for _, r := range c.ExpandWhitelist(user, home) {
		binaries = append(binaries, r.Path)
	}
	for _, w := range c.LibDirWriters {
		binaries = append(binaries, expandPlaceholders(w, user, home))
	}
	for _, rel := range c.LibDirRelPaths {
		dirs = append(dirs, filepath.Join(home, expandPlaceholders(rel, user, home)))
	}
	return binaries, dirs
}
