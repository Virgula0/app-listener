package install

import (
	"path/filepath"
	"sort"
	"strings"
)

// TrustGlob is a Whitelist/LibDirWriters glob under a home whose matches the catalog refresh turns
// into trust grants. Fixed are the wildcard-free components between Home and the first wildcard
// one; Name is the last component. The daemon reserves Name below Root (guard_trust.bpf.c #3).
// Lib marks a ReservedLibs pattern, Input a ReservedNames or AnchoredNames one.
type TrustGlob struct {
	Home  string
	Fixed []string
	Name  string
	Lib   bool
	Input bool
}

// LibDirGlob is a LibDirGlobs pattern: Tail holds its components after the wildcard Name.
type LibDirGlob struct {
	TrustGlob
	Tail []string
}

// Root is the glob's leading wildcard-free directory.
func (g TrustGlob) Root() string {
	return filepath.Join(append([]string{g.Home}, g.Fixed...)...)
}

// TrustGlobs returns the entry's wildcarded %HOME% Whitelist and LibDirWriters patterns for one
// user, sorted and de-duplicated. Absolute patterns are skipped (their trees are root-owned), and
// so are fixed paths (FixedBinaryGlobs).
func (c *CandidateDir) TrustGlobs(user, home string) []TrustGlob {
	pats := make([]string, 0, len(c.Whitelist)+len(c.LibDirWriters))
	for p := range c.Whitelist {
		pats = append(pats, p)
	}
	pats = append(pats, c.LibDirWriters...)
	sort.Strings(pats)

	seen := make(map[string]bool)
	var out []TrustGlob
	for _, p := range pats {
		rel, ok := strings.CutPrefix(p, "%HOME%/")
		if !ok || !strings.ContainsAny(rel, "*?[") || seen[p] {
			continue
		}
		seen[p] = true
		out = append(out, splitTrustGlob(home, expandPlaceholders(rel, user, home)))
	}
	return out
}

// FixedBinaryGlobs returns the entry's wildcard-free %HOME% Whitelist binaries for one user, each
// naming the binary below its own directory. Protection #1 pins only the binary's inode, so the
// daemon also reserves its name and every existing directory above it: a same-user process that
// renames a parent away can't recreate the path, and a symlinked binary can't be re-pointed.
func (c *CandidateDir) FixedBinaryGlobs(user, home string) []TrustGlob {
	var out []TrustGlob
	for p := range c.Whitelist {
		if rel, ok := strings.CutPrefix(p, "%HOME%/"); ok && !strings.ContainsAny(rel, "*?[") {
			out = append(out, splitTrustGlob(home, expandPlaceholders(rel, user, home)))
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Root()+"/"+out[i].Name < out[j].Root()+"/"+out[j].Name })
	return out
}

// ReservedLibGlobs returns the entry's %HOME% ReservedLibs patterns for one user, with Lib set.
func (c *CandidateDir) ReservedLibGlobs(user, home string) []TrustGlob {
	return reservedGlobs(c.ReservedLibs, true, user, home)
}

// ReservedNameGlobs returns the entry's %HOME% ReservedNames patterns for one user.
func (c *CandidateDir) ReservedNameGlobs(user, home string) []TrustGlob {
	return reservedGlobs(c.ReservedNames, false, user, home)
}

// AnchoredNameGlobs returns the entry's %HOME% AnchoredNames patterns for one user.
func (c *CandidateDir) AnchoredNameGlobs(user, home string) []TrustGlob {
	return reservedGlobs(c.AnchoredNames, false, user, home)
}

func reservedGlobs(pats []string, lib bool, user, home string) []TrustGlob {
	out := make([]TrustGlob, 0, len(pats))
	for _, p := range pats {
		if rel, ok := strings.CutPrefix(p, "%HOME%/"); ok {
			g := splitTrustGlob(home, expandPlaceholders(rel, user, home))
			g.Lib, g.Input = lib, !lib
			out = append(out, g)
		}
	}
	return out
}

// LibDirGlobs returns, for each wildcarded %HOME%-relative LibDirRelPaths pattern, its first
// wildcard component as the reserved Name below the fixed prefix and the rest as Tail: the catalog
// refresh guards every new match, so only the entry's writers may create one (and nothing planted
// predates the guard).
func (c *CandidateDir) LibDirGlobs(user, home string) []LibDirGlob {
	var out []LibDirGlob
	for _, rel := range c.LibDirRelPaths {
		parts := strings.Split(expandPlaceholders(rel, user, home), "/")
		for i, part := range parts {
			if strings.ContainsAny(part, "*?[") {
				out = append(out, LibDirGlob{TrustGlob{Home: home, Fixed: parts[:i], Name: part}, parts[i+1:]})
				break
			}
		}
	}
	return out
}

// FixedLibDirs returns the entry's wildcard-free LibDirRelPaths for one user as components below
// home, whether or not they exist.
func (c *CandidateDir) FixedLibDirs(user, home string) [][]string {
	var out [][]string
	for _, rel := range c.LibDirRelPaths {
		if rel = expandPlaceholders(rel, user, home); !strings.ContainsAny(rel, "*?[") {
			out = append(out, strings.Split(rel, "/"))
		}
	}
	return out
}

func splitTrustGlob(home, rel string) TrustGlob {
	parts := strings.Split(rel, "/")
	g := TrustGlob{Home: home, Name: parts[len(parts)-1]}
	for _, part := range parts[:len(parts)-1] {
		if strings.ContainsAny(part, "*?[") {
			break
		}
		g.Fixed = append(g.Fixed, part)
	}
	return g
}

// OwnsPath reports whether path is one of the entry's guarded locations for this user: a RelPaths,
// WatchRelPaths or LibDirRelPaths entry (globs matched, not expanded against the filesystem).
func (c *CandidateDir) OwnsPath(user, home, path string) bool {
	pats := c.PathsFor(home, user)
	for _, rel := range c.WatchRelPaths {
		pats = append(pats, filepath.Join(home, expandPlaceholders(rel, user, home)))
	}
	for _, rel := range c.LibDirRelPaths {
		pats = append(pats, filepath.Join(home, expandPlaceholders(rel, user, home)))
	}
	for _, p := range pats {
		if ok, err := filepath.Match(p, path); err == nil && ok {
			return true
		}
	}
	return false
}
