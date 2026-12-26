package install

import (
	"maps"
	"path/filepath"
	"slices"
	"sync/atomic"

	"github.com/Virgula0/app-listener/internal/catalog"
	"github.com/Virgula0/app-listener/internal/daemonconfig"
)

// Catalog is one immutable version of the critical-directory catalog. A daemon start or reload takes
// one (Current) and hands it to every consumer, so what it grants and the launch rules, reserved
// names and hooks restricting that always come from the same version.
type Catalog struct {
	version  string // empty for one made by NewCatalog
	requires catalog.Requires
	entries  []CandidateDir
	// launchRules indexes every entry's LaunchRules by basename.
	launchRules map[string][]daemonconfig.LaunchRule
	// ownMounts are the basename patterns of every OwnMounts entry's binaries.
	ownMounts []string
}

// NewCatalog indexes entries, which the caller must not change afterwards. It refuses them all when
// one names a hook this binary doesn't have.
func NewCatalog(entries []CandidateDir) (*Catalog, error) {
	c := &Catalog{entries: entries, launchRules: map[string][]daemonconfig.LaunchRule{}}
	for i := range entries {
		e := &entries[i]
		if err := e.checkHooks(); err != nil {
			return nil, err
		}
		for name, rules := range e.LaunchRules {
			c.launchRules[name] = append(c.launchRules[name], rules...)
		}
		if e.OwnMounts {
			for _, p := range slices.Concat(slices.Collect(maps.Keys(e.Whitelist)), e.LibDirWriters) {
				c.ownMounts = append(c.ownMounts, filepath.Base(p))
			}
		}
	}
	slices.Sort(c.ownMounts)
	c.ownMounts = slices.Compact(c.ownMounts)
	return c, nil
}

var current = func() *atomic.Pointer[Catalog] {
	var p atomic.Pointer[Catalog]
	p.Store(embedded)
	return &p
}()

// Current is the catalog this process works with. Take it once per operation: Use may change it.
func Current() *Catalog { return current.Load() }

// Use makes c the process's catalog and returns the one it replaces.
func Use(c *Catalog) (previous *Catalog) { return current.Swap(c) }

// Version is the catalog's version, MAJOR its format.
func (c *Catalog) Version() string { return c.version }

// Requires is the oldest app-listener the catalog works with.
func (c *Catalog) Requires() catalog.Requires { return c.requires }

// Entries are the catalog's entries, in order: read-only, shared by every caller.
func (c *Catalog) Entries() []CandidateDir { return c.entries }

// Entry returns the entry with id, nil when the catalog has none.
func (c *Catalog) Entry(id string) *CandidateDir {
	for i := range c.entries {
		if c.entries[i].ID == id {
			return &c.entries[i]
		}
	}
	return nil
}

// RuledNames lists the binary names with launch rules.
func (c *Catalog) RuledNames() []string { return slices.Sorted(maps.Keys(c.launchRules)) }

// LaunchRules returns a copy of the launch rules for a whitelisted binary named name.
func (c *Catalog) LaunchRules(name string) []daemonconfig.LaunchRule {
	rules := slices.Clone(c.launchRules[name])
	if slices.ContainsFunc(c.ownMounts, func(p string) bool { ok, _ := filepath.Match(p, name); return ok }) {
		rules = append(rules, daemonconfig.LaunchRule{OwnMounts: true})
	}
	return rules
}
