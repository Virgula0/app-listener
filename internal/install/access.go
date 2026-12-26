package install

import (
	"cmp"
	"fmt"
	"maps"
	"path/filepath"
	"reflect"
	"slices"
	"strings"

	"github.com/Virgula0/app-listener/internal/daemonconfig"
)

// reordered returns the entry that decides path in next but, though it covered it, not in prev: of two
// covering a path, the first in the catalog wins.
func reordered(prev, next *Catalog, was map[string]bool, path string, users []User) *CandidateDir {
	e, _ := next.ResolveEntry(path, users)
	if e == nil || !was[e.ID] {
		return nil
	}
	if old, _ := prev.ResolveEntry(path, users); old != nil && old.ID == e.ID {
		return nil
	}
	return e
}

// AccessChanges lists what next allows on this host that prev did not, one line each: empty means
// next only restricts, or only touches apps cfg doesn't guard. It compares the catalogs, not the
// configs they produce: a pattern for a program not installed yet would be admitted later, unasked. users
// are all of ListAccounts: a section in a home not mounted now counts too.
func AccessChanges(prev, next *Catalog, cfg *daemonconfig.Config, users []User) []string {
	var out []string
	guarded := map[string]bool{}
	for _, path := range sectionPaths(cfg) {
		was, now := prev.guarding(path, users), next.guarding(path, users)
		if e := reordered(prev, next, was, path, users); e != nil {
			out = append(out, fmt.Sprintf("%s: now sets the whitelist of %s", e.Name, path))
		}
		for id := range was {
			guarded[id] = true
		}
		for id := range now {
			guarded[id] = true
			if !was[id] {
				out = append(out, fmt.Sprintf("%s: now sets the whitelist of %s", next.Entry(id).Name, path))
			}
		}
	}
	for i := range next.entries {
		if cur := &next.entries[i]; guarded[cur.ID] {
			out = append(out, entryChanges(prev.Entry(cur.ID), cur)...)
		}
	}
	for i := range prev.entries {
		if id := prev.entries[i].ID; guarded[id] && next.Entry(id) == nil {
			out = append(out, prev.entries[i].Name+": no longer in the catalog, its rules go with it")
		}
	}
	// By the section's path suffix, whichever entry it is.
	for _, path := range sectionPaths(cfg) {
		out = append(out, uncovered(next.AgentSocketsIn(path), prev.AgentSocketsIn(path), "ssh may hand its keys to %s")...)
		// The section's connections are held to agents while the catalog names a socket (WithAgentSockets).
		out = append(out, uncovered(prev.AgentSocketsIn(path), next.AgentSocketsIn(path), "%s is no longer only for ssh agents")...)
	}
	return append(out, launchChanges(prev, next)...)
}

// entryChanges is what cur allows that old, nil when it is new, did not.
func entryChanges(old, cur *CandidateDir) []string {
	if old == nil {
		old = &CandidateDir{ID: cur.ID, Name: cur.Name}
	}
	var out []string
	for _, field := range slices.Sorted(maps.Keys(accessRules)) {
		for _, change := range accessRules[field](old, cur) {
			out = append(out, cur.Name+": "+change)
		}
	}
	return out
}

func sectionPaths(cfg *daemonconfig.Config) []string {
	paths := slices.Concat(cfg.RuntimePaths, cfg.Absent)
	for i := range cfg.Resources {
		paths = append(paths, cfg.Resources[i].Path, cfg.Resources[i].EncryptionRootOrPath())
	}
	slices.Sort(paths)
	return slices.Compact(paths)
}

// guarding returns the ids of the entries whose rules apply to a section at path.
func (cat *Catalog) guarding(path string, users []User) map[string]bool {
	ids := map[string]bool{}
	if e, _ := cat.ResolveEntry(path, users); e != nil {
		ids[e.ID] = true
	}
	for i := range cat.entries {
		e := &cat.entries[i]
		if e.IsSystem() {
			continue // ResolveEntry matched its one path
		}
		if slices.ContainsFunc(users, func(u User) bool { return e.OwnsPath(u.Name, u.Home, path) }) {
			ids[e.ID] = true
		}
	}
	return ids
}

// accessRules says, for every CandidateDir field (JSON name), what a change of it allows. A field
// missing here fails TestAccessRulesCoverEveryField: a new one must be judged first.
var accessRules = map[string]func(old, cur *CandidateDir) []string{
	"id":      noAccess,
	"name":    anyChange("Name"),
	"removed": noAccess, // only stops the installer offering it

	"rel_paths":         anyChange("RelPaths"),
	"abs_paths":         anyChange("AbsPaths"),
	"runtime_dir":       anyChange("RuntimeDir"),
	"runtime_if":        anyChange("RuntimeIf"),
	"runtime_servers":   anyChange("RuntimeServers"),
	"agent_socket":      anyChange("AgentSocket"),
	"ports":             anyChange("Ports"),
	"secret":            anyChange("Secret"),
	"secret_matches":    anyChange("SecretMatches"),
	"services":          anyChange("Services"),
	"watch_rel_paths":   anyChange("WatchRelPaths"),
	"seed_watch_paths":  anyChange("SeedWatchPaths"),
	"narrowed":          anyChange("Narrowed"),
	"readable":          anyChange("Readable"),
	"config_inputs":     anyChange("ConfigInputs"),
	"config_readers":    anyChange("ConfigReaders"),
	"libs":              anyChange("Libs"),
	"lib_dir_rel_paths": anyChange("LibDirRelPaths"),
	"maintainer":        anyChange("Maintainer"),
	"reserved_libs":     anyChange("ReservedLibs"),
	"bun_launchers":     anyChange("BunLaunchers"),

	"whitelist": func(old, cur *CandidateDir) []string { return gainedLines(old.Whitelist, cur.Whitelist, "") },
	"scoped_whitelist": func(old, cur *CandidateDir) []string {
		out := make([]string, 0, len(cur.ScopedWhitelist))
		for _, tree := range slices.Sorted(maps.Keys(cur.ScopedWhitelist)) {
			out = append(out, gainedLines(old.ScopedWhitelist[tree], cur.ScopedWhitelist[tree], " in "+tree)...)
		}
		return out
	},
	"lib_dir_writers": func(old, cur *CandidateDir) []string {
		// Not the whitelist's: a line with an event list writes no lib_dir.
		return uncovered(cur.LibDirWriters, old.LibDirWriters, "%s may write its libraries")
	},
	"retired": func(old, cur *CandidateDir) []string {
		return uncovered(old.Retired, cur.Retired, "%s is no longer refused")
	},
	"reserved_names": func(old, cur *CandidateDir) []string {
		return uncovered(old.ReservedNames, slices.Concat(cur.ReservedNames, cur.AnchoredNames), "any program may write %s")
	},
	"anchored_names": func(old, cur *CandidateDir) []string {
		return uncovered(old.AnchoredNames, cur.AnchoredNames, "%s may be read through a link")
	},

	// By program name in every entry, guarded or not: launchChanges.
	"launch_rules": noAccess,
	"own_mounts":   noAccess,
}

func noAccess(_, _ *CandidateDir) []string { return nil }

// anyChange is for a field whose every change needs a yes, the restricting ones too: telling them
// apart isn't worth a wrong verdict.
func anyChange(field string) func(old, cur *CandidateDir) []string {
	return func(old, cur *CandidateDir) []string {
		a, b := reflect.ValueOf(old).Elem().FieldByName(field), reflect.ValueOf(cur).Elem().FieldByName(field)
		if a.IsZero() && b.IsZero() || reflect.DeepEqual(a.Interface(), b.Interface()) {
			return nil
		}
		return []string{fmt.Sprintf("%s changes from %v to %v", field, a.Interface(), b.Interface())}
	}
}

// uncovered formats each of patterns that none of by matches wholly.
func uncovered(patterns, by []string, format string) []string {
	var out []string
	for _, p := range patterns {
		if !covered(p, by) {
			out = append(out, fmt.Sprintf(format, p))
		}
	}
	return out
}

// gainedLines lists cur's lines granting an event no old line covering the same programs did.
func gainedLines(old, cur map[string][]string, where string) []string {
	var out []string
	for _, p := range slices.Sorted(maps.Keys(cur)) {
		events := cur[p]
		had := false
		for q, was := range old {
			had = had || covered(p, []string{q}) && eventsWithin(events, was)
		}
		if !had {
			out = append(out, fmt.Sprintf("%s may %s%s", p, cmp.Or(strings.Join(events, ","), "do everything"), where))
		}
	}
	return out
}

// eventsWithin: nil is every event.
func eventsWithin(events, in []string) bool {
	if in == nil || events == nil {
		return in == nil
	}
	return !slices.ContainsFunc(events, func(e string) bool { return !slices.Contains(in, e) })
}

// launchChanges lists the launch rules and mount exemptions next loosens. They go by program name in
// any section, so every entry's count.
func launchChanges(prev, next *Catalog) []string {
	var out []string
	for _, name := range slices.Sorted(maps.Keys(prev.launchRules)) {
		for i := range prev.launchRules[name] {
			if r := &prev.launchRules[name][i]; !hasRule(next.launchRules[name], r) {
				out = append(out, fmt.Sprintf("%s: launch rule dropped: %s", name, ruleText(r)))
			}
		}
	}
	for _, name := range slices.Sorted(maps.Keys(next.launchRules)) {
		for i := range next.launchRules[name] {
			// Its Args letters end the scan of an option cluster: they can hide another rule's Deny.
			if r := &next.launchRules[name][i]; r.Short != nil && !hasRule(prev.launchRules[name], r) {
				out = append(out, fmt.Sprintf("%s: short option rule changed: %s", name, ruleText(r)))
			}
		}
	}
	return append(out, uncovered(next.ownMounts, prev.ownMounts, "%s may run in mounts its user made")...)
}

func hasRule(rules []daemonconfig.LaunchRule, r *daemonconfig.LaunchRule) bool {
	return slices.ContainsFunc(rules, func(o daemonconfig.LaunchRule) bool { return reflect.DeepEqual(o, *r) })
}

func ruleText(r *daemonconfig.LaunchRule) string {
	switch {
	case len(r.Words) > 0:
		return strings.Join(r.Words, " ")
	case r.Short != nil:
		return fmt.Sprintf("-%s (values: %s)", r.Short.Deny, r.Short.Args)
	case r.RootOnly:
		return "root only"
	}
	return cmp.Or(r.Env, r.Argv0, r.Keyword, r.Profile)
}

// Tightened is cat with everything next refuses on top: what must be in force before a program next
// admits gains access. For the trust guard only: its entries list programs of both, to reserve their
// names, so it must never expand a whitelist.
func (cat *Catalog) Tightened(next *Catalog) *Catalog {
	out := &Catalog{version: next.version, launchRules: map[string][]daemonconfig.LaunchRule{}}
	for i := range cat.entries {
		e := cat.entries[i]
		if cur := next.Entry(e.ID); cur != nil {
			e.addReserved(cur)
		}
		out.entries = append(out.entries, e)
	}
	for i := range next.entries {
		if cur := &next.entries[i]; cat.Entry(cur.ID) == nil {
			e := CandidateDir{ID: cur.ID, Name: cur.Name, RelPaths: cur.RelPaths, AbsPaths: cur.AbsPaths, WatchRelPaths: cur.WatchRelPaths}
			e.addReserved(cur)
			out.entries = append(out.entries, e)
		}
	}
	for _, rules := range []map[string][]daemonconfig.LaunchRule{cat.launchRules, next.launchRules} {
		for name := range rules {
			for i := range rules[name] {
				if r := &rules[name][i]; !hasRule(out.launchRules[name], r) {
					out.launchRules[name] = append(out.launchRules[name], *r)
				}
			}
		}
	}
	for _, p := range cat.ownMounts { // an exemption: only what both exempt
		if slices.Contains(next.ownMounts, p) {
			out.ownMounts = append(out.ownMounts, p)
		}
	}
	return out
}

// withdrawn reports whether only leaving, not c, admits path through the patterns pick selects. A
// refresh keeps every line whose file exists, so going back from a newer catalog would otherwise leave
// its programs whitelisted without the rules it had for them.
func (c *CandidateDir) withdrawn(leaving *Catalog, u User, path string, pick func(*CandidateDir) []string) bool {
	if leaving == nil {
		return false
	}
	matches := func(e *CandidateDir) bool {
		return slices.ContainsFunc(pick(e), func(p string) bool {
			ok, err := filepath.Match(expandPlaceholders(p, u.Name, u.Home), path)
			return err == nil && ok
		})
	}
	newer := leaving.Entry(c.ID)
	return newer != nil && matches(newer) && !matches(c)
}

func whitelistPatterns(c *CandidateDir) []string { return slices.Collect(maps.Keys(c.Whitelist)) }

func writerPatterns(c *CandidateDir) []string { return c.LibDirWriters }

// scopedPatterns selects the scoped_binary patterns of the tree watch.
func scopedPatterns(u User, watch string) func(*CandidateDir) []string {
	return func(c *CandidateDir) []string {
		var out []string
		for rel, bins := range c.ScopedWhitelist {
			if filepath.Join(u.Home, expandPlaceholders(rel, u.Name, u.Home)) == watch {
				out = slices.AppendSeq(out, maps.Keys(bins))
			}
		}
		return out
	}
}

// addReserved adds the names other keeps for its own programs. Copies: e shares its catalog's data.
func (c *CandidateDir) addReserved(other *CandidateDir) {
	union := func(a, b []string) []string {
		out := slices.Concat(a, b)
		slices.Sort(out)
		return slices.Compact(out)
	}
	c.ReservedNames = union(c.ReservedNames, other.ReservedNames)
	c.AnchoredNames = union(c.AnchoredNames, other.AnchoredNames)
	c.LibDirWriters = union(c.LibDirWriters, other.LibDirWriters)
	c.LibDirRelPaths = union(c.LibDirRelPaths, other.LibDirRelPaths)
	whitelist := maps.Clone(other.Whitelist)
	if whitelist == nil {
		whitelist = map[string][]string{}
	}
	maps.Copy(whitelist, c.Whitelist)
	c.Whitelist = whitelist
}
