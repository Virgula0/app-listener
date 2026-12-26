package install

import (
	"errors"
	"fmt"
	"maps"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/Virgula0/app-listener/internal/daemonconfig"
	"github.com/Virgula0/app-listener/internal/guard"
	ebpf "github.com/Virgula0/app-listener/internal/infrastructure"
)

// What a catalog may never do, however it was signed: its key alone must not open every secret, run
// a script or lift another app's restrictions. A failed check refuses the whole catalog.

// requiredEntries are the entries code finds by id: a catalog without one would silently stop
// offering what hangs on it.
var requiredEntries = []string{idClaudeCode, idFirefox, idChrome, idChromium, idBrave}

// ownMountsEntries may set OwnMounts, which exempts by basename.
var ownMountsEntries = []string{"steam"}

// wineBinaries: every Windows program Proton runs has Wine's preloader as its exe, so trusting one
// trusts `wine cmd /c type`.
var wineBinaries = []string{"wine", "wine64", "wine-preloader", "wine64-preloader", "wineserver"}

// maxEphemeralFree is the first port of the default ephemeral range, which the daemon refuses.
const maxEphemeralFree = 32768

var (
	entryID = regexp.MustCompile(`^[a-z0-9]+(-[a-z0-9]+)*$`)
	// plainName: a file name safe in a shell startup file too (BunLaunchers).
	plainName = regexp.MustCompile(`^[A-Za-z0-9_.][A-Za-z0-9_.-]*$`)
	envVar    = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
)

func checkCatalog(cat *Catalog) error {
	var errs []error
	for i := range cat.entries {
		e := &cat.entries[i]
		for _, check := range []func(*CandidateDir) error{checkName, checkLocations, checkBinaries, checkEvents,
			checkServer, checkWatches, checkScopes, checkNested, checkLibraries, checkReserved, checkMaintainer,
			checkLaunchRules} {
			if err := check(e); err != nil {
				errs = append(errs, fmt.Errorf("catalog: %s: %w", e.ID, err))
			}
		}
	}
	for _, check := range []func(*Catalog) error{checkUnique, checkOwnMounts, checkRuleSets} {
		if err := check(cat); err != nil {
			errs = append(errs, fmt.Errorf("catalog: %w", err))
		}
	}
	return errors.Join(errs...)
}

func checkName(e *CandidateDir) error {
	if !entryID.MatchString(e.ID) {
		return fmt.Errorf("id %q is not lowercase words joined by '-'", e.ID)
	}
	if e.Name == "" || !ConfSafePath(e.Name) {
		return fmt.Errorf("name %q can't be written to daemon.conf", e.Name)
	}
	if e.Removed != "" && (!ConfSafePath(e.Removed) || slices.Contains(requiredEntries, e.ID)) {
		return errors.New("removed: a quote or control character, or an entry code relies on")
	}
	return nil
}

// checkHomeRel accepts a clean path below a home, never the home itself.
func checkHomeRel(p string) error {
	if p == "" || p == "." || filepath.IsAbs(p) || filepath.Clean(p) != p || p == ".." || strings.HasPrefix(p, "../") {
		return fmt.Errorf("%q is not a clean home-relative path", p)
	}
	return checkPattern(p)
}

// checkAbs accepts a clean absolute path, or one below %HOME%.
func checkAbs(p string) error {
	if rel, ok := strings.CutPrefix(p, "%HOME%/"); ok {
		return checkHomeRel(rel)
	}
	if !filepath.IsAbs(p) || filepath.Clean(p) != p || p == "/" {
		return fmt.Errorf("%q is not a clean absolute or %%HOME%%/ path", p)
	}
	return checkPattern(p)
}

// checkPattern refuses what daemon.conf can't hold, and glob syntax but '*' and '?': no name check
// sees through a class or an escape.
func checkPattern(p string) error {
	if !ConfSafePath(p) || strings.ContainsAny(p, `[]\`) {
		return fmt.Errorf("%q: quotes, control characters, brackets and backslashes are not allowed", p)
	}
	return nil
}

func checkEach(check func(string) error, lists ...[]string) error {
	for _, p := range slices.Concat(lists...) {
		if err := check(p); err != nil {
			return err
		}
	}
	return nil
}

func checkLocations(e *CandidateDir) error {
	kinds := 0
	for _, n := range []int{len(e.RelPaths), len(e.AbsPaths), len(e.RuntimeDir), len(e.Ports), len(e.Secret)} {
		if n > 0 {
			kinds++
		}
	}
	if kinds != 1 {
		return errors.New("set exactly one of rel_paths, abs_paths, runtime_dir, ports and secret")
	}
	if err := checkEach(checkHomeRel, e.RelPaths); err != nil {
		return err
	}
	for _, p := range e.AbsPaths {
		if !filepath.IsAbs(p) {
			return fmt.Errorf("abs_paths: %q is not absolute", p)
		}
	}
	return checkEach(checkAbs, e.AbsPaths, e.RuntimeServers)
}

// checkBinaries refuses a binary any program can steer at the secret: general tools, Wine, and crash
// reporters but in a scope of their own. A name must be literal, or no name check holds.
func checkBinaries(e *CandidateDir) error {
	for p := range e.Whitelist {
		if err := checkBinary(p); err != nil {
			return err
		}
		if slices.Contains(crashReporters, filepath.Base(p)) {
			return fmt.Errorf("%s is a crash reporter: scope it to its own database", p)
		}
	}
	for _, bins := range e.ScopedWhitelist {
		for p := range bins {
			if err := checkBinary(p); err != nil {
				return err
			}
		}
	}
	for _, p := range e.LibDirWriters {
		if err := checkWriter(p); err != nil {
			return err
		}
	}
	for _, l := range e.BunLaunchers {
		if !plainName.MatchString(l) {
			return fmt.Errorf("bun_launchers: %q is not a command name", l)
		}
	}
	for _, p := range e.Libs {
		// Trusted in every whitelisted program, not this app's alone: never a file a user can write.
		if !strings.HasPrefix(p, "/usr/") {
			return fmt.Errorf("libs: %s is not below /usr", p)
		}
	}
	return checkEach(checkAbs, e.Libs, e.Retired)
}

// binaryPatterns are the names c gives any access.
func (c *CandidateDir) binaryPatterns() []string {
	out := slices.Concat(slices.Collect(maps.Keys(c.Whitelist)), c.LibDirWriters)
	for _, bins := range c.ScopedWhitelist {
		out = slices.AppendSeq(out, maps.Keys(bins))
	}
	return out
}

func checkBinary(p string) error {
	base := filepath.Base(p)
	switch {
	case strings.ContainsAny(base, "*?"):
		return fmt.Errorf("%s: a whitelisted binary's name can't hold a wildcard", p)
	case namedGeneralTool(p):
		return fmt.Errorf("%s is a general tool: any script could read through it", p)
	case slices.Contains(wineBinaries, base):
		return fmt.Errorf("%s is Wine, which runs any Windows program", p)
	case guard.IsLoaderPattern(base):
		return fmt.Errorf("%s is the dynamic loader, which runs any program", p)
	}
	return checkAbs(p)
}

// checkWriter: as checkBinary, for a lib_dir writer, whose name may be a pattern the daemon can reserve.
func checkWriter(p string) error {
	base := filepath.Base(p)
	if _, _, ok := guard.ParseGlobName(base); !ok {
		return fmt.Errorf("%s: only exact, prefix* and *suffix names can be reserved", p)
	}
	// Without its version too: python3* and *thon3 reach python3.12.
	unversioned := strings.TrimRight(strings.TrimSuffix(base, "*"), "0123456789.")
	if slices.ContainsFunc(slices.Concat(generalTools, wineBinaries, crashReporters), func(tool string) bool {
		whole, _ := filepath.Match(base, tool)
		bare, _ := filepath.Match(unversioned, tool)
		return whole || bare
	}) {
		return fmt.Errorf("%s names a general tool, Wine or a crash reporter", p)
	}
	if guard.IsLoaderPattern(base) {
		return fmt.Errorf("%s names the dynamic loader, which runs any program", p)
	}
	return checkAbs(p)
}

func checkEvents(e *CandidateDir) error {
	lists := []map[string][]string{e.Whitelist, e.ConfigReaders}
	for _, nested := range []map[string]map[string][]string{e.ScopedWhitelist, e.Narrowed, e.Readable} {
		for _, m := range nested {
			lists = append(lists, m)
		}
	}
	for _, m := range lists {
		for bin, events := range m {
			for _, ev := range events {
				if _, ok := ebpf.ParseEventType(ev); !ok || ev != strings.ToUpper(ev) {
					return fmt.Errorf("%s: unknown event %q", bin, ev)
				}
			}
		}
	}
	return nil
}

// checkServer checks the entries that guard no home or system tree.
func checkServer(e *CandidateDir) error {
	if e.AgentSocket != "" && !plainName.MatchString(e.AgentSocket) {
		return fmt.Errorf("agent_socket %q is not a file name", e.AgentSocket)
	}
	switch {
	case e.IsRuntime():
		return checkRuntime(e)
	case len(e.Ports) > 0:
		for _, p := range e.Ports {
			if p == 0 || p >= maxEphemeralFree {
				return fmt.Errorf("port %d is 0 or in the ephemeral range", p)
			}
		}
		return checkOnlyEvents(e.Whitelist, "CONNECT", "MKNOD")
	case e.IsSecret():
		return checkSecret(e)
	}
	return nil
}

// checkRuntime: a DELETE for a binary its caller can steer into removing the runtime root would let
// the user recreate it unguarded.
func checkRuntime(e *CandidateDir) error {
	if !plainName.MatchString(e.RuntimeDir) {
		return fmt.Errorf("runtime_dir %q is not one directory name", e.RuntimeDir)
	}
	if err := checkHomeRel(e.RuntimeIf); err != nil {
		return fmt.Errorf("runtime_if: %w", err)
	}
	for bin, events := range e.Whitelist {
		if events == nil {
			return fmt.Errorf("%s needs an explicit event list in a runtime directory", bin)
		}
		if slices.Contains([]string{"systemd", "gpgconf", "rmdir", "mkdir"}, filepath.Base(bin)) &&
			slices.Contains(events, "DELETE") {
			return fmt.Errorf("%s may not DELETE: it can remove the runtime directory", bin)
		}
	}
	return nil
}

func checkSecret(e *CandidateDir) error {
	if _, _, err := daemonconfig.ParseSecretSection("[secret " + e.Secret + "]"); err != nil || !ConfSafePath(e.Secret) {
		return fmt.Errorf("secret %q is not a scope name", e.Secret)
	}
	if len(e.SecretMatches) == 0 {
		return errors.New("a secret needs secret_matches")
	}
	for _, m := range e.SecretMatches {
		if _, _, err := daemonconfig.ParseSecretMatch("match " + m); err != nil || !ConfSafePath(m) {
			return fmt.Errorf("secret_matches: %q is not `key=value ...`", m)
		}
	}
	for bin, events := range e.Whitelist {
		if events != nil {
			if err := checkOnlyEvents(map[string][]string{bin: events}, "READ", "WRITE", "DELETE"); err != nil {
				return err
			}
		}
	}
	return nil
}

func checkOnlyEvents(wl map[string][]string, allowed ...string) error {
	for bin, events := range wl {
		if events == nil || slices.ContainsFunc(events, func(ev string) bool { return !slices.Contains(allowed, ev) }) {
			return fmt.Errorf("%s: only %s apply here", bin, strings.Join(allowed, ", "))
		}
	}
	return nil
}

func below(dir, p string) bool { return strings.HasPrefix(p, dir+"/") }

// emptySeed: blank, or a JSON object holding at most empty ones. A seed is written into the user's home,
// where a program would act on more.
var emptySeed = regexp.MustCompile(`^\s*(\{\s*("\w+"\s*:\s*\{\s*\}\s*)?\}\s*)?$`)

func checkWatches(e *CandidateDir) error {
	if len(e.WatchRelPaths) > 0 && len(e.RelPaths) != 1 {
		return errors.New("watch_rel_paths needs exactly one rel_paths entry")
	}
	for _, w := range e.WatchRelPaths {
		if err := checkHomeRel(w); err != nil {
			return err
		}
		if !below(e.RelPaths[0], w) {
			return fmt.Errorf("watch_rel_paths: %s is not inside %s", w, e.RelPaths[0])
		}
	}
	for s, content := range e.SeedWatchPaths {
		if !emptySeed.MatchString(content) {
			return fmt.Errorf("seed_watch_paths: %s may only be made empty", s)
		}
		if !slices.Contains(e.WatchRelPaths, s) {
			return fmt.Errorf("seed_watch_paths: %s is not one of watch_rel_paths", s)
		}
	}
	return nil
}

// checkScopes: a scope is a watch path, or inside a location guarded whole, and its binary has no
// whitelist line, or the daemon refuses the config.
func checkScopes(e *CandidateDir) error {
	for rel, bins := range e.ScopedWhitelist {
		if err := checkHomeRel(rel); err != nil {
			return err
		}
		own := slices.Contains(e.WatchRelPaths, rel)
		if len(e.WatchRelPaths) == 0 {
			own = slices.ContainsFunc(e.RelPaths, func(loc string) bool { return below(loc, rel) })
		}
		if !own {
			return fmt.Errorf("scoped_whitelist: %s is not one of the entry's trees", rel)
		}
		for bin := range bins {
			if _, dup := e.Whitelist[bin]; dup {
				return fmt.Errorf("%s is scoped to %s and whitelisted everywhere", bin, rel)
			}
		}
	}
	return nil
}

// checkNested: a nested spec naming no whitelisted binary, or an event its line lacks, would
// silently grant less than written.
func checkNested(e *CandidateDir) error {
	for rel, spec := range e.Narrowed {
		if _, dup := e.Readable[rel]; dup {
			return fmt.Errorf("%s is both narrowed and readable", rel)
		}
		if err := e.checkNarrow(rel, spec); err != nil {
			return err
		}
	}
	for rel, spec := range e.Readable {
		if err := e.checkNarrow(rel, spec); err != nil {
			return err
		}
		for base, events := range spec {
			if events != nil {
				return fmt.Errorf("readable %s: %s takes no event list", rel, base)
			}
		}
	}
	if (e.ConfigInputs == "") != (len(e.ConfigReaders) == 0) {
		return errors.New("config_inputs and config_readers go together")
	}
	return e.checkNarrow("config", e.ConfigReaders)
}

func (c *CandidateDir) checkNarrow(rel string, spec map[string][]string) error {
	if err := checkHomeRel(rel); err != nil {
		return err
	}
	for base, events := range spec {
		found := false
		for path, parent := range c.Whitelist {
			if filepath.Base(path) != base {
				continue
			}
			found = true
			if parent != nil && (events == nil || slices.ContainsFunc(events, func(ev string) bool {
				return !slices.Contains(parent, ev)
			})) {
				return fmt.Errorf("%s: %s asks for more than %s may do", rel, base, path)
			}
		}
		if !found {
			return fmt.Errorf("%s names %s, which the entry doesn't whitelist", rel, base)
		}
	}
	return nil
}

// checkLibraries: the daemon reserves a lib dir glob's tail as exact names (reserveLibDirTail), so
// a second wildcard would leave a creatable directory the refresh adopts.
func checkLibraries(e *CandidateDir) error {
	if err := checkEach(checkHomeRel, e.LibDirRelPaths); err != nil {
		return err
	}
	for _, g := range e.LibDirGlobs("u", "/home/u") {
		if _, _, ok := guard.ParseGlobName(g.Name); !ok || strings.ContainsAny(strings.Join(g.Tail, "/"), "*?") {
			return fmt.Errorf("lib_dir_rel_paths: %s/%s can't be reserved: one prefix* or *suffix component only",
				g.Root(), g.Name)
		}
	}
	live := slices.Clone(e.LibDirWriters)
	for p := range e.Whitelist {
		live = append(live, p)
	}
	for _, d := range e.LibDirRelPaths {
		live = append(live, "%HOME%/"+d)
	}
	for _, r := range e.Retired {
		if slices.ContainsFunc(live, func(p string) bool { ok, err := filepath.Match(r, p); return ok || err != nil }) {
			return fmt.Errorf("retired %s matches a line the entry still makes", r)
		}
	}
	return nil
}

func checkReserved(e *CandidateDir) error {
	for _, p := range slices.Concat(e.ReservedLibs, e.ReservedNames, e.AnchoredNames) {
		rel, ok := strings.CutPrefix(p, "%HOME%/")
		if _, _, named := guard.ParseGlobName(filepath.Base(p)); !ok || !named || strings.Contains(filepath.Dir(rel), "*") {
			return fmt.Errorf("%s can't be reserved: %%HOME%%/<dir>/<name>, the name exact, prefix* or *suffix", p)
		}
		if err := checkHomeRel(rel); err != nil {
			return err
		}
	}
	return nil
}

// checkMaintainer: the daemon runs the script, so only the app may write it, and commits only
// lib_dirs below it.
func checkMaintainer(e *CandidateDir) error {
	if e.Maintainer == "" {
		return nil
	}
	script := maintainerHooks[e.Maintainer]
	if !slices.Contains(e.ReservedNames, "%HOME%/"+script) {
		return fmt.Errorf("the maintainer %s is not in reserved_names", script)
	}
	if !slices.ContainsFunc(e.LibDirRelPaths, func(d string) bool { return below(filepath.Dir(script), d) }) {
		return fmt.Errorf("no lib_dir below the maintainer %s", script)
	}
	return nil
}

func checkLaunchRules(e *CandidateDir) error {
	named := map[string]bool{}
	for p := range e.Whitelist {
		named[filepath.Base(p)] = true
	}
	for _, bins := range e.ScopedWhitelist {
		for p := range bins {
			named[filepath.Base(p)] = true
		}
	}
	for name, rules := range e.LaunchRules {
		if !named[name] || len(rules) == 0 {
			return fmt.Errorf("launch_rules: %s has no rule, or no binary of that name", name)
		}
		for i := range rules {
			if err := checkRule(&rules[i]); err != nil {
				return fmt.Errorf("launch_rules of %s: %w", name, err)
			}
		}
	}
	return nil
}

// checkRule: the guard reads one kind of a rule and ignores the rest, so a second kind, or a modifier
// of another one, would be a restriction that silently isn't there.
func checkRule(r *daemonconfig.LaunchRule) error {
	words, env := len(r.Words) > 0, r.Env != ""
	kinds := 0
	for _, set := range []bool{words, env, r.RootOnly, r.Short != nil, r.Profile != "", r.Argv0 != "", r.Keyword != ""} {
		if set {
			kinds++
		}
	}
	switch {
	case kinds != 1:
		return fmt.Errorf("%+v: a rule has exactly one of words, env, root_only, short, profile, argv0 and keyword", *r)
	case r.Dial && !env, (r.FoldCase || r.EitherDash) && !words, r.Warn && !words && !env:
		return fmt.Errorf("%+v: a modifier of another kind of rule", *r)
	case env && !envVar.MatchString(r.Env):
		return fmt.Errorf("%q is not a variable name", r.Env)
	case strings.Contains(r.Profile+r.Argv0, "/"):
		return fmt.Errorf("%q is not a file name", r.Profile+r.Argv0)
	}
	return nil
}

// locationKeys names what the entry guards.
func (c *CandidateDir) locationKeys() []string {
	var keys []string
	for _, p := range slices.Concat(c.RelPaths, c.AbsPaths) {
		keys = append(keys, "path "+p)
	}
	for _, p := range c.Ports {
		keys = append(keys, daemonconfig.PortAnchor(p))
	}
	if c.IsRuntime() {
		keys = append(keys, "runtime directory "+c.RuntimeDir)
	}
	if c.IsSecret() {
		keys = append(keys, "secret "+c.Secret)
	}
	return keys
}

func checkUnique(cat *Catalog) error {
	seen := map[string]string{}
	claim := func(e *CandidateDir, what string) error {
		if other, taken := seen[what]; taken {
			return fmt.Errorf("%s and %s share %s", other, e.ID, what)
		}
		seen[what] = e.ID
		return nil
	}
	for i := range cat.entries {
		e := &cat.entries[i]
		for _, k := range append(e.locationKeys(), "id "+e.ID, "name "+e.Name) {
			if err := claim(e, k); err != nil {
				return err
			}
		}
	}
	for _, id := range requiredEntries {
		if cat.Entry(id) == nil {
			return fmt.Errorf("no entry %q", id)
		}
	}
	return nil
}

// checkOwnMounts keeps the exemption off every other entry's binaries: it goes by basename.
func checkOwnMounts(cat *Catalog) error {
	exempt := func(name string) bool {
		return slices.ContainsFunc(cat.ownMounts, func(p string) bool { ok, _ := filepath.Match(p, name); return ok })
	}
	for i := range cat.entries {
		e := &cat.entries[i]
		if slices.Contains(ownMountsEntries, e.ID) {
			continue
		}
		if e.OwnMounts {
			return fmt.Errorf("%s may not set own_mounts", e.ID)
		}
		for _, p := range e.binaryPatterns() {
			if exempt(filepath.Base(p)) {
				return fmt.Errorf("%s: own_mounts would exempt %s", e.ID, p)
			}
		}
	}
	return nil
}

// checkRuleSets: a basename gets every entry's rules together, and they must fit the kernel's slots.
func checkRuleSets(cat *Catalog) error {
	for name := range cat.launchRules {
		if err := guard.CheckLaunchRules(cat.LaunchRules(name)); err != nil {
			return fmt.Errorf("launch rules of %s: %w", name, err)
		}
	}
	return nil
}
