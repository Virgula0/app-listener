// Package install implements the building blocks of the `app-listener
// install` wizard: the critical-directory catalog, user enumeration,
// fscrypt tree migration and daemon config generation.
package install

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	log "github.com/sirupsen/logrus"
	"golang.org/x/sys/unix"

	"github.com/Virgula0/app-listener/internal/daemonconfig"
	"github.com/Virgula0/app-listener/internal/guard"
	ebpf "github.com/Virgula0/app-listener/internal/infrastructure"
	"github.com/Virgula0/app-listener/internal/safeio"
)

// CandidateDir describes one critical directory type the installer probes.
type CandidateDir struct {
	// ID names the entry in code; it never changes.
	ID string `json:"id"`
	// Name is the TUI label and identifies the resource: two locations of one app (Steam's
	// ".local/share/Steam/config" and ".steam") share one entry and Name. It never
	// changes either: a refresh finds the app's [libraries] block by it.
	Name string `json:"name"`
	// Removed says why the installer no longer offers the entry. An entry is never deleted: its paths
	// stay known to uninstall, backups and the orphan cleanup (which would drop a vault's policy), and
	// a host that guards it keeps its refresh and launch rules.
	Removed string `json:"removed,omitzero"`
	// RelPaths are home-relative locations. More than one may exist on a host; each existing one is
	// its own watch + fscrypt root, all sharing this entry's Whitelist. Set exactly one of
	// RelPaths/AbsPaths.
	RelPaths []string `json:"rel_paths,omitzero"`
	// AbsPaths are system-level locations (e.g. "/etc/wireguard"), probed once regardless of users.
	// Same multi-location semantics as RelPaths.
	AbsPaths []string `json:"abs_paths,omitzero"`
	// RuntimeDir names one directory in each user's /run/user/<uid> (an agent's sockets), guarded as
	// a `runtime: true` section the daemon makes at that user's login. Offered for a user whose home
	// holds RuntimeIf. Set instead of RelPaths/AbsPaths.
	RuntimeDir string `json:"runtime_dir,omitzero"`
	RuntimeIf  string `json:"runtime_if,omitzero"`
	// RuntimeServers: when set, a RuntimeDir entry is offered only with one of them installed.
	RuntimeServers []string `json:"runtime_servers,omitzero"`
	// AgentSocket: the ssh agent socket an agent binds in each location (AgentSocketsIn): ssh may
	// name it in SSH_AUTH_SOCK, and only an agent may read what ssh sends to the location's sockets.
	AgentSocket string `json:"agent_socket,omitzero"`
	// Ports are loopback TCP ports the entry's server listens on, each guarded as a `[port tcp/<n>]`
	// section: MKNOD for the binaries that serve it, CONNECT for its clients. Offered for a user
	// with one of the Whitelist binaries. Set instead of RelPaths/AbsPaths.
	Ports []uint16 `json:"ports,omitzero"`
	// Secret names a `[secret <name>]` scope: the Secret Service items matching one of SecretMatches
	// (`key=value ...`, a value may end in '*'), usable only by Whitelist (READ, WRITE, DELETE). Offered
	// with gnome-keyring installed, for a user with one of the Whitelist binaries. Set instead of
	// RelPaths/AbsPaths.
	Secret        string   `json:"secret,omitzero"`
	SecretMatches []string `json:"secret_matches,omitzero"`
	// Whitelist maps binary paths to allowed events (nil = all, emitted bare; else "<path>
	// EV1,EV2"); matched by inode. Keep it minimal: each entry is a potential privilege-escalation
	// path while the directory is unlocked. Shared (union) across an entry's RelPaths.
	Whitelist map[string][]string `json:"whitelist,omitzero"`
	// Services is the hook (serviceHooks) of the systemd services running on an AbsPaths location.
	Services string `json:"services,omitzero"`
	// WatchRelPaths replaces the single [watch <RelPath>] with MULTIPLE guarded subtrees inside
	// that RelPath, sharing the whitelist and fscrypt lifecycle (the section path stays the
	// encryption root). For self-updating apps whose update workspace must stay outside the guarded
	// set. Empty = plain per-RelPath watch. Only valid with exactly one RelPaths entry;
	// home-relative, same %HOME% expansion as whitelist entries.
	WatchRelPaths []string `json:"watch_rel_paths,omitzero"`
	// ScopedWhitelist whitelists binaries on ONE tree each (`scoped_binary` lines): home-relative path
	// -> binary pattern -> events, as Whitelist. The path is a WatchRelPaths entry, or with none a
	// subtree of a location (made at install when missing, as Narrowed). For a helper that must open
	// one guarded tree and has no business in the rest (an Electron crash handler and its Crashpad
	// database: the app aborts when the handler can't open it).
	ScopedWhitelist map[string]map[string][]string `json:"scoped_whitelist,omitzero"`
	// SeedWatchPaths are WatchRelPaths entries the app loads code or trust decisions from, made as the
	// user when missing ("" = a 0700 directory, else a 0600 file holding the value) so they are guarded
	// from the start: one made after install would sit outside every watch.
	SeedWatchPaths map[string]string `json:"seed_watch_paths,omitzero"`
	// Narrowed are subtrees of each location judged by a narrower whitelist (`[narrow]` sections):
	// location-relative directory -> Whitelist basename -> its events there (nil = its events in the
	// location). A whitelisted binary not named loses every access inside. Made (0700, as the user)
	// when missing at install, so the subtree is judged from the start.
	Narrowed map[string]map[string][]string `json:"narrowed,omitzero"`
	// Readable are files or subtrees of each location every process may read (`[readable]`
	// sections), same shape as Narrowed: the basenames named keep their events there, the rest of
	// the whitelist may not modify them. Never secrets: a non-secret file other programs need. Never
	// made: one missing is left out until a refresh finds it, its files staying under the location's
	// list.
	Readable map[string]map[string][]string `json:"readable,omitzero"`
	// ConfigInputs is the hook (configInputHooks) listing what of a location the app parses as
	// configuration and no whitelisted binary may write (location-relative path -> directory?), each a
	// [narrow] granting ConfigReaders, made when missing (a 0700 directory, a file holding a newline).
	// An error refuses the location.
	ConfigInputs  string              `json:"config_inputs,omitzero"`
	ConfigReaders map[string][]string `json:"config_readers,omitzero"`
	// Libs are extra libraries the entry's whitelisted binaries may load (`allow_lib`). Only needed
	// for user-writable libraries at FIXED paths an app dlopen()s: root-owned system libs are
	// auto-trusted and in-tree ones trusted by location. %HOME%/%USER% expand. Per-launch ephemeral
	// paths (e.g. Steam's runtime) can't be listed; guard their containing directory instead.
	Libs []string `json:"libs,omitzero"`
	// LibDirRelPaths are home-relative library DIRECTORIES guarded read-only (`lib_dir`): everyone
	// may read, only this entry's whitelisted binaries may write. A directory, not a Libs file
	// list, is the only workable rule for trees assembled per launch under changing names (Steam's
	// pressure-vessel `var/tmp-XXXXXX`): the trust object walks a loaded library's ancestors, so
	// one entry covers the subtree forever. Globs (*, ?, [) expand against the filesystem; missing
	// paths are dropped. Use the SHALLOWEST directory holding only libraries and app data the
	// binary owns.
	LibDirRelPaths []string `json:"lib_dir_rel_paths,omitzero"`
	// LibDirWriters are binaries allowed to WRITE this entry's LibDirRelPaths and nothing else
	// (`lib_binary`; unlike Whitelist they never reach the protected secret paths). For an app's
	// runtime-maintenance tools: Steam's pressure-vessel helpers rebuild a merged /usr under
	// `var/tmp-XXXXXX` each launch and symlink host GPU drivers into the runtime, but must not read
	// Steam login credentials in the same entry. Same %HOME%/%USER%/glob expansion as Whitelist;
	// only regular files survive.
	LibDirWriters []string `json:"lib_dir_writers,omitzero"`
	// Maintainer is the hook (maintainerHooks) of the home-relative launcher script that maintains the entry's lib_dirs below its
	// directory (Steam's steam.sh unpacks and pins runtimes there with tar/mkdir/ln, which a read-only
	// lib_dir refuses). The daemon runs it sandboxed and commits only what it validates
	// (internal/maintainer). List it in ReservedNames too: only the app may write it.
	Maintainer string `json:"maintainer,omitzero"`
	// ReservedLibs are %HOME% library patterns "<dir>/<name>" (name exact, prefix* or *suffix) for
	// apps that install their own code outside every guarded tree. The name is reserved at any depth
	// below dir for the entry's whitelisted binaries (guard_trust.bpf.c #3), which may then load such
	// files with no allow_lib. dir must exist when the daemon (re)loads, or nothing is reserved.
	ReservedLibs []string `json:"reserved_libs,omitzero"`
	// Retired are %HOME% patterns of whitelist and lib_binary lines an older catalog produced that
	// are unsafe to keep: every refresh drops a matching line, hand-written or not (a refresh
	// otherwise keeps a line no current pattern produces), as it drops crashReporters in every entry.
	// Never a lib_dir: a reload refuses to drop a live one (DaemonUseCase.Reload), which would
	// reject the whole refreshed config.
	Retired []string `json:"retired,omitzero"`
	// ReservedNames are %HOME% patterns "<dir>/<name>" (as ReservedLibs) for files an app's code or
	// updater trusts as input: reserved below dir for the entry's binaries (guard_trust.bpf.c #3), so
	// no other process creates, replaces or writes one. Unlike ReservedLibs, never loadable code.
	ReservedNames []string `json:"reserved_names,omitzero"`
	// AnchoredNames are ReservedNames the app reaches through directories below dir that a same-user
	// process can point elsewhere (a symlink, a FUSE mount): reserved as ReservedNames, and the
	// entry's binaries may open such a name only where it really sits below dir (guard_trust.bpf.c).
	AnchoredNames []string `json:"anchored_names,omitzero"`
	// BunLaunchers marks a Bun-based app whose runtime extracts a native library to
	// $TMPDIR/.bun-<uid>-<hash>.so and dlopen()s it — untrustable on world-writable /tmp. The listed
	// command names get a $TMPDIR-scoping launcher wrapper at install (opt-in), pointing them at the
	// shared BunTmpRelDir; the entry's whitelisted binaries become writers of the .bun-* pattern
	// reserved there (guard_trust.bpf.c #3, buildGlobReservations), so those extractions load under
	// trust while a non-writer can neither plant nor load one.
	BunLaunchers []string `json:"bun_launchers,omitzero"`
	// LaunchRules mark risky launches (daemonconfig.LaunchRule) of a binary that prints or spends
	// this entry's secret on request, keyed by the basename of one of its Whitelist binaries. The
	// daemon applies every entry's rules to each whitelisted binary of that basename (or symlink
	// target's), in any section: a rule only refuses more, so a name picks it; identity stays the inode.
	LaunchRules map[string][]daemonconfig.LaunchRule `json:"launch_rules,omitzero"`
	// OwnMounts: the entry's binaries (Whitelist, LibDirWriters) run in a container the app builds in
	// a user namespace, which marks any other whitelisted launch (LaunchRule.OwnMounts). It loosens,
	// and by basename: never set it for a name that prints a secret on request.
	OwnMounts bool `json:"own_mounts,omitzero"`
}

// BunTmpRelDir is the home-relative shared directory Bun launchers redirect $TMPDIR to, so a Bun
// app's per-launch native extraction lands somewhere the trust guard reserves for it instead of
// world-writable /tmp. Created 0700 by the installer; the .bun-* pattern is reserved below it.
const BunTmpRelDir = ".cache/app-listener/bun"

// BunReservedName is the extraction name pattern reserved under BunTmpRelDir.
const BunReservedName = ".bun-*"

// BunTmpDir is BunTmpRelDir under home.
func BunTmpDir(home string) string { return filepath.Join(home, BunTmpRelDir) }

// IsBun reports a Bun-based entry whose launchers need the $TMPDIR redirect.
func (c *CandidateDir) IsBun() bool { return len(c.BunLaunchers) > 0 }

// IsSystem reports a system-level (AbsPaths) entry, probed once regardless of users.
func (c *CandidateDir) IsSystem() bool { return len(c.AbsPaths) > 0 }

// IsSecret reports a Secret entry.
func (c *CandidateDir) IsSecret() bool { return c.Secret != "" }

// IsRuntime reports a RuntimeDir entry.
func (c *CandidateDir) IsRuntime() bool { return c.RuntimeDir != "" }

// RuntimePath is u's RuntimeDir.
func (c *CandidateDir) RuntimePath(u User) string {
	return fmt.Sprintf("/run/user/%d/%s", u.UID, c.RuntimeDir)
}

// PathsFor returns every absolute candidate path for user (expanding %USER%/%HOME%; AbsPaths ignore
// user), in RelPaths/AbsPaths order.
func (c *CandidateDir) PathsFor(home, user string) []string {
	if c.IsSystem() {
		out := make([]string, len(c.AbsPaths))
		for i, p := range c.AbsPaths {
			out[i] = expandPlaceholders(p, user, home)
		}
		return out
	}
	out := make([]string, len(c.RelPaths))
	for i, p := range c.RelPaths {
		out[i] = filepath.Join(home, expandPlaceholders(p, user, home))
	}
	return out
}

// existingPaths is PathsFor's existing paths, globs matched (Steam's userdata/*/).
func (c *CandidateDir) existingPaths(home, user string) []string {
	var out []string
	for _, pattern := range c.PathsFor(home, user) {
		matches, err := boundedGlob(pattern)
		if err != nil {
			continue
		}
		for _, p := range matches {
			// A plain location keeps its symlinks: the user's own choice, not a planted match.
			if p == pattern || confSafeMatch(p) && homeMatchConfined(home, pattern, p) {
				out = append(out, p)
			}
		}
	}
	return out
}

// ExtraWatchPathsFor expands WatchRelPaths to absolute paths for user, keeping only existing ones
// (same gate as Discover for RelPaths). A missing sub-path must never reach the generated config:
// the daemon treats every grouped `watch:` as a tree that must resolve after unlock and fails
// closed (fatal) otherwise, so it would crash the daemon rather than under-protect.
func (c *CandidateDir) ExtraWatchPathsFor(home, user string) []string {
	if len(c.WatchRelPaths) == 0 {
		return nil
	}
	out := make([]string, 0, len(c.WatchRelPaths))
	for _, rel := range c.WatchRelPaths {
		p := filepath.Join(home, expandPlaceholders(rel, user, home))
		if _, err := os.Lstat(p); err != nil {
			continue
		}
		out = append(out, p)
	}
	return out
}

// SeedMissing makes c's missing SeedWatchPaths in u's home, owned by u (when run as root), never
// through a symlink. Their parents must exist.
func (c *CandidateDir) SeedMissing(u User) error {
	for rel, content := range c.SeedWatchPaths {
		if err := seedPath(u, expandPlaceholders(rel, u.Name, u.Home), content); err != nil {
			return fmt.Errorf("seeding %s: %w", filepath.Join(u.Home, rel), err)
		}
	}
	return nil
}

func seedPath(u User, rel, content string) error {
	uid, gid := -1, -1
	if os.Geteuid() == 0 {
		uid, gid = int(u.UID), int(u.GID)
	}
	home, err := unix.Open(u.Home, unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	parts := strings.Split(filepath.Clean(rel), "/")
	dir, err := safeio.DescendNoFollow(home, parts[:len(parts)-1], false, 0)
	defer unix.Close(dir)
	if err != nil {
		return err
	}
	name := parts[len(parts)-1]
	if content == "" {
		switch mkErr := unix.Mkdirat(dir, name, 0o700); {
		case errors.Is(mkErr, unix.EEXIST):
			return nil
		case mkErr != nil:
			return mkErr
		}
		fd, oErr := unix.Openat(dir, name, unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if oErr != nil {
			return oErr
		}
		defer unix.Close(fd)
		if uid >= 0 {
			return unix.Fchown(fd, uid, gid)
		}
		return nil
	}
	f, err := safeio.CreateExclNoFollow(dir, name, 0o600, uid, gid)
	if errors.Is(err, unix.EEXIST) {
		return nil
	}
	if err != nil {
		return err
	}
	_, werr := f.WriteString(content)
	if cerr := f.Close(); werr == nil {
		werr = cerr
	}
	return werr
}

// BinaryRule is one whitelisted binary and its allowed events (empty = every event).
type BinaryRule struct {
	Path   string
	Events []string
}

// ExpandWhitelist expands %USER%/%HOME% and returns rules sorted by path (deterministic config
// generation).
func (c *CandidateDir) ExpandWhitelist(user, home string) []BinaryRule {
	paths := make([]string, 0, len(c.Whitelist))
	for bin := range c.Whitelist {
		paths = append(paths, bin)
	}
	sort.Strings(paths)
	out := make([]BinaryRule, 0, len(paths))
	for _, bin := range paths {
		out = append(out, BinaryRule{
			Path:   expandPlaceholders(bin, user, home),
			Events: c.Whitelist[bin],
		})
	}
	return out
}

// ExpandLibs expands %USER%/%HOME% in allow_lib paths, sorted.
func (c *CandidateDir) ExpandLibs(user, home string) []string {
	out := make([]string, 0, len(c.Libs))
	for _, lib := range c.Libs {
		out = append(out, expandPlaceholders(lib, user, home))
	}
	sort.Strings(out)
	return out
}

// ExpandLibDirs expands LibDirRelPaths for user into absolute directories: placeholders resolved,
// globs matched, non-directories and missing paths dropped (a nonexistent tree protects nothing,
// and versioned runtime dirs come and go), sorted and de-duplicated.
func (c *CandidateDir) ExpandLibDirs(user, home string) []string {
	if len(c.LibDirRelPaths) == 0 {
		return nil
	}
	seen := make(map[string]bool)
	out := make([]string, 0, len(c.LibDirRelPaths))
	for _, rel := range c.LibDirRelPaths {
		pattern := filepath.Join(home, expandPlaceholders(rel, user, home))
		matches := []string{pattern}
		if strings.ContainsAny(pattern, "*?[") {
			m, err := boundedGlob(pattern)
			if err != nil {
				continue
			}
			matches = m
		}
		for _, p := range matches {
			if seen[p] || !confSafeMatch(p) || !homeMatchConfined(home, pattern, p) {
				continue
			}
			info, err := os.Lstat(p)
			if err != nil || !info.IsDir() {
				continue
			}
			seen[p] = true
			out = append(out, p)
		}
	}
	sort.Strings(out)
	return out
}

// ExpandMaintainer is Maintainer for user as an absolute path, "" when the entry has none.
func (c *CandidateDir) ExpandMaintainer(user, home string) string {
	script := maintainerHooks[c.Maintainer]
	if script == "" {
		return ""
	}
	return filepath.Join(home, expandPlaceholders(script, user, home))
}

// ExpandLibDirWriters expands %USER%/%HOME% in LibDirWriters, matches globs, and keeps only
// existing REGULAR files, sorted and de-duplicated. Globbing a whole helper directory is the
// intended use (tool dirs gain binaries each update), so directories, dangling symlinks and "#!"
// scripts (they run as their interpreter) are dropped rather than written as writers that can
// never match.
func (c *CandidateDir) ExpandLibDirWriters(user, home string) []string {
	if len(c.LibDirWriters) == 0 {
		return nil
	}
	seen := make(map[string]bool)
	out := make([]string, 0, len(c.LibDirWriters))
	for _, bin := range c.LibDirWriters {
		pattern := expandPlaceholders(bin, user, home)
		matches := []string{pattern}
		if strings.ContainsAny(pattern, "*?[") {
			m, err := boundedGlob(pattern)
			if err != nil {
				continue // malformed pattern: skip the whole entry
			}
			matches = m
		}
		for _, p := range matches {
			if seen[p] || !confSafeMatch(p) || !homeMatchConfined(home, pattern, p) {
				continue
			}
			// Stat, not Lstat: a symlinked helper resolves like any whitelisted binary (the daemon
			// records the target's inode).
			info, err := os.Stat(p)
			if err != nil || !info.Mode().IsRegular() || ebpf.IsScript(p) {
				continue
			}
			seen[p] = true
			out = append(out, p)
		}
	}
	sort.Strings(out)
	return out
}

func (c *CandidateDir) libraryBlockName(user string) string {
	if user == "" {
		return c.Name
	}
	return c.Name + " (" + user + ")"
}

// LibraryBlockFor builds this entry's `[libraries "<name> (<user>)"]` block for one user. The user
// is in the name because library trees are per-user (own runtime, own writers) and the installer
// finds the block by name on refresh.
func (c *CandidateDir) LibraryBlockFor(user, home string) LibraryBlock {
	b := LibraryBlock{Name: c.libraryBlockName(user), Libs: c.ExpandLibs(user, home), LibDirs: c.ExpandLibDirs(user, home)}
	if len(b.LibDirs) > 0 {
		b.LibWriters = c.ExpandLibDirWriters(user, home) // a writer of no lib_dir grants nothing
	}
	return b
}

// homeMatchConfined reports whether match, expanded from a catalog pattern under home, stays below
// the roots the trust guard reserves names in (#3). Each name the pattern leaves to the filesystem
// — a wildcard, or a fixed component missing at the last reload (~/.local/bin) — is creatable by
// any same-user process, and a symlink there (bin -> /tmp/y) would get a planted binary trusted:
// so every symlinked directory below home must resolve inside its own parent, and a glob match
// inside the glob's fixed root. Patterns outside home need root to plant.
func homeMatchConfined(home, pattern, match string) bool {
	home = strings.TrimSuffix(home, "/")
	rel, ok := strings.CutPrefix(match, home+"/")
	if home == "" || !ok {
		return true
	}
	dir := home
	for c := range strings.SplitSeq(filepath.Dir(rel), "/") {
		if c == "." {
			break
		}
		next := filepath.Join(dir, c)
		if !symlinkStaysInParent(dir, next) {
			log.Warnf("catalog: skipping %s: %s is a symlink leaving %s — whitelist it by hand in a "+
				"non-catalog section if intended", match, next, dir)
			return false
		}
		dir = next
	}
	i := strings.IndexAny(pattern, "*?[")
	if i < 0 {
		return true
	}
	root, err := filepath.EvalSymlinks(filepath.Dir(pattern[:i]))
	if err != nil {
		return false
	}
	resolved, err := filepath.EvalSymlinks(match)
	return err == nil && strings.HasPrefix(resolved, strings.TrimSuffix(root, "/")+"/")
}

// confSafeMatch drops a glob match daemon.conf can't hold (see ConfSafePath).
func confSafeMatch(match string) bool {
	if ConfSafePath(match) {
		return true
	}
	log.Warnf("catalog: skipping %q: a quote or control character in its name cannot be written to daemon.conf", match)
	return false
}

func symlinkStaysInParent(parent, path string) bool {
	fi, err := os.Lstat(path)
	if err != nil {
		return false
	}
	if fi.Mode()&os.ModeSymlink == 0 {
		return true
	}
	p, err := filepath.EvalSymlinks(parent)
	if err != nil {
		return false
	}
	t, err := filepath.EvalSymlinks(path)
	return err == nil && strings.HasPrefix(t, strings.TrimSuffix(p, "/")+"/")
}

func expandPlaceholders(s, user, home string) string {
	s = strings.ReplaceAll(s, "%USER%", user)
	return strings.ReplaceAll(s, "%HOME%", home)
}

// Candidate is a discovered, existing path belonging to a specific user.
type Candidate struct {
	User  User
	Entry CandidateDir
	Path  string
	// Port is a Ports entry's port (Path is then its anchor).
	Port uint16
}

// Label names the candidate in a picker: its path, tcp/<port> or secret <name>.
func (c *Candidate) Label() string {
	if c.Port != 0 {
		return fmt.Sprintf("tcp/%d", c.Port)
	}
	if c.Entry.IsSecret() {
		return "secret " + c.Entry.Secret
	}
	return c.Path
}

// Discover probes the catalog for a user, returning existing per-user paths (AbsPaths skipped: see
// DiscoverSystem/DiscoverForUsers). An entry with several RelPaths yields one Candidate per
// existing location.
func (cat *Catalog) Discover(user User) []Candidate {
	home := user.Home
	var out []Candidate
	for i := range cat.entries {
		entry := &cat.entries[i]
		if entry.IsSystem() {
			continue
		}
		for _, path := range entry.existingPaths(home, user.Name) {
			if err := entry.vetConfigInputs(path); err != nil {
				log.Warnf("not guarding %s: %v", path, err)
				continue
			}
			out = append(out, Candidate{User: user, Entry: *entry, Path: path})
		}
	}
	return out
}

// AgentSocketsIn returns the AgentSocket paths in a section rooted at root: a RuntimeDir entry's in a
// user's runtime directory, a RelPaths entry's at any home.
func (cat *Catalog) AgentSocketsIn(root string) []string {
	var out []string
	for i := range cat.entries {
		e := &cat.entries[i]
		if e.AgentSocket == "" {
			continue
		}
		_, runtime := daemonconfig.RuntimeDirFor(root)
		match := e.RuntimeDir != "" && runtime && filepath.Base(root) == e.RuntimeDir
		for _, rel := range e.RelPaths {
			match = match || strings.HasSuffix(root, "/"+rel)
		}
		if match {
			out = append(out, filepath.Join(root, e.AgentSocket))
		}
	}
	return out
}

func isRegularFile(path string) bool {
	st, err := os.Stat(path)
	return err == nil && st.Mode().IsRegular()
}

// DiscoverRuntime proposes each RuntimeDir entry for every user whose home holds its RuntimeIf.
// Kept out of Discover: those directories exist only while the user is logged in and are never
// encrypted, so no fscrypt scan may address them.
func (cat *Catalog) DiscoverRuntime(users []User) []Candidate {
	var out []Candidate
	for _, u := range users {
		for i := range cat.entries {
			entry := &cat.entries[i]
			if !entry.IsRuntime() {
				continue
			}
			if len(entry.RuntimeServers) > 0 && !slices.ContainsFunc(entry.RuntimeServers, isRegularFile) {
				continue
			}
			if _, err := os.Lstat(filepath.Join(u.Home, entry.RuntimeIf)); err == nil {
				out = append(out, Candidate{User: u, Entry: *entry, Path: entry.RuntimePath(u)})
			}
		}
	}
	return out
}

// DiscoverPorts proposes each Ports entry's ports for every user with one of its binaries (a %HOME%
// line expands per user). Candidates of one port become one section (install's
// sectionsFromCandidates merges their whitelists).
func (cat *Catalog) DiscoverPorts(users []User) []Candidate {
	var out []Candidate
	for i := range cat.entries {
		entry := &cat.entries[i]
		if len(entry.Ports) == 0 {
			continue
		}
		for _, u := range users {
			c := Candidate{User: u, Entry: *entry}
			if len(c.existingWhitelist()) == 0 {
				continue
			}
			for _, p := range entry.Ports {
				c.Path, c.Port = daemonconfig.PortAnchor(p), p
				out = append(out, c)
			}
		}
	}
	return out
}

// SecretProvider is the Secret Service provider the catalog's secret scopes are written for.
const SecretProvider = "/usr/bin/gnome-keyring-daemon" //nolint:gosec // a path, not a credential

// secretRoleCandidates are gnome-keyring's prompter (gcr 3) and Seahorse, the keyring manager.
var (
	secretPrompters = []string{"/usr/libexec/gcr-prompter", "/usr/lib/gcr-prompter"}
	secretManagers  = []string{"/usr/bin/seahorse"}
)

// DiscoverSecrets proposes each Secret entry for every user with one of its binaries, when
// gnome-keyring is installed. Candidates of one scope become one section.
func (cat *Catalog) DiscoverSecrets(users []User) []Candidate {
	if _, err := os.Stat(SecretProvider); err != nil {
		return nil
	}
	var out []Candidate
	for i := range cat.entries {
		entry := &cat.entries[i]
		if !entry.IsSecret() {
			continue
		}
		for _, u := range users {
			c := Candidate{User: u, Entry: *entry, Path: daemonconfig.SecretAnchor(entry.Secret)}
			if len(c.existingWhitelist()) > 0 {
				out = append(out, c)
			}
		}
	}
	return out
}

// SecretServiceBlock renders the [secret_service] block for the catalog's provider: its prompter
// and manager lines name only binaries installed here.
func SecretServiceBlock() string {
	var b strings.Builder
	b.WriteString("\n# The Secret Service gate: gnome-keyring reaches the session bus only through the\n")
	b.WriteString("# daemon, which judges every call touching a [secret] scope's items.\n")
	b.WriteString("[secret_service]\n\n")
	fmt.Fprintf(&b, "provider %s\n", SecretProvider)
	for _, role := range []struct {
		kw    string
		paths []string
	}{{"prompter", secretPrompters}, {"manager", secretManagers}} {
		for _, p := range role.paths {
			if _, err := os.Stat(p); err == nil {
				fmt.Fprintf(&b, "%s %s\n", role.kw, p)
			}
		}
	}
	return b.String()
}

// DiscoverSystem probes the system-level (AbsPaths) entries, user-independent.
func (cat *Catalog) DiscoverSystem() []Candidate {
	var out []Candidate
	for i := range cat.entries {
		entry := &cat.entries[i]
		if !entry.IsSystem() {
			continue
		}
		for _, path := range entry.PathsFor("", "") {
			if _, err := os.Lstat(path); err == nil {
				out = append(out, Candidate{User: User{}, Entry: *entry, Path: path})
			}
		}
	}
	return out
}

// Offers is every candidate the installer may propose to users. A Removed entry's is left out unless
// configured says the host already guards its path: a wizard re-run rebuilds daemon.conf from the picks.
func (cat *Catalog) Offers(users []User, configured func(path string) bool) []Candidate {
	all := slices.Concat(cat.DiscoverForUsers(users), cat.DiscoverRuntime(users), cat.DiscoverPorts(users),
		cat.DiscoverSecrets(users))
	return slices.DeleteFunc(all, func(c Candidate) bool { return c.Entry.Removed != "" && !configured(c.Path) })
}

// DiscoverForUsers probes every selected user's paths plus system-level entries, deduplicated by
// path.
func (cat *Catalog) DiscoverForUsers(users []User) []Candidate {
	var out []Candidate
	seen := make(map[string]bool)
	system := cat.DiscoverSystem()
	for i := range system {
		c := &system[i]
		seen[c.Path] = true
		out = append(out, *c)
	}
	for _, u := range users {
		found := cat.Discover(u)
		for i := range found {
			c := &found[i]
			if seen[c.Path] {
				continue
			}
			seen[c.Path] = true
			out = append(out, *c)
		}
	}
	return out
}

// FilterExistingWhitelist is existingWhitelist without "#!" scripts: one runs as its interpreter, so
// its line never matches. Checked per host (a launcher is a script on one distro, an ELF on another).
// Sorted by path (SortWhitelist): the installer, `catalog diff` and both refreshes write one order.
func (c *Candidate) FilterExistingWhitelist() []BinaryRule {
	return SortWhitelist(slices.DeleteFunc(c.existingWhitelist(), func(r BinaryRule) bool {
		return ebpf.IsScript(r.Path)
	}))
}

// SortWhitelist sorts rules by path, in place: every writer of a catalog section uses this order,
// else each rewrites the other's (a refresh proposing a pure reorder).
func SortWhitelist(rules []BinaryRule) []BinaryRule {
	slices.SortStableFunc(rules, func(a, b BinaryRule) int { return strings.Compare(a.Path, b.Path) })
	return rules
}

// ScopedRule is one `scoped_binary` line: the rule whitelisted on the Watch path alone.
type ScopedRule struct {
	Watch string
	BinaryRule
}

// FilterExistingScoped expands the entry's ScopedWhitelist as FilterExistingWhitelist does, for the
// watch paths among watchPaths only, or with none the directories inside c.Path: a scope its
// section doesn't declare would not parse.
func (c *Candidate) FilterExistingScoped(watchPaths []string) []ScopedRule {
	rels := make([]string, 0, len(c.Entry.ScopedWhitelist))
	for rel := range c.Entry.ScopedWhitelist {
		rels = append(rels, rel)
	}
	sort.Strings(rels)
	var out []ScopedRule
	for _, rel := range rels {
		watch := filepath.Join(c.User.Home, expandPlaceholders(rel, c.User.Name, c.User.Home))
		if !scopeFits(watch, c.Path, watchPaths) || len(watchPaths) == 0 && !scopeDir(watch) {
			continue
		}
		one := Candidate{User: c.User, Entry: CandidateDir{Name: c.Entry.Name, Whitelist: c.Entry.ScopedWhitelist[rel]}}
		for _, r := range one.FilterExistingWhitelist() {
			out = append(out, ScopedRule{Watch: watch, BinaryRule: r})
		}
	}
	return out
}

// RefusedBinary refuses a match no catalog line may admit: a multicall the daemon can't key per applet
// (dropped at load), and what checkBinary refuses by name, under any other name.
func RefusedBinary(path string) error {
	if err := guard.MulticallRefusal(path); err != nil {
		return err
	}
	if err := guard.LoaderRefusal(path); err != nil {
		return err
	}
	if ResolvesToGeneralTool(path) {
		return fmt.Errorf("%s is a general tool: any script could read through it", path)
	}
	return nil
}

// existingWhitelist drops missing entries and expands globs (*, ?, [) to existing matches,
// re-evaluated every install so relocated apps are found; matches inherit the pattern's events.
// Discovery keys on it, so an app installed only as a script is still proposed.
func (c *Candidate) existingWhitelist() []BinaryRule {
	var out []BinaryRule
	for _, rule := range c.Entry.ExpandWhitelist(c.User.Name, c.User.Home) {
		if strings.ContainsAny(rule.Path, "*?[") {
			matches, err := boundedGlob(rule.Path)
			if err != nil {
				continue // malformed pattern: skip the whole entry
			}
			for _, m := range matches {
				if _, err := os.Stat(m); err == nil && confSafeMatch(m) && homeMatchConfined(c.User.Home, rule.Path, m) {
					out = append(out, BinaryRule{Path: m, Events: rule.Events})
				}
			}
			continue
		}
		if _, err := os.Stat(rule.Path); err == nil && homeMatchConfined(c.User.Home, rule.Path, rule.Path) {
			out = append(out, rule)
		}
	}
	return slices.DeleteFunc(out, func(r BinaryRule) bool {
		err := RefusedBinary(r.Path)
		if err != nil {
			log.Warnf("%s: whitelist entry skipped — %v", c.Entry.Name, err)
		}
		return err != nil
	})
}
