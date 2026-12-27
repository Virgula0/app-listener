// Package daemonconfig parses the daemon config (ssh-guard.conf grammar): each [watch <dir>]
// section protects one resource and lists allowed binaries with optional event types.
// chattr/exclude_chattr are deliberately unsupported (the LSM guard replaces them).
package daemonconfig

import (
	"bufio"
	"bytes"
	"fmt"
	"hash/fnv"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"

	log "github.com/sirupsen/logrus"

	ebpf "github.com/Virgula0/app-listener/internal/infrastructure"
)

// Config is a parsed daemon configuration.
type Config struct {
	Resources []Resource
	// SharedAllowLibs are the allow_lib paths from [libraries] blocks. Library trust is
	// daemon-wide, so they belong to no resource; all go to the trust guard, which re-stats each
	// after the vaults unlock.
	SharedAllowLibs []string
	// Inspectors are the [inspectors] binaries: root-placed system programs that may read any
	// protected process's /proc metadata (never its memory). DefaultInspectors without the block.
	Inspectors []string
	// InspectorsDefault: no [inspectors] block, so Inspectors is DefaultInspectors and an entry
	// not installed on this host is expected.
	InspectorsDefault bool
	// ElectronApps are the [electron_apps] entries: the apps a whitelisted generic Electron (one
	// that runs the app its argv names, /usr/lib/electronNN) may be started with. Any other is code
	// its caller chose; root placement is the daemon's to check.
	ElectronApps []string
	// LaunchRules are the [launch_rules] lines (LaunchRule).
	LaunchRules []LaunchRule
	// AllowEnv are the [launch_rules] allow_env NAME=/path strings no env rule matches; root
	// placement is the daemon's to check.
	AllowEnv []string
	// RuntimePaths are the `runtime: true` section roots, present or not: the daemon creates a
	// missing one at its user's login (`daemon login`), before any of the user's processes run.
	RuntimePaths []string
	// Absent are the paths of [watch] sections, roots and `watch:` lines, that don't exist now: no
	// Resource guards them until a reload finds them, but what the catalog allows there is judged now.
	Absent []string
	// SecretService is the [secret_service] block (secrets.go).
	SecretService SecretService
	// MaxInodes is [settings] max_inodes: the guard_inodes capacity, applied at daemon start. 0 =
	// the compiled default (1<<18).
	MaxInodes uint32
	// CatalogUpdates is [settings] catalog_updates, one of the CatalogUpdates constants; "" = the
	// default (CatalogUpdateMode).
	CatalogUpdates string
	// Raw is the file's content as parsed: the daemon's catalog refresh writes only over the
	// version it runs (compare-and-swap).
	Raw []byte
}

// DefaultInspectors is xdg-desktop-portal (Arch; Debian and Fedora): it opens /proc/<pid>/root of
// every screen-sharing caller to tell Flatpak and Snap apps apart, and refuses the request if it
// can't.
var DefaultInspectors = []string{"/usr/lib/xdg-desktop-portal", "/usr/libexec/xdg-desktop-portal"}

// MaxInspectors bounds the [inspectors] entries (the kernel map also holds superseded versions).
const MaxInspectors = 16

// MaxElectronApps bounds [electron_apps]; MaxElectronAppLen is the longest path the kernel's
// launch-rule key holds (guard_trust.bpf.c LAUNCH_KEY, NUL included).
const (
	MaxElectronApps   = 32
	MaxElectronAppLen = 43
)

// Resource is one guarded tree (directory or vault root) with its own guard, whitelist and, via
// EncryptionRoot, a shared fscrypt lifecycle. Symlinks, hard-linked files and special files are
// refused at parse time.
type Resource struct {
	Path string
	// NeedEncryption selects the fscrypt lifecycle (default true). An encrypted-marked resource
	// without an fscrypt policy aborts startup.
	NeedEncryption bool
	// EncryptionRoot is the vault root governing this resource, set by `watch:` directives in a
	// [watch <root>] group (section path = encryption root, watch paths = guarded trees). Empty =
	// the resource path is its own root.
	EncryptionRoot string
	Binaries       []BinaryRule
	// PendingBinaries parks whitelisted binaries unreadable at parse time (typically an
	// fscrypt-locked dir). Until the post-unlock pass moves them to Binaries they stay out of the
	// BPF whitelist: denied (fail-closed).
	PendingBinaries []BinaryRule
	// AllowLibs (`allow_lib <path>`) are extra libraries this section's whitelisted binaries may
	// load, beyond the static ELF closure (DT_NEEDED + interpreter): dlopen extras static analysis
	// can't see (NSS, gconv, GL drivers, plugins). Their inodes join the global trusted-library set
	// (internal/guard trust object): a whitelisted binary may exec-map only trusted libraries, and
	// no non-whitelisted process may overwrite one.
	AllowLibs []string
	// PendingLibs parks allow_lib paths unreadable at parse time (same post-unlock pass as
	// PendingBinaries).
	PendingLibs []string
	// ReadOnly guards the tree in guard.ModeReadOnly: every process may READ, modifications are
	// whitelist-gated. Backs `lib_dir`: a library dir holds no secrets (denying reads would break
	// unrelated processes), and the write monopoly is what makes its libraries trustworthy to load.
	// Never encrypted.
	ReadOnly bool
	// PathPending marks a grouped watch path unvalidated at parse time because its encryption root
	// is a locked vault (the sub-path doesn't resolve until unlock). After unlocking under an
	// ephemeral guard the daemon calls ResolvePendingPaths (same symlink/hard-link/type refusals as
	// addResource), which clears this flag. Still missing afterwards = hard error, never silently
	// dropped.
	PathPending bool
	// Runtime is a `runtime: true` section: a directory in a user's /run/user/<uid> (an agent's
	// sockets), unencrypted, gone at logout. Its root may vanish with the mount (RuntimeDirFor).
	Runtime bool
	// Port is a `[port tcp/<n>]` section's TCP port; Path is then its anchor (PortAnchor).
	Port uint16
	// Secret is a `[secret <name>]` scope; Path is then its anchor (SecretAnchor).
	Secret *SecretScope
	// SecretRelay is the gatekeeper's relay dir (SecretRelayDir), added for [secret_service].
	SecretRelay bool
	// NarrowOf is a [narrow] section's parent tree (ParseNarrowSection): Path lies inside it and its
	// whitelist is a subset of the parent's, but for a Scope. EncryptionRoot is the parent's group root.
	NarrowOf string
	// Readable marks a [readable] NarrowOf (ParseReadableSection): guarded in guard.ModeReadOnly,
	// with none of a lib_dir's other powers (move peers, chmod drop-write, runtime access).
	Readable bool
	// Scope marks a NarrowOf made by a whole-tree section's scoped_binary lines (scoped.go): the
	// parent's lines plus those, so it is the one nested tree wider than its parent.
	Scope bool
	// Reviewed are the section's `# reviewed:` comments (ParseReviewed): they limit what the catalog
	// may add to it, never a line the config holds.
	Reviewed []ReviewedLine
}

// MovePeer is a lib_dir's move-peer class: lib_dirs with the same configured writers (paths, links,
// event masks; order and repeats ignored) share it, so the guard lets those writers rename a file
// from one into another (an updater unpacking its staging dir). Judging such a move by either
// side's whitelist is the same decision only because the lists are equal. 0 for every other
// resource, and for a lib_dir without writers.
func (r *Resource) MovePeer() uint64 {
	if !r.ReadOnly {
		return 0
	}
	lines := make([]string, 0, len(r.Binaries)+len(r.PendingBinaries))
	for _, b := range slices.Concat(r.Binaries, r.PendingBinaries) {
		events := make([]string, len(b.Events))
		for i, e := range b.Events {
			events[i] = e.String()
		}
		slices.Sort(events)
		lines = append(lines, b.Path+"\x00"+b.Link+"\x00"+strings.Join(events, ","))
	}
	if len(lines) == 0 {
		return 0
	}
	slices.Sort(lines)
	lines = slices.Compact(lines)
	h := fnv.New64a()
	for _, l := range lines {
		h.Write([]byte(l))
		h.Write([]byte{'\n'})
	}
	return h.Sum64() | 1
}

// EncryptionRootOrPath returns the vault root governing this resource: the `watch:` group's section
// path if set, else the resource path. Installer flows patching config text or driving fscrypt must
// address this path; grouped resources share ONE section ([watch <encryption root>]) and must be
// deduplicated by it.
func (r *Resource) EncryptionRootOrPath() string {
	if r.EncryptionRoot != "" {
		return r.EncryptionRoot
	}
	return r.Path
}

// EncryptionGroups returns resources deduplicated by encryption root, in config order, keeping the
// FIRST of each group (its EncryptionRootOrPath is the shared section header text-patching helpers
// address). Returned by pointer: patch grouped resources via their SECTION path, never a watch
// sub-path. Read-only (`lib_dir`) resources are excluded: no fscrypt question, migration or config
// patch may address them.
func (c *Config) EncryptionGroups() []*Resource {
	seen := make(map[string]bool)
	var out []*Resource
	for i := range c.Resources {
		if c.Resources[i].ReadOnly {
			continue
		}
		root := c.Resources[i].EncryptionRootOrPath()
		if !seen[root] {
			seen[root] = true
			out = append(out, &c.Resources[i])
		}
	}
	return out
}

// BinaryRule is one whitelisted binary inside a resource section.
type BinaryRule struct {
	Path string
	// Link is the configured path when it is a symlink to Path (an updater's ~/.local/bin/claude ->
	// versions/<v>): the guard follows a re-pointed link live, and the config keeps naming the link.
	Link string
	// Events restricts the operations this binary may perform; empty means every type.
	Events []ebpf.EventType
	// LibBinary marks a `lib_binary` directive: a writer of its section's lib_dirs only.
	LibBinary bool
	// Scoped marks a `scoped_binary` line: whitelisted on this resource only, never its section's
	// other watch paths, so no refresh may turn it into a section whitelist line.
	Scoped bool
}

// watchGroup is the parse state of one [watch <root>] section: the section path is the ENCRYPTION
// ROOT, `watch: <path>` directives are the GUARDED trees (each a Resource sharing the group's
// whitelist and lifecycle), binary directives are the shared whitelist. Without `watch:` the
// section path itself is the guarded tree.
type watchGroup struct {
	root           string
	needEncryption bool
	binaries       []BinaryRule
	pending        []BinaryRule
	libs           []string
	pendingLibs    []string
	watchPaths     []string
	absent         []string // `watch:` paths of a skipped group (Config.Absent)
	libDirs        []string
	// libBinaries/libPending are writers of this group's lib_dirs ONLY, never of its own (secret,
	// whitelist-mode) resources: a runtime tree is maintained by vendor tools (Steam's
	// pressure-vessel rebuilds /usr each launch) that have no business reading the credential
	// directory in the same section.
	libBinaries []BinaryRule
	libPending  []BinaryRule
	reviewed    []ReviewedLine
	// scoped: `scoped_binary` lines, each whitelisting its binary on one of watchPaths only.
	scoped []scopedRule
	// libraryBlock marks a [libraries <name>] block: no watch root, only library directives; its
	// lib_dirs are writable by its own lib_binary rules alone.
	libraryBlock bool
	// inspectorsBlock marks an [inspectors] block: one binary path per line, into Config.Inspectors.
	inspectorsBlock bool
	// electronAppsBlock marks an [electron_apps] block: one app path per line.
	electronAppsBlock bool
	// launchRulesBlock marks a [launch_rules] block: one LaunchRule per line.
	launchRulesBlock bool
	// settingsBlock marks a [settings] block: daemon-wide `key: value` lines.
	settingsBlock bool
	// runtime: `runtime: true`, read even in a skipped group (RuntimePaths lists it either way).
	runtime bool
	// port: a [port tcp/<n>] section (ports.go).
	port uint16
	// narrow: a [narrow <path>] section (narrow.go); readable: a [readable <path>] one (also narrow).
	narrow   bool
	readable bool
	// secret, secretMatches: a [secret <name>] section; secretServiceBlock: [secret_service]
	// (secrets.go).
	secret             string
	secretMatches      []SecretMatch
	secretServiceBlock bool
	encryptionSet      bool
	blockName          string
	// skipped marks a section whose root is missing: its directives are warned and ignored, never
	// fatal (the group is dropped at finalize). statErr is why.
	skipped bool
	statErr error
	lineNo  int
}

// Load parses the config at path. Missing watch paths and directives outside any [watch] section
// are skipped with a warning; unreadable binaries go to PendingBinaries for post-unlock resolution.
// Malformed directives in valid sections fail fast.
func Load(path string) (*Config, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return Parse(raw)
}

// Parse parses config text as Load does.
func Parse(raw []byte) (*Config, error) {
	cfg := &Config{Raw: raw}
	if err := parseConfig(cfg, bytes.NewReader(raw)); err != nil {
		return nil, err
	}
	if err := validateResources(cfg); err != nil {
		return nil, err
	}
	return cfg, nil
}

// DeclaredPaths lists every section root and `watch:` path in raw without touching the filesystem
// (Parse Lstats each one, which a live guard denies to a non-whitelisted caller). Not validated:
// for probing siblings like migration backups, never for policy.
func DeclaredPaths(raw []byte) []string {
	var out []string
	scanner := bufio.NewScanner(bytes.NewReader(raw))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if p, isSection, err := parseWatchSection(line); err == nil && isSection && p != "" {
			out = append(out, p)
			continue
		}
		if p, ok := parsePathDirective(line); ok {
			out = append(out, p)
			continue
		}
		if isWatchDirective(line) {
			p := UnquotePath(strings.TrimSpace(strings.TrimPrefix(strings.TrimPrefix(line, "watch:"), "watch")))
			if p != "" {
				out = append(out, filepath.Clean(p))
			}
		}
	}
	return out
}

// parseConfig reads the file into cfg, one Resource per guarded tree (a watch group emits one per
// `watch:` path).
func parseConfig(cfg *Config, file io.Reader) error {
	var group *watchGroup

	scanner := bufio.NewScanner(file)
	lineNo := 0
	for scanner.Scan() {
		lineNo++
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			if r, ok := ParseReviewed(line); ok && group != nil {
				group.reviewed = append(group.reviewed, r)
			}
			continue
		}
		if err := applyConfigLine(cfg, &group, line, lineNo); err != nil {
			return err
		}
	}
	if err := scanner.Err(); err != nil {
		return err
	}
	if err := finalizeGroup(cfg, group); err != nil {
		return err
	}
	if err := finishSecretService(cfg); err != nil {
		return err
	}
	if cfg.Inspectors == nil {
		cfg.Inspectors = append([]string(nil), DefaultInspectors...)
		cfg.InspectorsDefault = true
	}
	return nil
}

// applyConfigLine dispatches one line: section headers close the previous group and open a new one;
// directives mutate the open group.
func applyConfigLine(cfg *Config, group **watchGroup, line string, lineNo int) error {
	if opened, err := openHeader(cfg, group, line, lineNo); opened {
		return err
	}
	dirPath, isSection, headerErr := parseWatchSection(line)
	if headerErr != nil {
		return fmt.Errorf("daemon config line %d: %w", lineNo, headerErr)
	}
	if isSection {
		return switchGroup(cfg, group, newWatchGroup(dirPath, lineNo))
	}
	if *group == nil {
		// Tolerated like ssh-guard, but warned: a silently dropped security directive must be
		// spottable.
		log.Warnf("daemon config line %d: ignoring directive outside any [watch] section: %q", lineNo, line)
		return nil
	}
	g := *group
	if handled, err := applyBlockLine(cfg, g, line, lineNo); handled {
		return err
	}
	if handled, err := applyAnyGroupDirective(g, line, lineNo); handled {
		return err
	}
	if isWatchDirective(line) {
		return g.addWatchPath(line, lineNo)
	}
	// TUI placeholder form: a bare [watch] header, then `path = <dir>` sets the section root.
	if g.root == "" {
		if p, ok := parsePathDirective(line); ok {
			g.root = p
			if _, statErr := os.Lstat(p); statErr != nil { //nolint:gosec // G703: root's config names it
				g.skipped = true
			}
			return nil
		}
		log.Warnf("daemon config line %d: ignoring directive of placeholder section: %q", lineNo, line)
		return nil
	}
	return applyDirective(g, line, lineNo)
}

// applyBlockLine applies a line of a named block or a [secret] section's `match` line.
func applyBlockLine(cfg *Config, g *watchGroup, line string, lineNo int) (bool, error) {
	switch {
	case g.libraryBlock:
		return true, applyLibraryBlockDirective(g, line, lineNo)
	case g.inspectorsBlock:
		return true, applyInspector(cfg, line, lineNo)
	case g.electronAppsBlock:
		return true, applyElectronApp(cfg, line, lineNo)
	case g.launchRulesBlock:
		return true, applyLaunchRule(cfg, line, lineNo)
	case g.settingsBlock:
		return true, applySetting(cfg, line, lineNo)
	case g.secretServiceBlock:
		return true, applySecretService(cfg, line, lineNo)
	case g.narrow:
		return true, applyNarrowLine(g, line, lineNo)
	case g.secret != "":
		m, ok, err := ParseSecretMatch(line)
		if ok && err == nil {
			g.secretMatches = append(g.secretMatches, m)
		} else if err != nil {
			err = fmt.Errorf("daemon config line %d: %w", lineNo, err)
		}
		return ok, err
	}
	return false, nil
}

// openHeader switches to the group a block, [secret] or [port] header opens; false for any other line.
func openHeader(cfg *Config, group **watchGroup, line string, lineNo int) (bool, error) {
	if next := openBlock(cfg, line, lineNo); next != nil {
		return true, switchGroup(cfg, group, next)
	}
	if path, readable, ok, err := ParseNestedSection(line); ok {
		if err != nil {
			return true, fmt.Errorf("daemon config line %d: %w", lineNo, err)
		}
		return true, switchGroup(cfg, group, &watchGroup{root: path, narrow: true, readable: readable,
			lineNo: lineNo})
	}
	if name, ok, err := ParseSecretSection(line); ok {
		if err != nil {
			return true, fmt.Errorf("daemon config line %d: %w", lineNo, err)
		}
		return true, switchGroup(cfg, group, &watchGroup{root: SecretAnchor(name), secret: name, lineNo: lineNo})
	}
	port, ok, err := ParsePortSection(line)
	if !ok {
		return false, nil
	}
	if err != nil {
		return true, fmt.Errorf("daemon config line %d: %w", lineNo, err)
	}
	return true, switchGroup(cfg, group, &watchGroup{root: PortAnchor(port), port: port, lineNo: lineNo})
}

// switchGroup finalizes the open group and opens next.
func switchGroup(cfg *Config, group **watchGroup, next *watchGroup) error {
	if err := finalizeGroup(cfg, *group); err != nil {
		return err
	}
	*group = next
	return nil
}

// applyAnyGroupDirective handles what a skipped [watch] group still reads (`runtime:`, and
// need_encryption for checkRuntimeGroup) and ignores the rest of a skipped group's lines. An error
// is always handled.
func applyAnyGroupDirective(g *watchGroup, line string, lineNo int) (bool, error) {
	if value, ok := CutDirective(line, "runtime"); ok {
		if value != "true" {
			return true, fmt.Errorf("daemon config line %d: invalid runtime value %q (only `runtime: true`)", lineNo, value)
		}
		g.runtime = true
		return true, nil
	}
	if !g.skipped {
		return false, nil
	}
	if value, ok := parseNeedEncryption(line); ok {
		g.encryptionSet, g.needEncryption = true, value != "false"
		return true, nil
	}
	if value, ok := CutDirective(line, "watch"); ok {
		g.absent = append(g.absent, value)
	}
	if !g.runtime { // a runtime dir is missing whenever its user is logged out
		log.Warnf("daemon config line %d: skipped section: ignoring directive %q", lineNo, line)
	}
	return true, nil
}

// openBlock returns the group a [libraries <name>], [inspectors], [electron_apps], [launch_rules],
// [settings] or [secret_service] header opens, nil for any other line.
func openBlock(cfg *Config, line string, lineNo int) *watchGroup {
	if name, ok := ParseLibrariesSection(line); ok {
		return &watchGroup{libraryBlock: true, blockName: name, lineNo: lineNo}
	}
	switch line {
	case "[inspectors]":
		if cfg.Inspectors == nil {
			cfg.Inspectors = []string{} // declared: an empty block grants nothing, not the default
		}
		return &watchGroup{inspectorsBlock: true, lineNo: lineNo}
	case "[electron_apps]":
		return &watchGroup{electronAppsBlock: true, lineNo: lineNo}
	case "[launch_rules]":
		return &watchGroup{launchRulesBlock: true, lineNo: lineNo}
	case "[settings]":
		return &watchGroup{settingsBlock: true, lineNo: lineNo}
	case "[secret_service]":
		return &watchGroup{secretServiceBlock: true, lineNo: lineNo}
	}
	return nil
}

// newWatchGroup probes the section root: a missing root skips the whole group (directives warned,
// never fatal).
func newWatchGroup(dirPath string, lineNo int) *watchGroup {
	g := &watchGroup{root: dirPath, needEncryption: true, lineNo: lineNo}
	if dirPath != "" {
		if _, statErr := os.Lstat(dirPath); statErr != nil { //nolint:gosec // G703: root's config names it
			g.skipped, g.statErr = true, statErr
		}
	}
	return g
}

// finalizeGroup materializes a closed group unless it was skipped.
func finalizeGroup(cfg *Config, group *watchGroup) error {
	if group == nil || group.inspectorsBlock || group.electronAppsBlock || group.launchRulesBlock ||
		group.settingsBlock || group.secretServiceBlock {
		return nil
	}
	if err := scopedErr(group); err != nil {
		return err
	}
	if group.port != 0 {
		return materializePortGroup(cfg, group)
	}
	if group.narrow {
		return materializeNarrowGroup(cfg, group)
	}
	if group.secret != "" {
		return materializeSecretGroup(cfg, group)
	}
	if group.runtime {
		if err := listRuntimeGroup(cfg, group); err != nil {
			return err
		}
	}
	if group.skipped {
		listAbsentGroup(cfg, group)
		return nil
	}
	if group.libraryBlock {
		cfg.SharedAllowLibs = append(cfg.SharedAllowLibs, group.libs...)
		cfg.SharedAllowLibs = append(cfg.SharedAllowLibs, group.pendingLibs...)
		materializeLibDirs(cfg, group) // writers: the block's lib_binary rules only
		return nil
	}
	materializeWatchGroup(cfg, group)
	return nil
}

func listAbsentGroup(cfg *Config, group *watchGroup) {
	if !group.runtime { // else in RuntimePaths
		cfg.Absent = append(append(cfg.Absent, group.root), group.absent...)
	}
}

// listRuntimeGroup validates a runtime group and lists it in RuntimePaths, present or not.
func listRuntimeGroup(cfg *Config, group *watchGroup) error {
	if err := checkRuntimeGroup(group); err != nil {
		return err
	}
	// Root can't look: a filesystem the user mounted over /run/user/<uid> hides the directory,
	// which a guard may hold. Missing means logged out; anything else isn't known to be.
	if group.skipped && !os.IsNotExist(group.statErr) {
		return fmt.Errorf("daemon config line %d: runtime section %s: %w (a filesystem mounted over its "+
			"/run/user directory?)", group.lineNo, group.root, group.statErr)
	}
	group.needEncryption = false
	if slices.Contains(cfg.RuntimePaths, group.root) {
		return fmt.Errorf("daemon config line %d: duplicate watch path: %s", group.lineNo, group.root)
	}
	cfg.RuntimePaths = append(cfg.RuntimePaths, group.root)
	return nil
}

// RuntimeDirFor returns the uid whose runtime directory (/run/user/<uid>) holds path, which must
// be one entry directly below it.
func RuntimeDirFor(path string) (uint32, bool) {
	rest, ok := strings.CutPrefix(path, "/run/user/")
	if !ok {
		return 0, false
	}
	uidText, name, ok := strings.Cut(rest, "/")
	if !ok || name == "" || name == "." || name == ".." || strings.Contains(name, "/") {
		return 0, false
	}
	uid, err := strconv.ParseUint(uidText, 10, 32)
	if err != nil || strconv.FormatUint(uid, 10) != uidText {
		return 0, false
	}
	return uint32(uid), true
}

// checkRuntimeGroup validates a `runtime: true` section: one unencrypted directory directly in a
// user's runtime directory, nothing else (no `watch:` paths or library directives).
func checkRuntimeGroup(g *watchGroup) error {
	if _, ok := RuntimeDirFor(g.root); !ok {
		return fmt.Errorf("daemon config line %d: a runtime section must name one directory directly in "+
			"/run/user/<uid>, not %q", g.lineNo, g.root)
	}
	if g.encryptionSet && g.needEncryption {
		return fmt.Errorf("daemon config line %d: a runtime section is never encrypted: write need_encryption: false", g.lineNo)
	}
	if len(g.watchPaths)+len(g.libDirs)+len(g.libs)+len(g.pendingLibs)+len(g.libBinaries)+len(g.libPending) > 0 {
		return fmt.Errorf("daemon config line %d: a runtime section takes only binary lines and need_encryption", g.lineNo)
	}
	return nil
}

// isWatchDirective recognizes `watch: <path>` (optional space after the colon), adding a guarded
// tree to the section's encryption group.
func isWatchDirective(line string) bool {
	return strings.HasPrefix(line, "watch:") || strings.HasPrefix(line, "watch ")
}

// addWatchPath validates and records one extra guarded tree: it must live INSIDE the section path
// (the encryption root; fscrypt is vault-wide) and not duplicate the section path or another watch
// path.
func (g *watchGroup) addWatchPath(line string, lineNo int) error {
	path := UnquotePath(strings.TrimSpace(strings.TrimPrefix(strings.TrimPrefix(line, "watch:"), "watch")))
	if path == "" {
		return fmt.Errorf("daemon config line %d: empty watch path", lineNo)
	}
	// Resolve lexical traversal before confinement: dir/../escape must not pass the inside-root
	// check.
	path = filepath.Clean(path)
	if !isInsidePath(path, g.root) {
		return fmt.Errorf("daemon config line %d: watch path %q must be inside the section directory %q", lineNo, path, g.root)
	}
	if slices.Contains(g.watchPaths, path) {
		return fmt.Errorf("daemon config line %d: duplicate watch path: %s", lineNo, path)
	}
	g.watchPaths = append(g.watchPaths, path)
	return nil
}

// isInsidePath reports whether path is a strict sub-path of dir.
func isInsidePath(path, dir string) bool {
	return path != dir && strings.HasPrefix(path+"/", dir+"/")
}

// UnquotePath strips a surrounding pair of double quotes. Quoting is optional for paths without
// spaces/special characters (legacy form); otherwise required, since event types following a path
// on the same line would be ambiguous. The installer always quotes.
func UnquotePath(s string) string {
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		return s[1 : len(s)-1]
	}
	return s
}

// splitPathAndRest extracts a leading path: a double-quoted path (may contain whitespace) or, for
// hand-written legacy configs, the first whitespace-delimited token. Returns the unquoted path and
// the trimmed rest of the line.
func splitPathAndRest(line string) (path, rest string, err error) {
	if strings.HasPrefix(line, `"`) {
		closeIdx := strings.IndexByte(line[1:], '"')
		if closeIdx == -1 {
			return "", "", fmt.Errorf("unterminated quoted path: %s", line)
		}
		return line[1 : 1+closeIdx], strings.TrimSpace(line[1+closeIdx+1:]), nil
	}
	fields := strings.Fields(line)
	if len(fields) == 0 {
		return "", "", nil
	}
	path = fields[0]
	return path, strings.TrimSpace(line[len(path):]), nil
}

// parsePathDirective recognizes the TUI placeholder `path = <dir>` (sets the root of a bare [watch]
// section).
func parsePathDirective(line string) (string, bool) {
	for _, prefix := range []string{"path = ", "path="} {
		if after, ok := strings.CutPrefix(line, prefix); ok {
			if value := strings.TrimSpace(after); value != "" {
				return UnquotePath(value), true
			}
		}
	}
	return "", false
}

// materializeWatchGroup appends one Resource per guarded tree, sharing the group's whitelist,
// need_encryption and encryption root. Unguardable paths (missing, symlinks, ...) are skipped with
// a warning by addResource, except a grouped watch path merely invisible because its encryption
// root is a locked vault: kept as PathPending for the daemon to re-validate after unlock
// (deferPendingWatchPath).
func materializeWatchGroup(cfg *Config, g *watchGroup) {
	paths := g.watchPaths
	if len(paths) == 0 {
		paths = []string{g.root}
	}
	grouped := len(g.watchPaths) > 0
	for _, watchPath := range paths {
		encRoot := ""
		if grouped {
			encRoot = g.root
		}
		res := addResource(cfg, watchPath, encRoot, g.lineNo)
		if res == nil {
			if grouped {
				res = deferPendingWatchPath(cfg, g, watchPath)
			}
			if res == nil {
				cfg.Absent = append(cfg.Absent, watchPath)
				continue
			}
		}
		res.NeedEncryption = g.needEncryption
		res.Runtime = g.runtime
		res.Reviewed = g.reviewed
		if grouped {
			res.EncryptionRoot = g.root
		}
		scoped, scopedPending := g.scopedFor(watchPath)
		res.Binaries = slices.Concat(res.Binaries, g.binaries, scoped)
		res.PendingBinaries = slices.Concat(res.PendingBinaries, g.pending, scopedPending)
		res.AllowLibs = append(res.AllowLibs, g.libs...)
		res.PendingLibs = append(res.PendingLibs, g.pendingLibs...)
	}
	if !grouped {
		materializeScopes(cfg, g)
	}
	materializeLibDirs(cfg, g)
}

// materializeLibDirs appends one read-only, unencrypted Resource per `lib_dir`, sharing the group's
// whitelist. The tree stays world-readable while only the section's binaries may
// create/replace/alter files; that write monopoly lets the trust object treat every .so under it as
// loadable without enumerating it, the only workable rule for per-launch runtime dirs (Steam's
// pressure-vessel `var/tmp-XXXXXX`).
func materializeLibDirs(cfg *Config, g *watchGroup) {
	// A lib_binary without any lib_dir grants nothing: say so rather than let the author believe it
	// was whitelisted.
	if len(g.libDirs) == 0 && len(g.libBinaries)+len(g.libPending) > 0 {
		log.Warnf("daemon config line %d: the section declares lib_binary but no lib_dir — "+
			"those binaries grant nothing (a lib_binary is a writer of this section's library directories only)", g.lineNo)
	}
	for _, dir := range g.libDirs {
		// A lib_dir inside a grouped section's vault (Discord's app-* version dirs) shares its
		// lifecycle like a watch path, and is invisible while the vault is locked: deferred, not
		// dropped.
		vault := vaultRootOf(cfg, g, dir)
		inVault := vault != ""
		if _, statErr := os.Lstat(dir); statErr != nil {
			if inVault && findResource(cfg, dir) == nil {
				log.Warnf("daemon config line %d: lib_dir not resolvable yet (encryption root %s locked?), "+
					"deferring: %s", g.lineNo, vault, dir)
				cfg.Resources = append(cfg.Resources, Resource{Path: dir, NeedEncryption: true,
					EncryptionRoot: vault, PathPending: true, ReadOnly: true})
				res := &cfg.Resources[len(cfg.Resources)-1]
				res.Binaries = append(res.Binaries, libDirWriters(g.binaries)...)
				res.PendingBinaries = append(res.PendingBinaries, libDirWriters(g.pending)...)
				res.Binaries = append(res.Binaries, g.libBinaries...)
				res.PendingBinaries = append(res.PendingBinaries, g.libPending...)
				continue
			}
			log.Warnf("daemon config line %d: lib_dir not present, ignoring: %s", g.lineNo, dir)
			continue
		}
		// A shared runtime tree may be named by several sections (one app, several config
		// locations; `install catalog diff` appending a second section). Guarding it once is
		// enough, so a repeat is a no-op, not a duplicate-watch-path error that would take the
		// daemon down. Only merge into another lib_dir: a lib_dir naming an already-guarded real
		// (whitelist-mode, possibly encrypted) resource must NOT fold into it (it would widen a
		// secret directory's whitelist); refuse.
		if existing := findResource(cfg, dir); existing != nil {
			if !existing.ReadOnly {
				log.Errorf("daemon config line %d: lib_dir %s is already a guarded resource — ignoring the directive "+
					"(a library directory must not share a path with a protected tree)", g.lineNo, dir)
				continue
			}
			existing.Binaries = append(existing.Binaries, libDirWriters(g.binaries)...)
			existing.PendingBinaries = append(existing.PendingBinaries, libDirWriters(g.pending)...)
			existing.Binaries = append(existing.Binaries, g.libBinaries...)
			existing.PendingBinaries = append(existing.PendingBinaries, g.libPending...)
			continue
		}
		res := addResource(cfg, dir, vault, g.lineNo)
		if res == nil {
			continue
		}
		res.NeedEncryption = inVault
		res.EncryptionRoot = vault
		res.ReadOnly = true
		res.Binaries = append(res.Binaries, libDirWriters(g.binaries)...)
		res.PendingBinaries = append(res.PendingBinaries, libDirWriters(g.pending)...)
		res.Binaries = append(res.Binaries, g.libBinaries...)
		res.PendingBinaries = append(res.PendingBinaries, g.libPending...)
	}
}

// vaultRootOf is the encryption root of the grouped, encrypted section whose vault holds dir: g's
// own, or one materialized before ([libraries] blocks follow the watch sections). A section without
// `watch:` is one guarded tree, which a lib_dir inside it would nest in.
func vaultRootOf(cfg *Config, g *watchGroup, dir string) string {
	if g.needEncryption && len(g.watchPaths) > 0 && isInsidePath(dir, g.root) {
		return g.root
	}
	for i := range cfg.Resources {
		r := &cfg.Resources[i]
		if r.NeedEncryption && r.EncryptionRoot != "" && isInsidePath(dir, r.EncryptionRoot) {
			if fi, err := os.Lstat(r.EncryptionRoot); err == nil && fi.IsDir() {
				return r.EncryptionRoot
			}
		}
	}
	return ""
}

// libDirWriters returns the section binaries allowed to WRITE a lib_dir: only unrestricted ones. An
// event list scopes a binary to the section's protected tree and is meaningless in read-only mode
// (no per-binary masks); promoting such a binary to an unrestricted writer would widen it, so it's
// left out (it can still read).
func libDirWriters(rules []BinaryRule) []BinaryRule {
	out := make([]BinaryRule, 0, len(rules))
	for _, r := range rules {
		if len(r.Events) == 0 {
			out = append(out, r)
		}
	}
	return out
}

// deferPendingWatchPath keeps a grouped watch path addResource rejected ONLY when it's "invisible
// while the vault is locked": the group declares need_encryption, the path fails to stat, and the
// encryption root is a real directory. Any other rejection (symlink, hard-linked file, missing path
// under an unencrypted group) stays dropped. Returns nil when the path must not be resurrected.
func deferPendingWatchPath(cfg *Config, g *watchGroup, watchPath string) *Resource {
	if !g.needEncryption {
		return nil
	}
	if _, statErr := os.Lstat(watchPath); statErr == nil {
		// The path resolves: addResource rejected it on merit (symlink/hard link/special file), not
		// visibility.
		return nil
	}
	rootInfo, rootErr := os.Lstat(g.root)
	if rootErr != nil || rootInfo.Mode()&os.ModeSymlink != 0 || !rootInfo.IsDir() {
		return nil
	}
	log.Warnf("daemon config line %d: grouped watch path not resolvable yet (encryption root %s locked?), deferring: %s",
		g.lineNo, g.root, watchPath)
	cfg.Resources = append(cfg.Resources, Resource{Path: watchPath, NeedEncryption: true, PathPending: true})
	return &cfg.Resources[len(cfg.Resources)-1]
}

// ResolvePendingPaths re-validates every PathPending resource after its encryption root is
// unlocked: the sub-path must now resolve to a directory or unique regular file (symlinks,
// hard-linked and special files refused as in addResource). A still-missing path is a hard error:
// dropping it would leave a declared-protected directory unguarded.
//
// A pending lib_dir that doesn't validate is dropped with a warning instead, as at parse time: it
// holds no secret (an app version removed while the daemon was down).
func ResolvePendingPaths(cfg *Config) error {
	kept := make([]Resource, 0, len(cfg.Resources))
	for i := range cfg.Resources {
		r := cfg.Resources[i]
		if r.PathPending {
			if err := validateWatchTarget(r.Path, r.EncryptionRoot); err != nil {
				// A lib_dir, [readable] or scope dropped leaves its files to a stricter guard (or none:
				// no secret).
				if !r.ReadOnly && !r.Readable && !r.Scope {
					return fmt.Errorf("grouped watch path %s (encryption root %s): %w", r.Path, r.EncryptionRoot, err)
				}
				log.Warnf("daemon config: %s (encryption root %s) not usable after unlock, ignoring: %v",
					r.Path, r.EncryptionRoot, err)
				continue
			}
			r.PathPending = false
		}
		kept = append(kept, r)
	}
	cfg.Resources = kept
	return nil
}

// findResource returns the already-materialized resource for path, or nil.
func findResource(cfg *Config, path string) *Resource {
	for i := range cfg.Resources {
		if cfg.Resources[i].Path == path {
			return &cfg.Resources[i]
		}
	}
	return nil
}

// validateResources rejects duplicate and nested guarded roots across the whole config, but for a
// [narrow] inside its parent. The guard engine records one owning resource per inode, so a file
// under two roots would follow only one of their whitelists (a [narrow]'s: the innermost). Roots are compared symlink-resolved where they resolve (a locked vault's pending
// path can't be), so two spellings of one directory are caught too.
func validateResources(cfg *Config) error {
	seen := make(map[string]bool, len(cfg.Resources))
	resolved := make([]string, len(cfg.Resources))
	for i := range cfg.Resources {
		r := &cfg.Resources[i]
		if seen[r.Path] {
			return fmt.Errorf("daemon config: duplicate watch path: %s", r.Path)
		}
		seen[r.Path] = true
		resolved[i] = filepath.Clean(r.Path)
		if target, err := filepath.EvalSymlinks(r.Path); err == nil {
			resolved[i] = target
		}
	}
	for i := range resolved {
		for j := range resolved {
			if i == j {
				continue
			}
			if resolved[i] == resolved[j] {
				return fmt.Errorf("daemon config: %s and %s are the same directory: each guarded tree may be "+
					"declared once", cfg.Resources[i].Path, cfg.Resources[j].Path)
			}
			if isInsidePath(resolved[i], resolved[j]) && cfg.Resources[i].NarrowOf != cfg.Resources[j].Path {
				return fmt.Errorf("daemon config: guarded path %s is inside guarded path %s: nested guarded "+
					"trees are not supported (a file can follow only one whitelist) — guard sibling "+
					"directories or merge the two into one section", cfg.Resources[i].Path, cfg.Resources[j].Path)
			}
		}
	}
	return nil
}

func parseWatchSection(line string) (path string, isSection bool, err error) {
	if !strings.HasPrefix(line, "[") {
		return "", false, nil
	}
	// Bare "[watch]" is the installer's placeholder header (path filled in later); accept it with
	// an empty path (skipped as unguardable by addResource).
	if line == "[watch]" {
		return "", true, nil
	}
	// Any other bracketed line is a section header: treating malformed ones as directives silently
	// merged following binaries into the PREVIOUS section (cross-resource whitelist contamination
	// on manual edits).
	if !strings.HasPrefix(line, "[watch ") || !strings.HasSuffix(line, "]") {
		return "", false, fmt.Errorf("malformed section header %q: expected \"[watch <path>]\"", line)
	}
	return UnquotePath(strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(line, "[watch "), "]"))), true, nil
}

// addResource creates a resource for watchPath, or nil for unguardable targets: missing paths,
// symlinks, hard-linked regular files (the inode-based guard would implicitly cover another path),
// anything not a directory or unique regular file. encRoot (grouped sub-path, "" otherwise) is used
// to reject a symlinked intermediate component.
func addResource(cfg *Config, watchPath, encRoot string, lineNo int) *Resource {
	if err := validateWatchTarget(watchPath, encRoot); err != nil {
		log.Warnf("daemon config line %d: skipping %s: %v", lineNo, watchPath, err)
		return nil
	}
	cfg.Resources = append(cfg.Resources, Resource{Path: watchPath, NeedEncryption: true})
	return &cfg.Resources[len(cfg.Resources)-1]
}

// validateWatchTarget refuses a target that would make the inode-based guard ambiguous or
// meaningless: unreadable/missing, symlink, hard-linked regular file, or not a directory/unique
// regular file. With encRoot set, an existing symlinked component between encRoot and watchPath is
// refused too (it could redirect the guard outside the vault while sharing the group's whitelist
// and lifecycle).
func validateWatchTarget(watchPath, encRoot string) error {
	if encRoot != "" {
		if err := rejectSymlinkedComponents(encRoot, watchPath); err != nil {
			return err
		}
	}
	info, err := os.Lstat(watchPath)
	if err != nil {
		return fmt.Errorf("missing or unreadable path")
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("symbolic links are refused as watch targets (guard identity is inode based)")
	}
	if !info.IsDir() {
		if !info.Mode().IsRegular() {
			return fmt.Errorf("only directories and regular files can be watched")
		}
		if stat, ok := info.Sys().(*syscall.Stat_t); ok && stat.Nlink > 1 {
			return fmt.Errorf("hard-linked files (%d links) are refused as watch targets", stat.Nlink)
		}
	}
	return nil
}

// rejectSymlinkedComponents refuses any existing component strictly between encRoot and target that
// is a symlink (validateWatchTarget Lstats only the final one, so `watch: <root>/link/sub` with
// link pointing outside the vault would redirect the guard). Components that don't exist yet are
// left to leaf validation and the deferred pass (a locked vault hides sub-path names).
func rejectSymlinkedComponents(encRoot, target string) error {
	rel, relErr := filepath.Rel(encRoot, target)
	if relErr != nil || rel == "." || rel == "" || strings.HasPrefix(rel, "..") {
		return nil //nolint:nilerr // a non-sub-path (relErr, or ".."/".") is not this check's concern — isInsidePath already rejected it
	}
	segs := strings.Split(rel, string(filepath.Separator))
	cur := encRoot
	for _, seg := range segs[:len(segs)-1] { // intermediates only; the leaf is validateWatchTarget's job
		if seg == "" || seg == "." {
			continue
		}
		cur = filepath.Join(cur, seg)
		info, statErr := os.Lstat(cur)
		if statErr != nil {
			return nil //nolint:nilerr // a component not present yet is deliberately deferred to the leaf validation / ResolvePendingPaths pass, not an error here
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("intermediate path component %q is a symbolic link (guard identity is inode based)", cur)
		}
	}
	return nil
}

// applyDirective handles one [watch]-group directive: need_encryption, binary rules and
// (unsupported) chattr lines. Directives are group-scoped: they apply to every tree materialized
// from the section.
func applyDirective(group *watchGroup, line string, lineNo int) error {
	if value, ok := parseNeedEncryption(line); ok {
		group.encryptionSet = true
		switch value {
		case "true":
			group.needEncryption = true
		case "false":
			group.needEncryption = false
		default:
			return fmt.Errorf("daemon config line %d: invalid need_encryption value %q (expected true or false)", lineNo, value)
		}
		return nil
	}

	if libPath, ok := parseAllowLib(line); ok {
		return applyAllowLib(group, libPath, lineNo)
	}

	if dirPath, ok := parseLibDir(line); ok {
		return applyLibDir(group, dirPath, lineNo)
	}

	if value, ok := parseLibBinary(line); ok {
		return applyLibBinary(group, value, lineNo)
	}

	if value, ok := CutDirective(line, DirectiveScopedBinary); ok {
		return applyScopedBinary(group, value, lineNo)
	}
	return applyBinaryLine(group, line, lineNo)
}

// applyBinaryLine records a whitelist line: `<path> [EV1,EV2...]`.
func applyBinaryLine(group *watchGroup, line string, lineNo int) error {
	binPath, rest, splitErr := splitPathAndRest(line)
	if splitErr != nil {
		return fmt.Errorf("daemon config line %d: %w", lineNo, splitErr)
	}
	if binPath == "" {
		return nil
	}
	rule := BinaryRule{Path: binPath}
	if rest != "" {
		events, parseErr := parseEvents(strings.Split(rest, ","))
		if parseErr != nil {
			return fmt.Errorf("daemon config line %d: %w", lineNo, parseErr)
		}
		rule.Events = events
	}
	recordBinaryRule(rule, &group.binaries, &group.pending, lineNo)
	return nil
}

// recordBinaryRule stats and symlink-resolves one rule into resolved or, if unreadable (locked tree
// or gone) or reached through a re-pointable symlink (ebpf.OpenConfined), deferred. Deferring rather
// than dropping: a dropped rule silently disables the entry, while a deferred one stays out of the
// BPF whitelist (denied) until it resolves (fail-closed).
func recordBinaryRule(rule BinaryRule, resolved, deferred *[]BinaryRule, lineNo int) {
	if _, statErr := os.Stat(rule.Path); statErr != nil {
		log.Warnf("daemon config line %d: binary not readable yet, deferring: %s", lineNo, rule.Path)
		*deferred = append(*deferred, rule)
		return
	}
	target, err := ebpf.ResolveConfined(rule.Path)
	if err != nil {
		log.Warnf("daemon config line %d: binary refused, deferring: %v", lineNo, err)
		*deferred = append(*deferred, rule)
		return
	}
	if target != rule.Path {
		log.Infof("daemon config line %d: binary symlink resolved: %s -> %s", lineNo, rule.Path, target)
		rule.Link, rule.Path = rule.Path, target
	}
	*resolved = append(*resolved, rule)
}

// CutDirective recognizes `<name> <value>` / `<name>: <value>` and returns the trimmed raw value.
// A separator is required so "/usr/bin/<name>foo" isn't mistaken for the directive.
func CutDirective(line, name string) (string, bool) {
	rest, ok := strings.CutPrefix(line, name)
	if !ok || rest == "" || (rest[0] != ' ' && rest[0] != '\t' && rest[0] != ':') {
		return "", false
	}
	return strings.TrimSpace(strings.TrimPrefix(rest, ":")), true
}

// Library directive keywords.
const (
	DirectiveAllowLib  = "allow_lib"
	DirectiveLibDir    = "lib_dir"
	DirectiveLibBinary = "lib_binary"
)

func parseAllowLib(line string) (string, bool) {
	v, ok := CutDirective(line, DirectiveAllowLib)
	return UnquotePath(v), ok
}

// applyAllowLib records one allow_lib path on the open group, deferring it (like a binary) if not
// yet readable.
func applyAllowLib(group *watchGroup, libPath string, lineNo int) error {
	if libPath == "" {
		return fmt.Errorf("daemon config line %d: empty allow_lib path", lineNo)
	}
	if _, statErr := os.Stat(libPath); statErr != nil { //nolint:gosec // G703: root's config names it
		log.Warnf("daemon config line %d: allow_lib not readable yet, deferring: %s", lineNo, libPath)
		group.pendingLibs = append(group.pendingLibs, libPath)
		return nil //nolint:nilerr // deferred, not dropped — same fail-closed handling as a binary
	}
	resolved, err := ebpf.ResolveConfined(libPath)
	if err != nil {
		log.Warnf("daemon config line %d: allow_lib refused, deferring: %v", lineNo, err)
		group.pendingLibs = append(group.pendingLibs, libPath)
		return nil
	}
	group.libs = append(group.libs, resolved)
	return nil
}

func parseLibDir(line string) (string, bool) {
	v, ok := CutDirective(line, DirectiveLibDir)
	return UnquotePath(v), ok
}

// applyLibDir records one library directory on the open group. Unlike `watch:` it is NOT confined
// to the section root and never joins its encryption group: it becomes its own read-only resource
// (materializeLibDirs). A missing directory is warned and dropped, not deferred: it holds no
// secret, and failing the config over an optional runtime tree (a removed Proton version) would
// take the daemon down.
func applyLibDir(group *watchGroup, dirPath string, lineNo int) error {
	if dirPath == "" {
		return fmt.Errorf("daemon config line %d: empty lib_dir path", lineNo)
	}
	dirPath = filepath.Clean(dirPath)
	if slices.Contains(group.libDirs, dirPath) {
		return fmt.Errorf("daemon config line %d: duplicate lib_dir path: %s", lineNo, dirPath)
	}
	group.libDirs = append(group.libDirs, dirPath)
	return nil
}

// parseLibBinary returns a lib_binary line's raw value (path plus rest).
func parseLibBinary(line string) (string, bool) {
	return CutDirective(line, DirectiveLibBinary)
}

// ParseLibrariesSection recognizes a trimmed `[libraries]`, `[libraries <name>]` or
// `[libraries "<name>"]` header. The name is only a label for the application; it scopes nothing
// but the block itself (a lib_binary writes only its own block's lib_dirs).
func ParseLibrariesSection(line string) (string, bool) {
	if !strings.HasPrefix(line, "[libraries") || !strings.HasSuffix(line, "]") {
		return "", false
	}
	rest := strings.TrimSuffix(strings.TrimPrefix(line, "[libraries"), "]")
	if rest != "" && rest[0] != ' ' && rest[0] != '\t' {
		return "", false // "[librariesfoo]": let parseWatchSection reject it
	}
	return UnquotePath(strings.TrimSpace(rest)), true
}

// applyLibraryBlockDirective handles one line of a [libraries] block. Only the three library
// directives are meaningful; anything else, a binary path above all, is refused: in a watch section
// a bare path is a whitelist entry, and treating it as one here would look like a grant while
// granting nothing.
func applyLibraryBlockDirective(g *watchGroup, line string, lineNo int) error {
	if libPath, ok := parseAllowLib(line); ok {
		return applyAllowLib(g, libPath, lineNo)
	}
	if dirPath, ok := parseLibDir(line); ok {
		return applyLibDir(g, dirPath, lineNo)
	}
	if value, ok := parseLibBinary(line); ok {
		return applyLibBinary(g, value, lineNo)
	}
	return fmt.Errorf("daemon config line %d: %q is not allowed in a [libraries] block "+
		"(only allow_lib, lib_dir and lib_binary are)", lineNo, line)
}

// applyLibBinary records one writer of the group's `lib_dir` trees. Deliberately NOT a whitelist
// entry: it reaches the read-only library resources only, never the section's own protected tree
// (vendor helpers such as Steam's pressure-vessel that own a runtime tree must not also get the
// credential directory listed in the same section).
//
// Event restrictions are rejected, not ignored: a lib_dir is read-only guarded, which has no
// per-binary masks, so accepting a list would promise a narrowing that can't be enforced.
func applyLibBinary(group *watchGroup, value string, lineNo int) error {
	binPath, rest, splitErr := splitPathAndRest(value)
	if splitErr != nil {
		return fmt.Errorf("daemon config line %d: %w", lineNo, splitErr)
	}
	if binPath == "" {
		return fmt.Errorf("daemon config line %d: empty lib_binary path", lineNo)
	}
	if rest != "" {
		return fmt.Errorf("daemon config line %d: lib_binary does not accept event restrictions "+
			"(%q): a library directory is guarded read-only, which carries no per-binary event mask", lineNo, rest)
	}
	recordBinaryRule(BinaryRule{Path: binPath, LibBinary: true}, &group.libBinaries, &group.libPending, lineNo)
	return nil
}

// applyInspector records one [inspectors] line: an absolute binary path and nothing else. Whether
// root placed it is the daemon's to check when it admits it (the name may resolve elsewhere by
// then); a refused entry grants nothing.
func applyInspector(cfg *Config, line string, lineNo int) error {
	p, rest, err := splitPathAndRest(line)
	if err != nil {
		return fmt.Errorf("daemon config line %d: %w", lineNo, err)
	}
	if rest != "" {
		return fmt.Errorf("daemon config line %d: an [inspectors] entry is a binary path only, got %q", lineNo, rest)
	}
	if !filepath.IsAbs(p) {
		return fmt.Errorf("daemon config line %d: inspector %q is not an absolute path", lineNo, p)
	}
	p = filepath.Clean(p)
	if slices.Contains(cfg.Inspectors, p) {
		return fmt.Errorf("daemon config line %d: duplicate inspector: %s", lineNo, p)
	}
	if len(cfg.Inspectors) >= MaxInspectors {
		return fmt.Errorf("daemon config line %d: more than %d inspectors", lineNo, MaxInspectors)
	}
	cfg.Inspectors = append(cfg.Inspectors, p)
	return nil
}

// applyElectronApp records one [electron_apps] line: an absolute path, matched against argv as
// written, so it must fit the kernel's key.
func applyElectronApp(cfg *Config, line string, lineNo int) error {
	p, rest, err := splitPathAndRest(line)
	if err != nil {
		return fmt.Errorf("daemon config line %d: %w", lineNo, err)
	}
	if rest != "" {
		return fmt.Errorf("daemon config line %d: an [electron_apps] entry is an app path only, got %q", lineNo, rest)
	}
	if !filepath.IsAbs(p) {
		return fmt.Errorf("daemon config line %d: electron app %q is not an absolute path", lineNo, p)
	}
	p = filepath.Clean(p)
	if len(p) > MaxElectronAppLen {
		return fmt.Errorf("daemon config line %d: electron app %s is longer than %d bytes", lineNo, p, MaxElectronAppLen)
	}
	if slices.Contains(cfg.ElectronApps, p) {
		return fmt.Errorf("daemon config line %d: duplicate electron app: %s", lineNo, p)
	}
	if len(cfg.ElectronApps) >= MaxElectronApps {
		return fmt.Errorf("daemon config line %d: more than %d electron apps", lineNo, MaxElectronApps)
	}
	cfg.ElectronApps = append(cfg.ElectronApps, p)
	return nil
}

func parseNeedEncryption(line string) (string, bool) {
	if !strings.HasPrefix(line, "need_encryption:") {
		return "", false
	}
	return strings.TrimSpace(strings.TrimPrefix(line, "need_encryption:")), true
}

func parseEvents(tokens []string) ([]ebpf.EventType, error) {
	var types []ebpf.EventType
	seen := make(map[ebpf.EventType]bool)
	for _, token := range tokens {
		et, ok := ebpf.ParseEventType(strings.TrimSpace(token))
		if !ok {
			return nil, fmt.Errorf("unknown event type %q (valid: OPEN, READ, WRITE, DELETE, RENAME, SYMLINK, HARDLINK, MKDIR, MMAP, ATTR, STAT, MKNOD, CONNECT)", token)
		}
		if !seen[et] {
			seen[et] = true
			types = append(types, et)
		}
	}
	return types, nil
}
