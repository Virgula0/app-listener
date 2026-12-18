package daemonconfig

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	log "github.com/sirupsen/logrus"
)

// ParseNarrowSection recognizes `[narrow <path>]`: a guarded subtree (directory or file) inside a
// tree an earlier section guards, judged by its own whitelist, a subset of that tree's. guard_inodes
// keeps one owner per inode, the innermost resource's, so the subtree's files follow only its list.
func ParseNarrowSection(line string) (path string, ok bool, err error) {
	return parseNestedSection(line, "narrow")
}

// ParseReadableSection recognizes `[readable <path>]`: a [narrow] whose files every process may
// read and stat (guard.ModeReadOnly); only its lines may modify them. For a non-secret file inside a
// secret tree that other programs need (Steam's virtualgamepadinfo.txt, read by every game's SDL).
func ParseReadableSection(line string) (path string, ok bool, err error) {
	return parseNestedSection(line, "readable")
}

// ParseNestedSection is ParseNarrowSection or ParseReadableSection, whichever header line is;
// readable tells which.
func ParseNestedSection(line string) (path string, readable, ok bool, err error) {
	if path, ok, err = ParseNarrowSection(line); ok {
		return path, false, ok, err
	}
	path, ok, err = ParseReadableSection(line)
	return path, ok, ok, err
}

func parseNestedSection(line, kind string) (path string, ok bool, err error) {
	prefix := "[" + kind + " "
	if !strings.HasPrefix(line, prefix) || !strings.HasSuffix(line, "]") {
		return "", false, nil
	}
	path = UnquotePath(strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(line, prefix), "]")))
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return "", true, fmt.Errorf("malformed section header %q: a [%s] path is one clean absolute path",
			line, kind)
	}
	return path, true, nil
}

func (g *watchGroup) nestedKind() string {
	if g.readable {
		return "readable"
	}
	return "narrow"
}

// applyNarrowLine records one binary line of a [narrow] or [readable] section; nothing else belongs
// there (its encryption and libraries are its parent's).
func applyNarrowLine(g *watchGroup, line string, lineNo int) error {
	_, isEnc := parseNeedEncryption(line)
	_, isLib := parseAllowLib(line)
	_, isLibDir := parseLibDir(line)
	_, isLibBin := parseLibBinary(line)
	_, isRuntime := CutDirective(line, "runtime")
	_, isScoped := CutDirective(line, DirectiveScopedBinary)
	if isEnc || isLib || isLibDir || isLibBin || isRuntime || isScoped || isWatchDirective(line) {
		return fmt.Errorf("daemon config line %d: a [%s] section takes only binary lines (its "+
			"encryption and libraries are its parent tree's)", lineNo, g.nestedKind())
	}
	return applyBinaryLine(g, line, lineNo)
}

// materializeNarrowGroup adds a [narrow] or [readable] section's resource below its parent, the
// innermost whitelist-mode tree declared before it. A [narrow] target missing (or invisible in a
// locked vault the parent encrypts: deferred as PathPending) is an error, never a silent widening to
// the parent's list. An unusable [readable] target is skipped: its files keep the parent's stricter
// list.
func materializeNarrowGroup(cfg *Config, g *watchGroup) error {
	kind := g.nestedKind()
	parent, err := narrowParent(cfg, g.root, kind)
	if err != nil {
		return fmt.Errorf("daemon config line %d: %w", g.lineNo, err)
	}
	if err := readableLinesErr(g, parent); err != nil {
		return fmt.Errorf("daemon config line %d: [readable %s]: %w", g.lineNo, g.root, err)
	}
	if err := narrowSubsetErr(g, parent); err != nil {
		return fmt.Errorf("daemon config line %d: [%s %s]: %w", g.lineNo, kind, g.root, err)
	}
	// One section group with its parent (EncryptionGroups keeps the parent): never its own vault.
	res := Resource{Path: g.root, NeedEncryption: parent.NeedEncryption,
		EncryptionRoot: parent.EncryptionRootOrPath(), NarrowOf: parent.Path, Readable: g.readable}
	switch vErr := validateWatchTarget(g.root, parent.Path); {
	case vErr == nil:
	case parent.PathPending || narrowInLockedVault(g.root, parent):
		res.PathPending = true
	case g.readable:
		log.Warnf("daemon config line %d: [readable %s] ignored (%v): its files follow %s's whitelist",
			g.lineNo, g.root, vErr, parent.Path)
		return nil
	default:
		return fmt.Errorf("daemon config line %d: [narrow %s]: %w (create it, or remove the section: its "+
			"files would follow %s's wider whitelist)", g.lineNo, g.root, vErr, parent.Path)
	}
	res.Binaries = append(res.Binaries, g.binaries...)
	res.PendingBinaries = append(res.PendingBinaries, g.pending...)
	cfg.Resources = append(cfg.Resources, res)
	return nil
}

// narrowInLockedVault: target doesn't stat, and the parent's vault root is an encrypted directory
// whose names are unreadable while locked. ResolvePendingPaths re-validates it after unlock.
func narrowInLockedVault(target string, parent *Resource) bool {
	if !parent.NeedEncryption {
		return false
	}
	if _, err := os.Lstat(target); err == nil {
		return false
	}
	fi, err := os.Lstat(parent.EncryptionRootOrPath())
	return err == nil && fi.IsDir()
}

// narrowParent finds the resource path lies strictly inside: a [watch] tree (or watch: path) in
// whitelist mode, never a lib_dir, runtime, port, secret, [narrow] or [readable].
func narrowParent(cfg *Config, path, kind string) (*Resource, error) {
	var parent *Resource
	for i := range cfg.Resources {
		r := &cfg.Resources[i]
		if isInsidePath(path, r.Path) && (parent == nil || isInsidePath(r.Path, parent.Path)) {
			parent = r
		}
	}
	switch {
	case parent == nil:
		return nil, fmt.Errorf("[%s %s] is not inside a tree a [watch] section declared before it", kind, path)
	case parent.NarrowOf != "":
		return nil, fmt.Errorf("[%s %s] is inside %s: only one level", kind, path, NestedLabel(parent))
	case parent.ReadOnly || parent.Runtime || parent.Port != 0 || parent.Secret != nil || parent.SecretRelay:
		return nil, fmt.Errorf("[%s %s]: its parent %s is not a whitelist tree", kind, path, parent.Path)
	}
	return parent, nil
}

// narrowSubsetErr refuses a line the parent doesn't whitelist, or one granting an event the
// parent's line doesn't: a [narrow] only takes access away, and a [readable] only adds reads.
func narrowSubsetErr(g *watchGroup, parent *Resource) error {
	lines := slices.Concat(parent.Binaries, parent.PendingBinaries)
	for _, c := range slices.Concat(g.binaries, g.pending) {
		i := slices.IndexFunc(lines, func(p BinaryRule) bool { return p.configured() == c.configured() })
		if i < 0 {
			return fmt.Errorf("%s is not whitelisted in %s", c.configured(), parent.Path)
		}
		p := lines[i]
		if len(p.Events) == 0 {
			continue
		}
		if len(c.Events) == 0 {
			return fmt.Errorf("%s may do every event here but not in %s: list its events", c.configured(),
				parent.Path)
		}
		for _, e := range c.Events {
			if !slices.Contains(p.Events, e) {
				return fmt.Errorf("%s may not %s in %s", c.configured(), e, parent.Path)
			}
		}
	}
	return nil
}

// readableLinesErr refuses an event list in a [readable]: guard.ModeReadOnly has no per-binary
// masks, so a list would promise a narrowing it can't enforce, and a line whose parent line has one
// would get every event the parent withholds.
func readableLinesErr(g *watchGroup, parent *Resource) error {
	if !g.readable {
		return nil
	}
	lines := slices.Concat(parent.Binaries, parent.PendingBinaries)
	for _, c := range slices.Concat(g.binaries, g.pending) {
		if len(c.Events) > 0 {
			return fmt.Errorf("%s: a [readable] line takes no event list (read-only guarding has no "+
				"per-binary mask)", c.configured())
		}
		i := slices.IndexFunc(lines, func(p BinaryRule) bool { return p.configured() == c.configured() })
		if i >= 0 && len(lines[i].Events) > 0 {
			return fmt.Errorf("%s may only %v in %s: it can't modify a [readable] inside", c.configured(),
				lines[i].Events, parent.Path)
		}
	}
	return nil
}

// configured is the line as written: the symlink when Path is its resolved target.
func (b BinaryRule) configured() string {
	if b.Link != "" {
		return b.Link
	}
	return b.Path
}

// NestedLabel names a NarrowOf resource as its config spells it: `[narrow <path>]`, `[readable
// <path>]`, or `scoped_binary <path>` for a Scope.
func NestedLabel(r *Resource) string {
	switch {
	case r.Scope:
		return DirectiveScopedBinary + " " + r.Path
	case r.Readable:
		return "[readable " + r.Path + "]"
	}
	return "[narrow " + r.Path + "]"
}
