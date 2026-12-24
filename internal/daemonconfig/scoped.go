package daemonconfig

import (
	"fmt"
	"path/filepath"
	"slices"
	"strings"

	log "github.com/sirupsen/logrus"
)

// DirectiveScopedBinary whitelists a binary on ONE tree of its section:
// `scoped_binary <path> <binary> [EV1,EV2...]`. In a grouped section <path> is one of its `watch:`
// paths, whose binary lines reach every one; a program that may read one tree only (Discord's crash
// handler and its Crashpad database) would otherwise reach every other tree of the vault too. In a
// section guarding its whole tree <path> is a subtree, made its own nested resource (a Scope):
// VS Code's Crashpad inside its profile.
const DirectiveScopedBinary = "scoped_binary"

type scopedRule struct {
	scope   string
	rule    BinaryRule
	pending bool
	lineNo  int
}

// SplitScopedBinary splits a scoped_binary value into its watch path, binary path (both unquoted)
// and the rest of the line (its events).
func SplitScopedBinary(value string) (scope, bin, rest string, err error) {
	scope, rest, err = splitPathAndRest(value)
	if err != nil {
		return "", "", "", err
	}
	bin, rest, err = splitPathAndRest(rest)
	if err != nil {
		return "", "", "", err
	}
	if scope == "" || bin == "" {
		return "", "", "", fmt.Errorf("%s takes a watch path and a binary path", DirectiveScopedBinary)
	}
	if !filepath.IsAbs(scope) || filepath.Clean(scope) != scope {
		return "", "", "", fmt.Errorf("%s watch path %q is not one clean absolute path", DirectiveScopedBinary, scope)
	}
	return scope, bin, rest, nil
}

func applyScopedBinary(g *watchGroup, value string, lineNo int) error {
	scope, bin, rest, err := SplitScopedBinary(value)
	if err != nil {
		return fmt.Errorf("daemon config line %d: %w", lineNo, err)
	}
	rule := BinaryRule{Path: bin, Scoped: true}
	if rest != "" {
		if rule.Events, err = parseEvents(strings.Split(rest, ",")); err != nil {
			return fmt.Errorf("daemon config line %d: %w", lineNo, err)
		}
	}
	for _, s := range g.scoped {
		if s.scope == scope && s.rule.configured() == bin {
			return fmt.Errorf("daemon config line %d: duplicate %s %s %s", lineNo, DirectiveScopedBinary, scope, bin)
		}
	}
	var resolved, deferred []BinaryRule
	recordBinaryRule(rule, &resolved, &deferred, lineNo)
	s := scopedRule{scope: scope, lineNo: lineNo, pending: len(deferred) > 0}
	s.rule = slices.Concat(resolved, deferred)[0]
	g.scoped = append(g.scoped, s)
	return nil
}

// scopedErr refuses a scoped_binary that would not land on exactly one declared watch path of its
// own section (a subtree of it when it has none), or that repeats a line of the section's
// whitelist: dropping it would silently change who reads that tree, and a second rule for one
// binary would leave which events it gets to the guard's merge.
func scopedErr(g *watchGroup) error {
	if len(g.scoped) == 0 {
		return nil
	}
	if g.port != 0 || g.secret != "" || g.runtime || g.libraryBlock {
		return fmt.Errorf("daemon config line %d: %s belongs in a [watch] section", g.scoped[0].lineNo,
			DirectiveScopedBinary)
	}
	shared := slices.Concat(g.binaries, g.pending)
	for _, s := range g.scoped {
		if len(g.watchPaths) > 0 && !slices.Contains(g.watchPaths, s.scope) {
			return fmt.Errorf("daemon config line %d: %s %s is not a `watch:` path of [watch %s]", s.lineNo,
				DirectiveScopedBinary, s.scope, g.root)
		}
		if len(g.watchPaths) == 0 && !isInsidePath(s.scope, g.root) {
			return fmt.Errorf("daemon config line %d: %s %s is not strictly inside [watch %s]", s.lineNo,
				DirectiveScopedBinary, s.scope, g.root)
		}
		if slices.ContainsFunc(shared, func(b BinaryRule) bool { return b.configured() == s.rule.configured() }) {
			return fmt.Errorf("daemon config line %d: %s is whitelisted on every watch path of [watch %s] "+
				"already: remove one of its lines", s.lineNo, s.rule.configured(), g.root)
		}
	}
	return nil
}

// scopedFor returns the resolved and deferred scoped rules of watchPath.
func (g *watchGroup) scopedFor(watchPath string) (resolved, deferred []BinaryRule) {
	for _, s := range g.scoped {
		switch {
		case s.scope != watchPath:
		case s.pending:
			deferred = append(deferred, s.rule)
		default:
			resolved = append(resolved, s.rule)
		}
	}
	return resolved, deferred
}

// materializeScopes adds one nested resource per scoped_binary path of a whole-tree section: the
// section's lines plus that path's scoped ones, owning the subtree's inodes (the innermost resource
// does). A missing or unusable scope is skipped, never fatal: its files keep the section's stricter
// list. One hidden in a locked vault is deferred (ResolvePendingPaths drops it if it stays unusable).
func materializeScopes(cfg *Config, g *watchGroup) {
	parentAt := findResource(cfg, g.root)
	if parentAt == nil {
		return
	}
	parent := *parentAt
	var scopes []string
	for _, s := range g.scoped {
		if !slices.Contains(scopes, s.scope) {
			scopes = append(scopes, s.scope)
		}
	}
	for _, scope := range scopes {
		res := Resource{Path: scope, NeedEncryption: parent.NeedEncryption,
			EncryptionRoot: parent.EncryptionRootOrPath(), NarrowOf: parent.Path, Scope: true,
			Reviewed: g.reviewed}
		switch vErr := validateWatchTarget(scope, parent.Path); {
		case vErr == nil:
		case narrowInLockedVault(scope, &parent):
			res.PathPending = true
		default:
			log.Warnf("daemon config line %d: %s %s ignored (%v): its files follow %s's whitelist", g.lineNo,
				DirectiveScopedBinary, scope, vErr, parent.Path)
			continue
		}
		resolved, deferred := g.scopedFor(scope)
		res.Binaries = slices.Concat(g.binaries, resolved)
		res.PendingBinaries = slices.Concat(g.pending, deferred)
		cfg.Resources = append(cfg.Resources, res)
	}
}
