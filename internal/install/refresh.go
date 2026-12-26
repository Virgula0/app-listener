package install

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"

	log "github.com/sirupsen/logrus"

	"github.com/Virgula0/app-listener/internal/daemonconfig"
	ebpf "github.com/Virgula0/app-listener/internal/infrastructure"
)

// ErrNoCatalogMatch: the config has no section mapping to a catalog entry (all-manual).
// Interactive callers surface it; automated ones treat it as "nothing to refresh".
var ErrNoCatalogMatch = errors.New("no catalog entries match any configured directory")

// SectionScan re-expands one catalog section's whitelist through expand and reports whether its
// vault is encrypted. The CLI wraps it to unlock a locked vault around the scan.
type SectionScan func(r *daemonconfig.Resource, expand func() []BinaryRule) (fresh []BinaryRule, encrypted bool, err error)

// SectionChange is one refreshed section's whitelist delta.
type SectionChange struct {
	Section  string
	Admitted []string
	Dropped  []string
}

// RefreshOptions tune Catalog.Refresh.
type RefreshOptions struct {
	// Live: the vaults are unlocked and guarded (the running daemon's view).
	Live bool
	// KeepExisting keeps a section's whitelist lines whose file still exists, dropping only
	// vanished ones (the daemon's own refresh). Off, the section is rebuilt from the catalog alone,
	// so a line the catalog doesn't produce is dropped (`install catalog refresh`). On, the
	// app's [libraries] block also loses catalog-pattern lib_dir / lib_binary lines whose path is gone.
	KeepExisting bool
	Scan         SectionScan
	// Admit, when set, vets each line the refresh would add to a section (one it doesn't list yet).
	Admit func(u User, b BinaryRule) bool
	// Leaving, set for a catalog rollback, is the newer catalog: KeepExisting drops the lines only its
	// patterns admit.
	Leaving *Catalog
}

// Refresh re-expands the whitelist of every catalog section of confText (the text cfg was
// parsed from). What it admits is what `install catalog refresh` admits: catalog globs,
// confSafeMatch, homeMatchConfined, and library directives added (see KeepExisting), less what the
// user's reviews took away (applyReviews). User sections are kept verbatim.
func (cat *Catalog) Refresh(confText string, cfg *daemonconfig.Config, users []User, opts RefreshOptions) (string, []SectionChange, error) {
	patched := 0
	var changes []SectionChange
	// Encryption groups, not resources: a grouped section is one [watch <root>] header shared by its
	// watch paths, so its whitelist is re-expanded once.
	for _, r := range cfg.EncryptionGroups() {
		text, change, ok, err := cat.RefreshSection(confText, r, users, opts)
		if err != nil {
			return "", nil, err
		}
		if !ok {
			continue
		}
		confText = text
		patched++
		if len(change.Admitted)+len(change.Dropped) > 0 {
			changes = append(changes, change)
		}
	}
	if patched == 0 {
		return "", nil, ErrNoCatalogMatch
	}
	return confText, changes, nil
}

// refreshEntry is the catalog entry and user of a section (nil for a user section, kept as is), its
// config inputs vetted.
func (cat *Catalog) refreshEntry(sectionPath string, users []User, opts RefreshOptions) (*CandidateDir, *User) {
	entry, user := cat.ResolveEntry(sectionPath, users)
	if entry == nil {
		log.Infof("keeping user section as-is: %s", sectionPath)
		return nil, nil
	}
	refreshConfigInputs(entry, user, sectionPath, opts)
	return entry, user
}

// refreshConfigInputs warns about a section whose config inputs can't be guarded (it stays guarded:
// dropping it would be worse) and, in the daemon's own refresh, which may write the tree, makes the
// ones missing since install.
func refreshConfigInputs(entry *CandidateDir, user *User, sectionPath string, opts RefreshOptions) {
	if vetErr := entry.vetConfigInputs(sectionPath); vetErr != nil {
		log.Warnf("%s stays guarded, but %v", sectionPath, vetErr)
		return
	}
	if !opts.KeepExisting {
		return
	}
	if seedErr := entry.SeedNarrowed(*user, sectionPath); seedErr != nil {
		log.Warnf("refresh: %v", seedErr)
	}
}

// RefreshSection re-expands one resource's section if it matches a catalog entry; false for a
// user-added section. A live re-scan that comes back EMPTY for an encrypted section that listed
// binaries is refused (vault locked, or this binary isn't the running daemon's): persisting it
// would silently shrink the whitelist.
func (cat *Catalog) RefreshSection(confText string, r *daemonconfig.Resource, users []User,
	opts RefreshOptions) (text string, change SectionChange, patched bool, err error) {
	// The SECTION path is what the text helpers address: the group root for grouped sections.
	sectionPath := r.EncryptionRootOrPath()
	change = SectionChange{Section: sectionPath}
	entry, user := cat.refreshEntry(sectionPath, users, opts)
	if entry == nil {
		return confText, change, false, nil
	}
	candidate := Candidate{User: *user, Entry: *entry, Path: sectionPath}
	old, oldScoped := ParseSectionWhitelist(confText, sectionPath), ParseSectionScoped(confText, sectionPath)
	fresh, scoped, present, encrypted, err := scanSection(confText, sectionPath, r, &candidate, opts)
	if err != nil {
		return "", change, false, err
	}
	if opts.Admit != nil {
		fresh = admitNew(fresh, old, *user, opts.Admit)
	}
	if opts.KeepExisting {
		fresh = keepExisting(fresh, r)
	}
	fresh = slices.DeleteFunc(fresh, func(b BinaryRule) bool {
		return entry.retired(*user, b.Path) || entry.withdrawn(opts.Leaving, *user, b.Path, whitelistPatterns)
	})
	fresh = SortWhitelist(fresh) // keepExisting appends unsorted
	if LiveEmptyWhitelistRejected(encrypted, opts.Live, len(fresh), matchableLines(old)) {
		return "", change, false, fmt.Errorf("live re-scan of %s produced an empty whitelist while the config "+
			"lists binaries for it: the vault appears locked or this installer is not the running daemon's "+
			"binary — refusing to shrink the whitelist", sectionPath)
	}

	fresh = applyReviews(confText, sectionPath, fresh)
	updated, err := setSectionLines(confText, sectionPath, fresh, scoped)
	if err != nil {
		return "", change, false, fmt.Errorf("patching section %s: %w", sectionPath, err)
	}
	updated = keepReviews(confText, updated, sectionPath)
	// Library directives are ADDED in the app's own [libraries] block (pruned below). Catalog-generated
	// ones an older installer nested under this section move there first (hand-written ones stay).
	// When the catalog moves a binary from the whitelist to the lib writers, only this re-adds it.
	block := entry.LibraryBlockFor(user.Name, user.Home)
	migrated, err := RemoveSectionLibDirectives(updated, sectionPath, block.DirectiveLines())
	if err != nil {
		return "", change, false, fmt.Errorf("moving the library directives of %s: %w", sectionPath, err)
	}
	migrated = SyncNarrows(migrated, sectionPath, entry, fresh, present)
	change.Admitted, change.Dropped = lineChanges(fresh, old, scoped, oldScoped)
	text = EnsureLibraryBlock(migrated, &block)
	// Vanished lines: live view only. A locked vault hides every lib_dir inside it, and dropping a
	// live one would leave that code tree writable. No lib_dir found in an encrypted section looks
	// locked. Script writers go in every mode: an unreadable line is never taken for one.
	vanished := opts.KeepExisting && (!encrypted || len(block.LibDirs) > 0)
	text, gone := PruneLibraryBlock(text, block.Name, staleLibLine(entry, *user, vanished, opts.Leaving))
	change.Dropped = append(change.Dropped, gone...)
	// Every refresh re-scans every section: only one whose text moved is worth a line.
	logf := log.Debugf
	if text != confText {
		logf = log.Infof
	}
	logf("re-scanned %s (%s) — %d whitelisted binaries", sectionPath, entry.Name, len(fresh))
	return text, change, true, nil
}

// staleLibLine reports a lib_dir / lib_binary line that entry's own patterns produce and that
// can't serve: a lib_binary that is a "#!" script (never matches), or, when vanished, a path that
// is gone (an app version its updater removed; the refresh re-adds it if it returns), and, always,
// a Retired lib_binary. A hand-written line, or any error but ENOENT, keeps it.
func staleLibLine(entry *CandidateDir, u User, vanished bool, leaving *Catalog) func(keyword, path string) bool {
	return func(keyword, path string) bool {
		if keyword == daemonconfig.DirectiveLibBinary && (entry.retired(u, path) || entry.withdrawn(leaving, u, path, writerPatterns)) {
			return true
		}
		var patterns []string
		stat := os.Stat // a symlinked writer resolves like ExpandLibDirWriters
		switch keyword {
		case daemonconfig.DirectiveLibDir:
			for _, rel := range entry.LibDirRelPaths {
				patterns = append(patterns, filepath.Join(u.Home, expandPlaceholders(rel, u.Name, u.Home)))
			}
			stat = os.Lstat
		case daemonconfig.DirectiveLibBinary:
			for _, bin := range entry.LibDirWriters {
				patterns = append(patterns, expandPlaceholders(bin, u.Name, u.Home))
			}
		}
		if !slices.ContainsFunc(patterns, func(p string) bool {
			ok, err := filepath.Match(p, path)
			return err == nil && ok
		}) {
			return false
		}
		if keyword == daemonconfig.DirectiveLibBinary && ebpf.IsScript(path) {
			return true
		}
		if !vanished {
			return false
		}
		_, err := stat(path)
		return errors.Is(err, fs.ErrNotExist)
	}
}

// crashReporters are crash-report helpers no entry whitelists, whatever their directory: Chromium's
// handler copies the file --attachment names into its --database for any process that lets it
// ptrace, and Firefox's reporter uploads whatever it is given as a dump. A crash leaves no report.
// The one exception is a ScopedWhitelist line naming the reporter's own database (retiredScoped).
var crashReporters = []string{"chrome_crashpad_handler", "crashhelper", "crashreporter"}

func (c *CandidateDir) retired(u User, path string) bool {
	return slices.Contains(crashReporters, filepath.Base(path)) || c.retiredPattern(u, path)
}

func (c *CandidateDir) retiredPattern(u User, path string) bool {
	return slices.ContainsFunc(c.Retired, func(p string) bool {
		ok, err := filepath.Match(expandPlaceholders(p, u.Name, u.Home), path)
		return err == nil && ok
	})
}

// keepExisting adds to fresh every whitelist line of r whose file still exists, events kept. A
// symlink line is kept as the link: its parse-time target is not a line of the config.
func keepExisting(fresh []BinaryRule, r *daemonconfig.Resource) []BinaryRule {
	have := make(map[string]bool, len(fresh))
	for _, b := range fresh {
		have[b.Path] = true
	}
	for _, list := range [][]daemonconfig.BinaryRule{r.Binaries, r.PendingBinaries} {
		for _, b := range list {
			line := b.Path
			if b.Link != "" {
				line = b.Link
			}
			if b.LibBinary || b.Scoped || have[line] {
				continue
			}
			if _, err := os.Stat(line); err != nil {
				continue
			}
			have[line] = true
			rule := BinaryRule{Path: line}
			for _, e := range b.Events {
				rule.Events = append(rule.Events, e.String())
			}
			fresh = append(fresh, rule)
		}
	}
	return fresh
}

// admitNew drops each line of fresh that old doesn't list and admit refuses.
func admitNew(fresh []BinaryRule, old []string, u User, admit func(User, BinaryRule) bool) []BinaryRule {
	var out []BinaryRule
	for _, b := range fresh {
		if slices.Contains(old, b.Path) || admit(u, b) {
			out = append(out, b)
		}
	}
	return out
}

func missingFrom(a, b []string) []string {
	var out []string
	for _, p := range a {
		if !slices.Contains(b, p) {
			out = append(out, p)
		}
	}
	return out
}

// ParseSectionWhitelist extracts the binary paths listed in the [watch <path>] section of
// confText. nil when the section is absent.
func ParseSectionWhitelist(confText, resourcePath string) []string {
	var out []string
	inSection := false
	for line := range strings.SplitSeq(confText, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "[") {
			// Any header ends the section — a [libraries] block too.
			headerPath, ok := ParseSectionHeaderPath(trimmed)
			inSection = ok && headerPath == resourcePath
			continue
		}
		if !inSection || trimmed == "" || strings.HasPrefix(trimmed, "#") || isStructureDirectiveText(trimmed) {
			continue
		}
		if trimmed == "need_encryption: true" || trimmed == "need_encryption: false" ||
			strings.HasPrefix(trimmed, "watch:") {
			continue
		}
		// A binary line's path may be double-quoted (spaces included, as the installer emits): take
		// it whole, like the daemon's parser.
		if strings.HasPrefix(trimmed, `"`) {
			if end := strings.IndexByte(trimmed[1:], '"'); end != -1 {
				out = append(out, trimmed[1:1+end])
				continue
			}
		}
		if fields := strings.Fields(trimmed); len(fields) > 0 {
			out = append(out, fields[0])
		}
	}
	return out
}

// matchableLines counts the lines that can match an exe. A "#!" script never does, so a section
// listing only scripts may refresh to empty; an unreadable line (locked vault) still counts.
func matchableLines(lines []string) int {
	n := 0
	for _, l := range lines {
		if !ebpf.IsScript(l) {
			n++
		}
	}
	return n
}

// LiveEmptyWhitelistRejected is the live refresh's fail-closed contract (RefreshSection).
// Non-encrypted resources are exempt: empty there is a legitimately uninstalled binary.
func LiveEmptyWhitelistRejected(encrypted, live bool, fresh, old int) bool {
	return live && encrypted && fresh == 0 && old > 0
}
