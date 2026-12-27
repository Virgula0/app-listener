package install

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"

	log "github.com/sirupsen/logrus"
	"golang.org/x/sys/unix"

	"github.com/Virgula0/app-listener/internal/daemonconfig"
	"github.com/Virgula0/app-listener/internal/fscrypt"
	"github.com/Virgula0/app-listener/internal/guard"
	inst "github.com/Virgula0/app-listener/internal/install"
	"github.com/Virgula0/app-listener/internal/protected"
	"github.com/Virgula0/app-listener/internal/systemd"
	"github.com/Virgula0/app-listener/internal/wizard"
)

// deleteVault is the fscrypt surface `catalog delete` uses (*fscrypt.Vault; a fake in tests).
type deleteVault interface {
	encryptionProbe
	FullyLocked(path string) (bool, error)
	DecryptWithProgress(path string, onBytes func(copied, total int64)) error
}

// deletePick is one section to stop guarding; root is the vault it decrypts ("" = none).
type deletePick struct {
	section inst.ConfigSection
	root    string
	// turnOff: a crashed run's guards still hold root, so the section is commented out and root stays
	// encrypted.
	turnOff bool
}

// stillGuarded reports whether the guards of a run that ended without a clean stop still hold path.
type stillGuarded func(path string) (bool, error)

func pinnedByCrash() stillGuarded {
	base := guard.ResolvePinBase(guard.DefaultPinMount)
	return func(path string) (bool, error) { return guard.PinnedGuardOver(base, path) }
}

// deletePlan is a confirmed `catalog delete`: render rebuilds daemon.conf without the given picks,
// so a partial run writes exactly the sections it finished.
type deletePlan struct {
	confPath string
	oldText  string
	picks    []deletePick
	render   func([]deletePick) string
}

// runDeleteCatalog removes the picked sections from daemon.conf and permanently decrypts their
// vaults. The daemon must be stopped: a reload refuses to drop a resource (it would stay unlocked
// and unguarded), and stopped, every vault is locked. After a crash its pinned guards still refuse the
// decryption: those sections can be turned off instead, so that the daemon starts without them.
func runDeleteCatalog() error {
	if err := protected.RequireDaemonStopped(); err != nil {
		return err
	}
	if err := requireWritableConfig(systemd.SystemConfigPath); err != nil {
		return err
	}
	vault := fscrypt.New()
	plan, proceed, err := collectDeletePlan(vault, systemd.SystemConfigPath, pinnedByCrash())
	if err != nil || !proceed {
		return err
	}
	var paused systemd.ServicePause
	defer paused.Resume()
	if stopErr := paused.Stop(plan.roots()...); stopErr != nil {
		return stopErr
	}
	next, err := applyCatalogDelete(vault, plan)
	if err != nil {
		return err
	}
	// The daemon may not be started again below: a service it no longer guards must not wait for it.
	if err := systemd.SyncServices(inst.Current(), next); err != nil {
		log.Warnf("%v (the daemon retries at its start)", err)
	}
	// daemon.conf is written: a failed cleanup only leaves metadata behind, never a reason to skip
	// offering the start.
	if err := cleanOrphanedFscrypt(next); err != nil {
		log.Warnf("%v — the decrypted folders' fscrypt metadata stays until the next cleanup", err)
	}
	logDeleteLeftovers(plan)
	return offerDaemonStart()
}

// requireWritableConfig refuses up front a binary the crashed daemon's guards don't know (the desktop
// build, a build not installed yet): they let only the installed one change daemon.conf.
func requireWritableConfig(confPath string) error {
	f, err := os.OpenFile(confPath, os.O_WRONLY, 0)
	if err == nil {
		return f.Close()
	}
	if errors.Is(err, unix.EPERM) {
		return fmt.Errorf("the daemon ended without a clean stop, and its guards still let only the installed binary "+
			"change %s: run `sudo app-listener install catalog delete` from a terminal, or start the daemon and stop it: %w",
			confPath, err)
	}
	return nil // missing: collectDeletePlan says so
}

// collectDeletePlan reads daemon.conf, runs the picker and the confirmations. proceed=false (nil
// error) when nothing was picked or the user canceled.
func collectDeletePlan(vault deleteVault, confPath string, crashed stillGuarded) (*deletePlan, bool, error) {
	oldBytes, err := os.ReadFile(confPath)
	if err != nil {
		return nil, false, fmt.Errorf("no previous installation found — run `sudo app-listener install` first: %w", err)
	}
	prev, err := validateConfigText(string(oldBytes))
	if err != nil {
		return nil, false, fmt.Errorf("parsing the installed configuration: %w", err)
	}
	users, err := inst.ListUsers()
	if err != nil {
		return nil, false, fmt.Errorf("listing users: %w", err)
	}
	sections := listDeletable(string(oldBytes))
	if len(sections) == 0 {
		log.Info("catalog delete: daemon.conf guards no section — nothing to delete")
		return nil, false, nil
	}
	picked, err := pickSectionsToDelete(sections, prev, users)
	if err != nil || len(picked) == 0 {
		if err == nil {
			log.Info("catalog delete: nothing selected — daemon.conf unchanged")
		}
		return nil, false, err
	}
	plan := &deletePlan{confPath: confPath, oldText: string(oldBytes),
		render: func(done []deletePick) string { return renderWithout(string(oldBytes), done, users) }}
	next, err := validateConfigText(plan.render(picksOf(picked)))
	if err != nil {
		return nil, false, fmt.Errorf("daemon.conf without the picked sections does not parse: %w — "+
			"edit it with `edit-protected config` instead", err)
	}
	if len(next.Resources) == 0 {
		return nil, false, errors.New("that would leave daemon.conf guarding nothing: run `sudo app-listener uninstall` instead")
	}
	if plan.picks, err = decryptTargets(vault, prev, next, picked); err != nil {
		return nil, false, err
	}
	if ok, offErr := offerTurnOff(vault, plan, crashed); offErr != nil || !ok {
		return nil, false, offErr
	}
	if keyErr := protected.VerifyEncryptedKeys(vault, plan.roots()); keyErr != nil {
		return nil, false, keyErr
	}
	ok, err := confirmDelete(plan)
	return plan, ok, err
}

// listDeletable is every live section, then the turned-off ones that weren't added again since.
func listDeletable(confText string) []inst.ConfigSection {
	out := inst.ListSections(confText)
	for _, off := range inst.ListTurnedOff(confText) {
		if !slices.ContainsFunc(out, func(s inst.ConfigSection) bool { return s.Kind == off.Kind && s.Key == off.Key }) {
			out = append(out, off)
		}
	}
	return out
}

func picksOf(sections []inst.ConfigSection) []deletePick {
	out := make([]deletePick, len(sections))
	for i := range sections {
		out[i].section = sections[i]
	}
	return out
}

// offerTurnOff marks turnOff the picks whose vault a crashed run still guards, once the user agreed;
// false = canceled. Those guards are what protects the vault now, so they are never removed here.
func offerTurnOff(vault deleteVault, p *deletePlan, crashed stillGuarded) (bool, error) {
	var held []string
	for i := range p.picks {
		pk := &p.picks[i]
		if pk.root == "" {
			continue
		}
		for _, path := range append([]string{pk.root}, pk.section.Paths...) {
			is, err := crashed(path)
			if err != nil {
				return false, fmt.Errorf("checking whether %s is still guarded: %w", path, err)
			}
			pk.turnOff = pk.turnOff || is
		}
		if pk.turnOff && pk.section.Off {
			return false, fmt.Errorf("%s is already turned off, but the daemon ended without a clean stop and still "+
				"guards it: start the daemon, stop it, then run this again", pk.root)
		}
		if pk.turnOff {
			held = append(held, "  "+pk.root)
		}
	}
	if len(held) == 0 {
		return true, nil
	}
	if err := requireLocked(vault, p.picks); err != nil {
		return false, err
	}
	ok, err := wizard.Confirm(wizard.Question{
		Title: fmt.Sprintf("Turn off %d section(s) instead of decrypting?", len(held)),
		Description: "The daemon ended without a clean stop (it crashed or was killed), so its guards still protect " +
			"these folders and they can't be decrypted now:\n" + strings.Join(held, "\n") +
			"\n\nTurning a section off comments it out in daemon.conf, so the daemon can start without it. The " +
			"folder stays encrypted and locked: nothing can read it, its own app included. To decrypt it later, start " +
			"the daemon, stop it, and run `install catalog delete` again.",
		Affirmative: "Turn off",
		Negative:    "Leave unchanged",
	})
	if err == nil && !ok {
		log.Info("catalog delete canceled: daemon.conf unchanged")
	}
	return ok, err
}

// roots are the vaults to decrypt.
func (p *deletePlan) roots() []string {
	var out []string
	for _, pk := range p.picks {
		if pk.root != "" && !pk.turnOff {
			out = append(out, pk.root)
		}
	}
	return out
}

// pickSectionsToDelete lists every section, none preselected: the choice is destructive.
func pickSectionsToDelete(sections []inst.ConfigSection, prev *daemonconfig.Config,
	users []inst.User) ([]inst.ConfigSection, error) {
	choices := make([]wizard.Choice, len(sections))
	for i := range sections {
		choices[i] = wizard.Choice{Label: sectionLabel(&sections[i], prev, users)}
	}
	idx, err := wizard.MultiSelect("Guarded resources — select the ones to stop protecting",
		"Nothing is preselected. Selected sections are removed from daemon.conf and their encrypted "+
			"folders are permanently decrypted. Their [narrow] and [readable] sections go with them.",
		choices, 12)
	if err != nil {
		return nil, err
	}
	out := make([]inst.ConfigSection, 0, len(idx))
	for _, i := range idx {
		out = append(out, sections[i])
	}
	return out, nil
}

func sectionLabel(s *inst.ConfigSection, prev *daemonconfig.Config, users []inst.User) string {
	label := s.Label()
	if s.Kind != inst.SectionWatch {
		return label
	}
	if entry, user := inst.Current().ResolveEntry(s.Key, users); entry != nil {
		label += " — " + entry.Name
		if user != nil && user.Name != "" {
			label += " (" + user.Name + ")"
		}
	} else {
		label += " — manual"
	}
	if s.Off {
		return label + ", turned off, still encrypted"
	}
	if r := sectionResource(prev, s); r != nil && r.NeedEncryption {
		label += ", encrypted"
	}
	return label
}

// sectionResource returns a parsed top-level resource of watch section s (nil: the parser skipped
// it, e.g. its root is missing).
func sectionResource(cfg *daemonconfig.Config, s *inst.ConfigSection) *daemonconfig.Resource {
	for i := range cfg.Resources {
		r := &cfg.Resources[i]
		if r.NarrowOf == "" && !r.ReadOnly && slices.Contains(s.Paths, r.Path) {
			return r
		}
	}
	return nil
}

// renderWithout is daemon.conf without done (turnOff: commented out), and without the [libraries]
// block of each removed catalog app that no remaining section, turned off or not, belongs to.
func renderWithout(oldText string, done []deletePick, users []inst.User) string {
	var removed, off []inst.ConfigSection
	for _, pk := range done {
		if pk.turnOff {
			off = append(off, pk.section)
		} else {
			removed = append(removed, pk.section)
		}
	}
	text := inst.TurnOffSections(inst.RemoveSections(oldText, removed), off)
	remaining := map[string]bool{}
	for _, s := range listDeletable(text) {
		if name := libraryBlockName(s, users); name != "" {
			remaining[name] = true
		}
	}
	for _, s := range removed {
		if name := libraryBlockName(s, users); name != "" && !remaining[name] {
			text = inst.RemoveLibraryBlock(text, name)
		}
	}
	return text
}

func libraryBlockName(s inst.ConfigSection, users []inst.User) string {
	if s.Kind != inst.SectionWatch {
		return ""
	}
	entry, user := inst.Current().ResolveEntry(s.Key, users)
	if entry == nil {
		return ""
	}
	u := inst.User{}
	if user != nil {
		u = *user
	}
	block := entry.LibraryBlockFor(u.Name, u.Home)
	if block.Empty() {
		return ""
	}
	return block.Name
}

// decryptTargets pairs each picked section with the vault root to decrypt. A root shared or nested
// with a remaining resource stays encrypted: decrypting it would strip a still-guarded vault, and
// the daemon refuses to start on a need_encryption resource without a policy. A root inside another
// picked root goes with that one.
func decryptTargets(vault deleteVault, prev, next *daemonconfig.Config,
	picked []inst.ConfigSection) ([]deletePick, error) {
	picks := picksOf(picked)
	for i := range picks {
		root, err := sectionRoot(prev, &picks[i].section)
		if err != nil {
			return nil, err
		}
		if root == "" {
			continue
		}
		encrypted, err := vault.IsEncrypted(root)
		if err != nil {
			return nil, fmt.Errorf("checking encryption of %s: %w", root, err)
		}
		if !encrypted {
			continue
		}
		if other := overlappingResource(next, root); other != "" {
			log.Warnf("%s stays encrypted: it shares its vault with %s, which stays guarded", root, other)
			continue
		}
		picks[i].root = root
	}
	return dropNestedRoots(picks), nil
}

// sectionRoot is where section s's vault would be, "" for one that can't have any.
func sectionRoot(prev *daemonconfig.Config, s *inst.ConfigSection) (string, error) {
	if s.Off { // prev doesn't parse it
		switch _, err := os.Lstat(s.Key); {
		case errors.Is(err, os.ErrNotExist):
			return "", nil
		case err != nil:
			return "", err // unknown: dropping its section would let the orphan cleanup delete its policy
		}
		return s.Key, nil
	}
	r := sectionResource(prev, s)
	if r == nil || r.NoVault() {
		return "", nil
	}
	return r.EncryptionRootOrPath(), nil
}

// dropNestedRoots keeps one decryption per vault: a root equal to or inside another pick's root
// goes with that one.
func dropNestedRoots(picks []deletePick) []deletePick {
	for i := range picks {
		for j := range picks {
			if i == j || picks[i].root == "" || picks[j].root == "" {
				continue
			}
			if isStrictlyInside(picks[i].root, picks[j].root) || (picks[i].root == picks[j].root && j < i) {
				picks[i].root = ""
			}
		}
	}
	return picks
}

// overlappingResource names a remaining resource whose files lie in root's vault, or whose own
// vault contains root: decrypting root would strip or re-encrypt a tree that stays guarded.
func overlappingResource(cfg *daemonconfig.Config, root string) string {
	for i := range cfg.Resources {
		r := &cfg.Resources[i]
		if r.Anchored() {
			continue
		}
		other := r.EncryptionRootOrPath()
		if pathWithin(r.Path, root) || pathWithin(other, root) || (r.NeedEncryption && pathWithin(root, other)) {
			return r.Path
		}
	}
	return ""
}

func isStrictlyInside(path, dir string) bool {
	return path != dir && pathWithin(path, dir)
}

// pathWithin reports path == dir or path inside dir.
func pathWithin(path, dir string) bool {
	return path == dir || strings.HasPrefix(path+"/", dir+"/")
}

func confirmDelete(p *deletePlan) (bool, error) {
	removed := make([]string, 0, len(p.picks))
	var decrypted []string
	for _, pk := range p.picks {
		if pk.turnOff {
			continue // offerTurnOff asked
		}
		removed = append(removed, "  "+pk.section.Label())
		if pk.root != "" {
			decrypted = append(decrypted, "  "+pk.root)
		}
	}
	desc := "These sections are removed from daemon.conf; the daemon stops guarding them at its next start:\n" +
		strings.Join(removed, "\n")
	if len(decrypted) > 0 {
		desc += "\n\nThese folders are PERMANENTLY decrypted (their contents become plain files):\n" +
			strings.Join(decrypted, "\n")
	}
	if len(removed) > 0 {
		ok, err := wizard.Confirm(wizard.Question{
			Title:       fmt.Sprintf("Stop protecting %d section(s)?", len(removed)),
			Description: desc,
			Affirmative: "Stop protecting",
			Negative:    "Keep guarding",
		})
		if err != nil || !ok {
			if err == nil {
				log.Info("catalog delete canceled")
			}
			return false, err
		}
	}
	ok, err := inst.ConfirmOverwrite(p.confPath, []byte(p.oldText), []byte(p.render(p.picks)))
	if err == nil && !ok {
		log.Info("catalog delete canceled: daemon.conf unchanged")
	}
	return ok, err
}

// applyCatalogDelete decrypts, then writes daemon.conf without every section it finished. The first
// failed decryption stops the run and keeps that section and the rest: daemon.conf never lists a
// decrypted folder as encrypted, nor drops one still encrypted. A run killed between a decryption
// and the write is resumed by running it again (the folder then only needs removing). Returns the
// written config.
func applyCatalogDelete(vault deleteVault, p *deletePlan) (*daemonconfig.Config, error) {
	if err := p.unchanged(); err != nil {
		return nil, err
	}
	if err := requireLocked(vault, p.picks); err != nil {
		return nil, err
	}
	var done []deletePick
	var decErr error
	for _, pk := range p.picks {
		if pk.root == "" || pk.turnOff {
			done = append(done, pk)
		}
	}
	for _, pk := range p.picks {
		if pk.root == "" || pk.turnOff {
			continue
		}
		if decErr = decryptWithBar(vault, pk.root); decErr != nil {
			break
		}
		done = append(done, pk)
	}
	if len(done) == 0 {
		return nil, decErr
	}
	next, err := p.write(done)
	if err != nil {
		return nil, errors.Join(decErr, err)
	}
	log.Infof("daemon.conf no longer guards %d section(s)", len(done))
	return next, decErr
}

// requireLocked refuses to turn off a vault the crashed run left unlocked: the next start drops the
// guards that run left and relocks only the vaults daemon.conf names, which would leave this one
// readable by anyone.
func requireLocked(vault deleteVault, picks []deletePick) error {
	for _, pk := range picks {
		if !pk.turnOff {
			continue
		}
		locked, err := vault.FullyLocked(pk.root)
		if err != nil {
			return fmt.Errorf("checking that %s is locked: %w", pk.root, err)
		}
		if !locked {
			return fmt.Errorf("%s is still unlocked, and turning its section off would leave it unguarded: first close "+
				"every program using it, then run `sudo app-listener daemon lockdown`, then run this again", pk.root)
		}
	}
	return nil
}

// unchanged refuses a daemon.conf that changed since the plan read it (compare-and-swap).
func (p *deletePlan) unchanged() error {
	cur, err := os.ReadFile(p.confPath)
	if err != nil {
		return fmt.Errorf("re-reading %s: %w", p.confPath, err)
	}
	if !bytes.Equal(cur, []byte(p.oldText)) {
		return fmt.Errorf("%s changed since it was read: run `install catalog delete` again", p.confPath)
	}
	return nil
}

func (p *deletePlan) write(done []deletePick) (*daemonconfig.Config, error) {
	text := p.render(done)
	next, err := validateConfigText(text)
	if err == nil {
		err = p.unchanged()
	}
	if err == nil {
		err = os.WriteFile(p.confPath, []byte(text), 0o600)
	}
	if err != nil {
		return nil, fmt.Errorf("writing %s: %w — a folder already decrypted is still listed: "+
			"run `install catalog delete` again to remove it", p.confPath, err)
	}
	return next, nil
}

func decryptWithBar(vault deleteVault, root string) error {
	log.Infof("decrypting %s ...", root)
	err := wizard.WithBottomBar(func(bar *wizard.BottomBar) error {
		return vault.DecryptWithProgress(root, func(copied, total int64) {
			fraction := 0.0
			if total > 0 {
				fraction = float64(copied) / float64(total)
			}
			bar.Set("Decrypting "+root, fraction)
		})
	})
	if err != nil {
		return fmt.Errorf("decrypting %s: %w — it stays encrypted and in daemon.conf", root, err)
	}
	log.Infof("%s is no longer encrypted", root)
	return nil
}

func logDeleteLeftovers(p *deletePlan) {
	for _, pk := range p.picks {
		if pk.turnOff {
			log.Warnf("%s stays encrypted and locked, its section turned off in daemon.conf: to decrypt it, start the "+
				"daemon, stop it, then run `install catalog delete` again", pk.root)
		}
	}
	for _, root := range p.roots() {
		if _, err := os.Lstat(root + fscrypt.BackupSuffix); err == nil {
			log.Infof("%s%s is a migration backup you no longer need: `install backups delete` removes it",
				root, fscrypt.BackupSuffix)
		}
	}
	log.Info("a removed runtime section stays guarded until the daemon next starts")
}
