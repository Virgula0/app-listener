package daemon

import (
	"fmt"
	"slices"
	"sync"

	log "github.com/sirupsen/logrus"

	"github.com/Virgula0/app-listener/internal/daemonconfig"
	"github.com/Virgula0/app-listener/internal/fscrypt"
	"github.com/Virgula0/app-listener/internal/guard"
	"github.com/Virgula0/app-listener/internal/install"
	"github.com/Virgula0/app-listener/internal/usecase"
)

// reloader reloads the running daemon: re-parse the config, rebuild every guard (re-statting binaries
// so updated ones get new inodes) and hand the batch to the usecase, which swaps without dropping
// protection. Its lock is held for a whole reload or catalog change, so neither mixes with another.
type reloader struct {
	sync.Mutex
	d          usecase.DaemonUseCase
	configPath string
	vault      *fscrypt.Vault
	pin        pinCfg
	control    *controlManager
	trust      *trustManager
	running    *daemonconfig.Config
	// reloaded sees what the daemon runs from now on.
	reloaded func(*install.Catalog, *daemonconfig.Config)
}

// run is the reload SIGHUP, edit-protected config and a login share: the config on disk, with the
// catalog in use. Any failure keeps the previous config running and returns its error.
func (r *reloader) run() (*daemonconfig.Config, error) {
	r.Lock()
	defer r.Unlock()
	cfg, err := r.reload(install.Current())
	if cfg != nil {
		return cfg, nil // a stale trusted set only refuses more, and is logged
	}
	return nil, err
}

// reload runs the config on disk with cat, from then on the process's catalog: what its lines grant
// never meets another version's rules. A nil config: nothing changed. Both a config and an error: the
// guards run the new config, but the trusted set could not follow. Needs the lock. The self guards
// stay attached throughout: the reload only needs free resource slots, which reloadOnce checks
// before building anything.
func (r *reloader) reload(cat *install.Catalog) (*daemonconfig.Config, error) {
	// A reload rebuilds every guard, so end any live edit-protected grant first (its client
	// gets EOF; the tree is read-only again before the swap).
	r.control.endActiveSession("configuration reload")
	// A first password set offline (installs older than the mandatory one) opens the control
	// socket here.
	defer r.control.refresh()

	verdicts := r.trust.vet.generation()
	judged := false
	// Before the new guards hash and admit the config's binaries: a new one could otherwise be started
	// unjudged, or rewritten after its hash was taken.
	liveGen, cfg, err := reloadOnce(r.d, cat, r.configPath, r.vault, r.pin.base, r.trust.vet, func(cfg *daemonconfig.Config) error {
		judged = true
		r.d.ResyncBinaries() // an update's new binary gets its rows as one: judge would take it for a late one
		return r.trust.judge(install.Current().Tightened(cat), r.running, withResourcesOf(r.running, cfg))
	})
	if err != nil {
		r.trust.vet.resume(verdicts)
		if judged {
			r.trust.unjudge(install.Current(), r.running)
		}
		log.Errorf("daemon: reload failed, keeping previous configuration: %v", err)
		return nil, err
	}
	install.Use(cat)
	r.running = cfg
	// Rebuild the daemon-wide trusted set from the new config: a binary added by this reload
	// must gain its library allowlist (#2) and write-protection (#1), or LD_PRELOAD works
	// against it while it holds full access to the secrets.
	trustErr := r.trust.reload(cat, cfg)
	r.d.ResyncBinaries() // binaries in a vault this reload unlocked have their rows only now
	// The usecase's commit already unpinned the old generation's guards; sweep every other
	// generation, keeping the live batch and the self guards' (pin.gen never rotates).
	if _, cleanErr := guard.CleanupStalePins(r.pin.base, map[string]bool{liveGen: true, r.pin.gen: true}); cleanErr != nil {
		log.Warnf("daemon: could not sweep stale guard pins after reload: %v", cleanErr)
	}
	// The reload minted a fresh config-guard generation: record it, or `daemon lockdown`
	// would recover the pre-reload generation whose pins the commit just removed.
	if pinErr := writePinState(pinCfg{base: r.pin.base, gen: liveGen}); pinErr != nil {
		log.Warnf("daemon: could not record pin state after reload (%v) — `daemon lockdown` will not be "+
			"able to widen self-access for a file-vault resource left unlocked by a crash of this run", pinErr)
	}
	r.reloaded(cat, cfg)
	noteReloadedSettings(cfg)
	log.Infof("daemon: configuration reloaded from %s", r.configPath)
	return cfg, trustErr
}

// admitLate gives the running config's binaries that could not be opened when the trusted set was loaded their
// rows, and then has the guards admit them. No reload: nothing else changes, and no edit session ends.
func (r *reloader) admitLate() {
	r.Lock()
	defer r.Unlock()
	r.d.ResyncBinaries() // as in reload
	if err := r.trust.judge(install.Current(), r.running, r.running); err != nil {
		log.Errorf("trust guard: loading the rules of a whitelisted binary that is back: %v: it stays refused", err)
		return
	}
	r.d.ResyncBinaries()
}

// tighten puts in force what prev or next refuses, over the programs of both running and planned,
// while the guards still admit running's only. Needs the lock.
func (r *reloader) tighten(prev, next *install.Catalog, running, planned *daemonconfig.Config) error {
	return r.trust.tighten(prev.Tightened(next), running, withResourcesOf(running, planned), gainedBinaries(running, planned))
}

// withResourcesOf is running with planned's resources added.
func withResourcesOf(running, planned *daemonconfig.Config) *daemonconfig.Config {
	both := *running
	both.Resources = slices.Concat(running.Resources, planned.Resources)
	return &both
}

// restore returns to prev and running after a catalog change that failed: with a reload when the
// guards already run another config. What can't be restored stays tightened. Needs the lock.
func (r *reloader) restore(prev *install.Catalog, running *daemonconfig.Config, committed bool) {
	if committed {
		if cfg, err := r.reload(prev); err == nil {
			return
		} else if cfg == nil {
			log.Errorf("daemon: CRITICAL: the failed catalog update could not be undone (%v): its rules stay in force until "+
				"a reload or restart", err)
		}
		return
	}
	r.trust.untighten(prev, running)
}

// gainedBinaries lists the binaries planned gives a resource, or events there, that running doesn't.
func gainedBinaries(running, planned *daemonconfig.Config) []string {
	had := map[string][]daemonconfig.BinaryRule{}
	for i := range running.Resources {
		res := &running.Resources[i]
		had[res.Path] = slices.Concat(res.Binaries, res.PendingBinaries)
	}
	var out []string
	for i := range planned.Resources {
		res := &planned.Resources[i]
		for _, b := range slices.Concat(res.Binaries, res.PendingBinaries) {
			if !slices.ContainsFunc(had[res.Path], func(o daemonconfig.BinaryRule) bool { return o.Path == b.Path && grantsAll(o, b) }) {
				out = append(out, b.Path)
			}
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// grantsAll reports whether a's events include b's (none listed = every one).
func grantsAll(a, b daemonconfig.BinaryRule) bool {
	if len(a.Events) == 0 || len(b.Events) == 0 {
		return len(a.Events) == 0
	}
	for _, e := range b.Events {
		if !slices.Contains(a.Events, e) {
			return false
		}
	}
	return true
}

// reloadSlotsNeeded is how many resource slots a reload of cfg claims on top of the live ones: one
// per resource plus one ephemeral guard per pending group root (an upper bound).
func reloadSlotsNeeded(cfg *daemonconfig.Config) int {
	n := len(cfg.Resources)
	for i := range cfg.Resources {
		if cfg.Resources[i].PathPending {
			n++
		}
	}
	return n
}

func ensureAnchors(cfg *daemonconfig.Config) error {
	if err := ensurePortAnchors(cfg); err != nil {
		return err
	}
	return ensureSecretAnchors(cfg)
}

// reloadOnce performs one SIGHUP reload: re-parse, unlock any newly added grouped vault under an
// ephemeral guard (only after a manual edit; install restarts the daemon), rebuild the guards under
// a fresh pin generation and hand them to the usecase. On failure the freshly unlocked vaults are
// locked back and the previous config keeps running. Returns the live pin generation.
func reloadOnce(d usecase.DaemonUseCase, cat *install.Catalog, configPath string, vault *fscrypt.Vault,
	pinBase string, vet *binaryVetter, tighten func(*daemonconfig.Config) error) (string, *daemonconfig.Config, error) {
	setConfinedHomes()
	cfg, err := daemonconfig.Load(configPath)
	if err != nil {
		return "", nil, err
	}
	if len(cfg.Resources) == 0 {
		return "", nil, fmt.Errorf("config contains no [watch] sections")
	}
	if rulesErr := refuseUnfitLaunchRules(cat, cfg); rulesErr != nil {
		return "", nil, rulesErr
	}
	if anchorErr := ensureAnchors(cfg); anchorErr != nil {
		return "", nil, anchorErr
	}
	// Old and new guards overlap until the commit, with the self guards still attached: refuse up
	// front rather than detach anything to make room.
	if need, free := reloadSlotsNeeded(cfg), guard.FreeResourceSlots(); need > free {
		return "", nil, fmt.Errorf("reload needs %d guard resource slots but only %d are free (max %d) — "+
			"restart the daemon to apply this configuration", need, free, guard.GuardMaxRes-1)
	}

	pin := pinCfg{base: pinBase, gen: newPinGeneration()}
	guard.ConfigureSharedPinning(guard.SharedPinPrefix(pin.base, pin.gen))

	pending, err := unlockPendingGroupRoots(cfg, vault, pin, vet.left, true)
	if err != nil {
		return "", nil, err
	}
	defer pending.stop()

	if resolveErr := daemonconfig.ResolvePendingPaths(cfg); resolveErr != nil {
		pending.lockRoots(vault)
		return "", nil, resolveErr
	}
	awaitReloadGate()
	// Old and new paths both listed until the commit, before the new guards admit ssh.
	if err := guard.AddAgentSocketPaths(agentSocketPaths(cat, cfg)); err != nil {
		pending.lockRoots(vault)
		return "", nil, err
	}
	// Verdicts judge the new config against the running trust plan: a new line's creator must be an
	// updater of its resource now (binaryVetter.decide).
	vet.begin(cfg)
	if err := tighten(cfg); err != nil {
		pending.lockRoots(vault)
		return "", nil, err
	}
	newGuards, buildErr := buildGuards(cat, cfg.Resources, pin, vet)
	if buildErr != nil {
		pending.lockRoots(vault)
		return "", nil, buildErr
	}
	if reloadErr := d.Reload(cfg.Resources, newGuards); reloadErr != nil {
		pending.lockRoots(vault)
		return "", nil, reloadErr
	}
	vet.left.noteStarted(cfg)
	if err := guard.PruneAgentSocketPaths(agentSocketPaths(cat, cfg)); err != nil {
		log.Warnf("daemon: %v", err)
	}
	// Reload committed: the usecase now owns the new roots (locked on Stop); the deferred
	// pending.stop retires the ephemeral guards.
	return pin.gen, cfg, nil
}
