package daemon

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/pprof"
	"os"
	"os/signal"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	log "github.com/sirupsen/logrus"
	"github.com/spf13/cobra"
	"golang.org/x/sys/unix"

	"github.com/Virgula0/app-listener/cmd/common"
	"github.com/Virgula0/app-listener/cmd/printers"
	"github.com/Virgula0/app-listener/internal/binledger"
	"github.com/Virgula0/app-listener/internal/constants"
	"github.com/Virgula0/app-listener/internal/daemonconfig"
	"github.com/Virgula0/app-listener/internal/fscrypt"
	"github.com/Virgula0/app-listener/internal/guard"
	ebpf "github.com/Virgula0/app-listener/internal/infrastructure"
	"github.com/Virgula0/app-listener/internal/install"
	"github.com/Virgula0/app-listener/internal/logging"
	"github.com/Virgula0/app-listener/internal/repository"
	"github.com/Virgula0/app-listener/internal/tui"
	"github.com/Virgula0/app-listener/internal/usecase"
)

const (
	// etcConfigPath is the system-wide config, preferred over the working-dir template.
	etcConfigPath = "/etc/app-listener/daemon.conf"
	// selfProtectDir holds the daemon's own state (daemon.conf, fscrypt.key); guarded whenever it
	// exists (selfguards.go).
	selfProtectDir   = "/etc/app-listener"
	sampleConfigPath = "daemon-samples/daemon.conf"
	// pidFilePath mirrors ssh-guard's /run/<name>.pid contract.
	pidFile = "/run/app-listener-daemon.pid"
	// bpffsMount: conventional bpffs mountpoint for LSM link pins (a SIGKILL leaves trees enforced
	// until ExecStopPost locks the vaults and the next start retires stale pins).
	bpffsMount = guard.DefaultPinMount
)

// pinCfg: where and under which generation this instance pins LSM links. gen is fresh per start and
// reload so CleanupStalePins can tell a killed predecessor's pins apart.
type pinCfg struct {
	base string
	gen  string
	// handover: the generation a clean stop left guarding the runtime sections ("" = none), retired
	// once this start's guards hold them (guard.Guard.HandOver).
	handover string
}

func (p pinCfg) prefix(resourcePath string) string {
	return guard.PinPrefix(p.base, p.gen, resourcePath) // "" when p.base == "" (pinning unavailable)
}

// newPinGeneration returns a fresh generation tag for one batch of guards.
func newPinGeneration() string {
	return strconv.FormatInt(time.Now().UnixNano(), 36)
}

// daemonSelfBaselineEvents is the root-gated self mask every config/ephemeral guard registers its
// own binary under (guard.WithSelfAllowBinary): enough for directory-based fscrypt (kernel-keyring
// ops) and a file-vault's "already locked" read fast path, never write. Single definition so all
// construction sites and `daemon lockdown` (which widens from exactly this baseline and restores
// it) can't drift.
var daemonSelfBaselineEvents = []ebpf.EventType{ebpf.EventOpen, ebpf.EventRead, ebpf.EventStat}

// groupUnlockSelfEvents is the baseline plus EventMknod, only for the ephemeral guard over a
// grouped encryption root. That guard stays attached through buildGuards, which pre-stages a
// file-vault's recovery sidecar with an O_CREAT|O_EXCL open
// (fscrypt.EnsureRecoverySidecarPlaceholder); creating a dentry is gated by EVENT_MKNOD alone
// (guard_path_mknod). Never use it for a permanent per-resource guard (the baseline is deliberately
// no-write).
var groupUnlockSelfEvents = []ebpf.EventType{ebpf.EventOpen, ebpf.EventRead, ebpf.EventStat, ebpf.EventMknod}

var (
	configFlag   string
	genKeyFlag   bool
	lockdownFlag bool
	checkFlag    bool
	verifierOnly bool
	headless     bool
	blockedOnly  bool
	pprofAddr    string
	// noLogMetadataBlocks drops metadata-only process-gate denials from the log (gatelog.go);
	// enforcement unchanged.
	noLogMetadataBlocks bool
)

var DaemonCmd = &cobra.Command{
	Use:   "daemon",
	Short: "Run the daemon that guards the directories of daemon.conf (fscrypt + eBPF LSM)",
	Long: `Run the daemon: each [watch <dir>] section of the config admits only its listed
binaries, and encrypted directories are unlocked only while their guard is
attached. SIGHUP reloads the config; a broken one keeps the running config.

The config is --config, else /etc/app-listener/daemon.conf, else
daemon-samples/daemon.conf in the working directory. The systemd unit runs it
with --headless (events to the journal).`,
	Example: `  sudo app-listener daemon --headless --blocked-only
  sudo app-listener daemon check
  sudo app-listener daemon lockdown`,
	Args: cobra.NoArgs,
	RunE: runDaemon,
}

var checkCmd = &cobra.Command{
	Use:   "check",
	Short: "Load every guard eBPF program into this kernel's verifier, attaching nothing",
	Long: `Check the BPF-LSM prerequisites and load every guard eBPF program into this
kernel's verifier, then exit 0 (all accepted) or non-zero. Nothing is attached
or changed. The installer runs it on the deployed binary before enabling the
service.`,
	Args: cobra.NoArgs,
	RunE: func(*cobra.Command, []string) error { return runBPFCheck() },
}

var lockdownCmd = &cobra.Command{
	Use:   "lockdown",
	Short: "Lock every encryption root of the config and exit",
	Long: `Lock every encryption root of the config and exit. The systemd unit runs it as
ExecStopPost after every exit (stop, crash, SIGKILL), so a daemon that died
before its own lockdown never leaves a vault unlocked.`,
	Args: cobra.NoArgs,
	Run:  func(*cobra.Command, []string) { runLockdown() },
}

var genkeyCmd = &cobra.Command{
	Use:   "genkey",
	Short: "Generate the fscrypt master key (asks before replacing one)",
	Args:  cobra.NoArgs,
	RunE:  func(*cobra.Command, []string) error { return runGenKey() },
}

func init() {
	common.AddServeFlags(DaemonCmd)
	DaemonCmd.PersistentFlags().StringVar(&configFlag, "config", "",
		"Daemon config file (default: /etc/app-listener/daemon.conf, then daemon-samples/daemon.conf)")
	f := DaemonCmd.Flags()
	f.BoolVar(&headless, "headless", false, "Print events to stderr instead of the TUI (the systemd unit's mode)")
	f.BoolVar(&blockedOnly, "blocked-only", false, "Print only denied events (headless only)")
	f.BoolVar(&noLogMetadataBlocks, "no-log-metadata-blocks", false,
		"Don't log denied metadata-only process inspections (op=PTRACE mode=READ); still denied (headless only)")
	f.StringVar(&pprofAddr, "pprof", "", "Serve net/http/pprof on this loopback address, e.g. 127.0.0.1:6060")

	// The pre-subcommand spellings: a binary of another version runs them (an installed unit's
	// ExecStopPost during `update`, install.sh and check-compatibility.sh against a release, the
	// installer against the installed binary). Never remove them.
	f.BoolVar(&genKeyFlag, "genkey", false, "Alias of the genkey subcommand")
	f.BoolVar(&checkFlag, "check", false, "Alias of the check subcommand")
	f.BoolVar(&lockdownFlag, "lockdown", false, "Alias of the lockdown subcommand (the installed unit's ExecStopPost runs it)")
	f.BoolVar(&verifierOnly, "verifier-only", false, "With --check: alias of check --verifier-only")

	checkCmd.Flags().BoolVar(&verifierOnly, "verifier-only", false,
		"Skip the BPF-LSM activation check (CI hosts with BPF-LSM built in but not enabled); "+
			"a pass then says nothing about enforcement on this host")
	DaemonCmd.AddCommand(checkCmd, lockdownCmd, genkeyCmd)
}

// startPprof serves the Go profiler on loopback only (opt-in --pprof), e.g. `go tool pprof
// http://127.0.0.1:6060/debug/pprof/heap`.
func startPprof(addr string) {
	if addr == "" {
		return
	}
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		log.Errorf("pprof: ignoring --pprof %q: %v", addr, err)
		return
	}
	if ip := net.ParseIP(host); ip == nil || !ip.IsLoopback() {
		log.Errorf("pprof: refusing to expose the profiler on non-loopback address %q", addr)
		return
	}
	// Own mux (not DefaultServeMux) so nothing else is exposed.
	mux := http.NewServeMux()
	mux.HandleFunc("/debug/pprof/", pprof.Index)
	mux.HandleFunc("/debug/pprof/cmdline", pprof.Cmdline)
	mux.HandleFunc("/debug/pprof/profile", pprof.Profile)
	mux.HandleFunc("/debug/pprof/symbol", pprof.Symbol)
	mux.HandleFunc("/debug/pprof/trace", pprof.Trace)
	go func() {
		srv := &http.Server{Addr: addr, Handler: mux, ReadHeaderTimeout: 5 * time.Second}
		log.Warnf("pprof: profiler on http://%s/debug/pprof/ — diagnostic only, do not leave enabled", addr)
		if err := srv.ListenAndServe(); err != nil {
			log.Errorf("pprof: %v", err)
		}
	}()
}

// catchLifecycleSignals registers termination and reload signals BEFORE the first fscrypt
// unlock/guard construction:
//   - SIGTERM/SIGINT: otherwise a signal during startup kills the process with no deferred Stop,
//     leaving unlocked vault keys provisioned until ExecStopPost (guards are pinned, so trees stay
//     enforced).
//   - SIGHUP: a reload (`edit-protected config`, `install catalog refresh`) can arrive
//     seconds after start; SIGHUP's default is to terminate, so it would kill the daemon
//     mid-startup.
//
// Both channels are buffered: an early signal is queued, and runDaemonUI drains hup once startup
// completes. Registered for the process lifetime; the caller defers the returned stop.
func catchLifecycleSignals() (termSig, hup chan os.Signal, stop func()) {
	termSig = make(chan os.Signal, 1)
	signal.Notify(termSig, syscall.SIGINT, syscall.SIGTERM)
	hup = make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	return termSig, hup, func() {
		signal.Stop(termSig)
		signal.Stop(hup)
	}
}

// runOneShotMode runs the --genkey, --check and --lockdown spellings of the subcommands.
func runOneShotMode() (bool, error) {
	switch {
	case genKeyFlag:
		return true, runGenKey()
	case verifierOnly && !checkFlag:
		return true, errors.New("--verifier-only needs --check")
	case checkFlag:
		return true, runBPFCheck()
	case lockdownFlag:
		runLockdown()
		return true, nil
	}
	return false, nil
}

// runDaemon makes the process non-dumpable before any secret is loaded (--genkey and --lockdown
// included): a core of it would hold the fscrypt key and the password hash.
func runDaemon(cmd *cobra.Command, _ []string) error {
	if err := unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0); err != nil {
		return fmt.Errorf("making the daemon non-dumpable: %w", err)
	}
	return runDaemonUndumpable(cmd)
}

func runDaemonUndumpable(cmd *cobra.Command) error {
	serve, err := common.ParseServeFlags(cmd)
	if err != nil {
		return err
	}
	if handled, modeErr := runOneShotMode(); handled {
		return modeErr
	}
	configPath, cat, cfg, pin, err := prepareDaemonStart()
	if err != nil {
		return err
	}

	vault := fscrypt.New()

	termSig, hup, stopSignals := catchLifecycleSignals()
	defer stopSignals()

	// Always-on guards over the daemon's own state (/etc/app-listener, fscrypt.key,
	// binaries.db), attached synchronously HERE, before the config guards touch bpffs: otherwise
	// a killed predecessor's self-guard pins (swept by CleanupStalePins, same pin.base) would leave
	// a window with no replacements. pinstate.go's ensurePinStateFilePlaceholder keeps
	// writePinState working under the live RO self-guard. They stay attached across every reload.
	// Nothing is unlocked yet, so refusing here leaves every vault and fscrypt.key's secret locked.
	sg, err := startSelfGuards(pin)
	if err != nil {
		return err
	}
	defer sg.detach()

	// Attached before anything is unlocked; startTrustGuard explains why the daemon can't run
	// without it. Deferred first, so it stops last: d.Stop re-locks the vaults while it still runs.
	cat, trust, err := startTrustGuardFallingBack(cat, cfg)
	if err != nil {
		return err
	}
	defer trust.stop()

	d, err := startGuardedDaemonAbortable(termSig, cat, cfg, vault, pin, trust.vet)
	if err != nil {
		return err
	}
	if d == nil {
		// Termination signal aborted startup; vaults were locked under the secure lockdown. Nothing
		// to unwind.
		return nil
	}
	defer d.Stop()

	// Returning here runs d.Stop, which re-locks what was just unlocked.
	if err := trust.afterUnlock(cat, cfg, d.ResyncBinaries); err != nil {
		return err
	}

	events := mergeDaemonEvents(d.Events(), sg.Events())

	recordPinState(pin)

	login := markReadyWithLogin(d, cfg)

	if err := writePidFile(); err != nil {
		return err
	}
	defer os.Remove(pidFile)

	// edit-protected control socket (only with a password configured). Best-effort: a bind failure
	// disables live editing and forensics, never the daemon. Its close seals an open forensics
	// segment before d.Stop, while every guard still enforces.
	control := startControlManager(d, sg)
	defer control.close()

	reload, stopRefresh := startCatalogRefresh(d, configPath, cat, cfg, vault, pin, control, trust, login)
	defer stopRefresh()
	uiErr := runDaemonUI(events, cfg, reload, termSig, hup, serve)
	// Down, the user could plant a listener or symlink in a runtime section that the next start
	// would guard as found: the stop keeps them guarded until that start's guards hold them.
	d.HandOverOnStop()
	return uiErr
}

// recordPinState records this run's config-guard pin generation for `daemon lockdown`
// (pinstate.go). Best-effort.
func recordPinState(pin pinCfg) {
	if err := writePinState(pin); err != nil {
		log.Warnf("daemon: could not record pin state (%v) — `daemon lockdown` will not be able to widen "+
			"self-access for a file-vault resource left unlocked by a crash of this run", err)
	}
}

// startCatalogRefresh starts the in-daemon catalog refresh (catalogrefresh.go) and the app
// maintainers (maintain.go) on the reload the SIGHUP handler uses, and returns that handler.
func startCatalogRefresh(d usecase.DaemonUseCase, configPath string, cat *install.Catalog, cfg *daemonconfig.Config,
	vault *fscrypt.Vault, pin pinCfg, control *controlManager, trust *trustManager, login *loginServer) (reload, stop func()) {
	keeper := startMaintainers(d, trust, cat, cfg)
	services := &serviceSync{}
	services.setConfig(cat, cfg)
	var refresher *catalogRefresher
	rl := &reloader{d: d, configPath: configPath, vault: vault, pin: pin, control: control, trust: trust, running: cfg,
		reloaded: func(cat *install.Catalog, next *daemonconfig.Config) {
			if refresher != nil {
				refresher.setConfig(cat, next)
			}
			keeper.setConfig(cat, next)
			services.setConfig(cat, next)
			login.setConfig(next)
		}}
	if login != nil {
		login.setReload(rl.run)
	}
	control.setConfigEditor(&configEditor{path: configPath, reload: rl.run})
	stopLate := trust.setLate(rl.admitLate)
	resync := func() {
		d.ResyncBinaries()
		trust.resyncInspectors()
	}
	refresher, err := newCatalogRefresher(configPath, cat, cfg, rl, trust.vet.ledger, resync, control.sessionActive)
	if err != nil {
		log.Errorf("daemon: %v — new app versions wait for a reload", err)
		return func() { _, _ = rl.run() }, func() {
			stopLate()
			login.close()
			keeper.close()
		}
	}
	refresher.start()
	go newCatalogChecker(refresher, trust.vet.ledger).run()
	// A refresh judges a new version by its freed creator's updater row: the prune keeps it meanwhile.
	guard.SetSupersedeHold(refresher.refreshes.pending)
	reload = func() {
		_, _ = rl.run()
		// `update catalog` asks with a SIGHUP too.
		go refresher.applyWaiting()
	}
	return reload, func() {
		login.close()
		stopLate()
		guard.SetSupersedeHold(nil)
		refresher.stop()
		keeper.close()
	}
}

// runDaemonUI dispatches to the presentation chosen by flags: headless stderr, browser-mirrored
// TUI, or local TUI. hup is already registered (runDaemon), so a reload requested during startup is
// queued, never lost.
func runDaemonUI(events <-chan usecase.DaemonEvent, cfg *daemonconfig.Config, reload func(), termSig, hup <-chan os.Signal, serve common.ServeConfig) error {
	if headless {
		runHeadless(events, reload, termSig, hup)
		return nil
	}
	if serve.Enabled {
		// tui.Serve handles SIGINT/SIGTERM itself; leaving termSig registered is harmless
		// (tui.Serve drives teardown, then runDaemon's deferred d.Stop runs) and avoids an
		// unhandled window. Its reload is web-triggered only (tui.ServeOptions.Reload) and doesn't
		// consume hup.
		return runServedTUI(events, cfg, reload, serve)
	}
	return runTUI(events, cfg, reload, termSig, hup)
}

// startGuardedDaemonAbortable runs startup honoring a termination signal. Startup's blocking
// syscalls (fscrypt unlock, BPF attach) can't be interrupted, so on a signal it reaches the next
// consistent point, then runs the secure lockdown (Stop keeps guards attached until every vault is
// keyless). Returns (nil, nil) if aborted.
func startGuardedDaemonAbortable(termSig <-chan os.Signal, cat *install.Catalog, cfg *daemonconfig.Config, vault *fscrypt.Vault, pin pinCfg,
	vet *binaryVetter) (usecase.DaemonUseCase, error) {
	return awaitStartupOrSignal(termSig, func() (usecase.DaemonUseCase, error) {
		return startGuardedDaemon(cat, cfg, vault, pin, vet)
	})
}

// awaitStartupOrSignal races start (in a goroutine) against a termination signal; on a signal it
// waits for a consistent point, runs the secure lockdown on what start produced, and returns (nil,
// nil) = aborted.
func awaitStartupOrSignal(termSig <-chan os.Signal, start func() (usecase.DaemonUseCase, error)) (usecase.DaemonUseCase, error) {
	type result struct {
		d   usecase.DaemonUseCase
		err error
	}
	done := make(chan result, 1)
	go func() {
		d, err := start()
		done <- result{d, err}
	}()

	select {
	case r := <-done:
		return r.d, r.err
	case <-termSig:
		log.Warn("daemon: termination signal during startup — finishing the in-flight unlock/attach, then locking every vault back")
		r := <-done
		if r.d != nil {
			r.d.Stop() // secure lockdown: guards stay attached until keyless
		} else if r.err != nil {
			log.Infof("daemon: startup had already failed and cleaned up after itself: %v", r.err)
		}
		return nil, nil
	}
}

// prepareDaemonStart runs the pre-startup checks common to every run mode: logging, eBPF/BPF-LSM
// availability, config load, bpffs preflight. Returns the config plus pin location/generation.
func prepareDaemonStart() (configPath string, cat *install.Catalog, cfg *daemonconfig.Config, pin pinCfg, err error) {
	startPprof(pprofAddr)
	printers.PrintLogo()
	configureDaemonLogging()

	if ebpfErr := common.CheckEBPF(); ebpfErr != nil {
		return "", nil, nil, pinCfg{}, ebpfErr
	}
	// Enforcement uses BPF LSM hooks: refuse to start without an active bpf LSM.
	if lsmErr := common.CheckBPFLSM(); lsmErr != nil {
		return "", nil, nil, pinCfg{}, lsmErr
	}

	// ResolvePinBase mounts bpffs if missing and returns "" (CRITICAL log) when pinning is
	// unsupported; the daemon still runs, without SIGKILL survival.
	base := guard.ResolvePinBase(bpffsMount)
	if base == "" {
		log.Error("daemon: CRITICAL: LSM link pinning is UNAVAILABLE on this host — the guards enforce " +
			"while the daemon runs but will NOT survive a SIGKILL. Fix bpffs to restore the kill-safety guarantee.")
	}
	if admitErr := admitUnderLeftGuards(base); admitErr != nil {
		log.Warnf("daemon: this binary is not admitted under the guards of the last run: %v", admitErr)
	}

	configPath, cat, cfg, err = loadDaemonConfig()
	if err != nil {
		return "", nil, nil, pinCfg{}, err
	}
	log.Infof("daemon starting — config: %s, resources: %d", configPath, len(cfg.Resources))

	pin = pinCfg{base: base, gen: newPinGeneration()}
	// The LSM programs attach once for every resource, so their pins belong to the generation
	// rather than to any one resource. Must be set before the first guard is built.
	guard.ConfigureSharedPinning(guard.SharedPinPrefix(pin.base, pin.gen))
	return configPath, cat, cfg, pin, nil
}

// ownerExitWait covers the kernel freeing a daemon killed a moment ago.
const ownerExitWait = 3 * time.Second

// admitUnderLeftGuards lets this binary, an update's new inode, take over from what a killed daemon, or a stop that
// failed, left guarded: the ledger is sealed to it, and a section the parser can't stat is skipped, and stays
// unguarded. Only once no daemon owns those guards: a copy admitted beside one could be overwritten with any code.
func admitUnderLeftGuards(base string) error {
	left, err := guard.FindLeftGuards(base)
	if err != nil {
		return err
	}
	if known, err := left.Knows(); known || err != nil {
		return err
	}
	if err := ownerGone(left); err != nil {
		return err
	}
	return left.AdmitSelf(daemonSelfBaselineEvents, selfGuardNames())
}

// ownerGone: an open ledger proves it too, as a daemon that runs or was killed seals it. It is all that tells of
// guards a version without the kernel's record left.
func ownerGone(left *guard.LeftGuards) error {
	l, ledgerErr := binledger.Open(binledger.DefaultPath)
	if ledgerErr == nil {
		return l.Close()
	}
	err := left.OwnerGone(ownerExitWait)
	if errors.Is(err, guard.ErrOwnerUnknown) {
		return fmt.Errorf("%w: reboot, or start the version that was killed (%w)", err, ledgerErr)
	}
	return err
}

// Plain log lines (no ANSI colors) for journald.
func configureDaemonLogging() {
	log.SetFormatter(&log.TextFormatter{
		FullTimestamp:          true,
		TimestampFormat:        "2006-01-02 15:04:05",
		DisableLevelTruncation: true,
		PadLevelText:           true,
	})
	log.SetOutput(os.Stderr)
}

// setConfinedHomes points ebpf.OpenConfined at every user home before whitelist paths are resolved;
// with no user list it confines every symlinked directory (fail closed).
func setConfinedHomes() {
	users, err := install.ListUsers()
	if err != nil {
		log.Errorf("daemon: listing users (%v) — every symlinked directory in a whitelisted path must "+
			"stay inside its parent until a reload succeeds", err)
		ebpf.SetUserHomes([]string{"/"})
		return
	}
	homes := make([]string, 0, len(users))
	for _, u := range users {
		homes = append(homes, u.Home)
	}
	ebpf.SetUserHomes(homes)
}

// loadDaemonConfig resolves, loads and sanity-checks the config, and picks the catalog to run it with
// (the process's from here on). Failures are permanent
// (constants.ErrCriticalStartup), not worth a systemd restart.
func loadDaemonConfig() (string, *install.Catalog, *daemonconfig.Config, error) {
	configPath, err := resolveConfigPath()
	if err != nil {
		return "", nil, nil, fmt.Errorf("%w: %w", constants.ErrCriticalStartup, err)
	}
	setConfinedHomes()
	cfg, err := daemonconfig.Load(configPath)
	if err != nil {
		return "", nil, nil, fmt.Errorf("%w: loading config %s: %w", constants.ErrCriticalStartup, configPath, err)
	}
	if len(cfg.Resources) == 0 {
		return "", nil, nil, fmt.Errorf("%w: config %s contains no [watch] sections", constants.ErrCriticalStartup, configPath)
	}
	cat := startCatalog(cfg)
	install.Use(cat)
	if rulesErr := refuseUnfitLaunchRules(cat, cfg); rulesErr != nil {
		return "", nil, nil, fmt.Errorf("%w: config %s: %w", constants.ErrCriticalStartup, configPath, rulesErr)
	}
	err = ensurePortAnchors(cfg)
	if err == nil {
		err = ensureSecretAnchors(cfg)
	}
	if err != nil {
		return "", nil, nil, fmt.Errorf("%w: config %s: %w", constants.ErrCriticalStartup, configPath, err)
	}
	// Before the first guard loads the engine: the map is sized once per process.
	if _, err := guard.ConfigureInodeCapacity(cfg.MaxInodes); err != nil {
		return "", nil, nil, fmt.Errorf("%w: config %s: %w", constants.ErrCriticalStartup, configPath, err)
	}
	if err := guard.AddAgentSocketPaths(agentSocketPaths(cat, cfg)); err != nil {
		return "", nil, nil, fmt.Errorf("%w: config %s: %w", constants.ErrCriticalStartup, configPath, err)
	}
	return configPath, cat, cfg, nil
}

// noteReloadedSettings warns that a changed max_inodes waits for a restart (a loaded map can't be
// resized) and re-checks guard_inodes occupancy after the reload's populate.
func noteReloadedSettings(cfg *daemonconfig.Config) {
	if applied, err := guard.ConfigureInodeCapacity(cfg.MaxInodes); err != nil || !applied {
		log.Warnf("daemon: max_inodes %d takes effect at the next restart (guard_inodes can't be resized live)",
			cfg.MaxInodes)
	}
	guard.WarnInodeOccupancy()
}

// startGuardedDaemon brings the engine up in fail-closed order: unlock locked grouped vaults under
// ephemeral guards, re-validate the now-visible sub-paths, build the real guards, then start the
// usecase (attach -> unlock -> populate). Ephemeral guards retire once the real ones are attached
// and populated. Every error path locks freshly unlocked vaults back first.
func startGuardedDaemon(cat *install.Catalog, cfg *daemonconfig.Config, vault *fscrypt.Vault, pin pinCfg, vet *binaryVetter) (usecase.DaemonUseCase, error) {
	stripTempJournal("daemon", pin.base)
	if err := retireLastRun(cfg, vault, &pin, vet.left); err != nil {
		return nil, err
	}
	awaitStartGate()

	pending, err := unlockPendingGroupRoots(cfg, vault, pin, vet.left, false)
	if err != nil {
		return nil, err
	}
	defer pending.stop()

	if resolveErr := daemonconfig.ResolvePendingPaths(cfg); resolveErr != nil {
		pending.lockRoots(vault)
		return nil, resolveErr
	}

	guards, buildErr := buildGuards(cat, cfg.Resources, pin, vet)
	if buildErr != nil {
		pending.lockRoots(vault)
		return nil, buildErr
	}

	d, ucErr := usecase.NewDaemonUseCase(cfg.Resources, vault, guards,
		usecase.WithLockdownReporter(newLockdownReporter()), usecase.WithVaultHoldRelease(guard.ReleaseUnixRolesWithin),
		usecase.WithEventTaps(daemonTaps), usecase.WithBeforeDetach(vet.left.beforeDetach))
	awaitUnlockGate()
	if ucErr != nil {
		for _, g := range guards {
			g.Stop()
		}
		pending.lockRoots(vault)
		return nil, ucErr
	}

	if startErr := d.Start(); startErr != nil {
		// d.Stop locks back every root it unlocked (pending ones included); the ephemeral guards
		// stay attached through that, then deferred pending.stop retires them.
		d.Stop()
		return nil, startErr
	}
	// Real guards attached and populated: the ephemeral guards and the handover are done.
	pending.stop()
	vet.left.noteStarted(cfg)
	go vet.left.run()
	if pin.handover != "" {
		if err := guard.RetireHandover(pin.base); err != nil {
			log.Warnf("daemon: could not retire the stopped run's runtime-section pins: %v", err)
		}
	}
	return d, nil
}

// retireLastRun locks and lists what the last run left unlocked or unlisted, then retires its guards, for good only
// once that is done: the error keeps them.
func retireLastRun(cfg *daemonconfig.Config, vault *fscrypt.Vault, pin *pinCfg, left *leftStore) error {
	stale := guard.HasStalePins(pin.base, map[string]bool{pin.gen: true})
	if err := left.attach(vault); err != nil {
		if stale {
			return keepStaleGuards(err)
		}
		log.Warnf("daemon: %v", err)
	}
	relockStaleVaults(left.allRoots(cfg), vault, pin.base)

	// Retire pins a killed predecessor left. relockStaleVaults (and ExecStopPost `daemon lockdown`)
	// already locked any vault they were the last guard for, so removing them exposes only
	// encrypted data. Must precede this run's fscrypt use: a stale guard pinned by an OLDER binary
	// would deny this process's unlock/lock ioctls. A handover guards only runtime sections, which
	// this binary was admitted to read: it stays until this start's guards hold them.
	pin.handover = takeHandover(cfg, pin.base)
	keep := map[string]bool{pin.gen: true}
	if pin.handover != "" {
		keep[pin.handover] = true
	}
	if guard.HasStalePins(pin.base, keep) {
		if err := left.listAfterCrash(cfg); err != nil {
			return keepStaleGuards(err)
		}
	}
	if _, cleanErr := guard.CleanupStalePins(pin.base, keep); cleanErr != nil {
		log.Warnf("daemon: could not sweep stale guard pins: %v", cleanErr)
	}
	return nil
}

// keepStaleGuards refuses a start before it retires the guards a killed run, or a stop that failed, left in force:
// they are all that protects what was taken out of a vault.
func keepStaleGuards(err error) error {
	return fmt.Errorf("%w: the last run's guards stay in force until its vaults are locked and listed: %w", constants.ErrCriticalStartup, err)
}

// pendingGroupUnlock tracks the ephemeral guards and freshly unlocked roots from
// unlockPendingGroupRoots, so error paths can lock vaults back while those guards still protect
// them, and every path can retire them once the real guards take over.
type pendingGroupUnlock struct {
	guards []*guard.Guard
	roots  []string
	// drained closes to retire the drainEphemeral readers.
	drained chan struct{}
}

// stop retires the ephemeral guards. Idempotent (guard.Stop is).
func (p *pendingGroupUnlock) stop() {
	for _, g := range p.guards {
		g.Stop()
	}
	p.guards = nil
	if p.drained != nil {
		close(p.drained)
		p.drained = nil
	}
}

// drainEphemeral consumes an ephemeral guard's events: the shared reader routes them to it, and
// with no consumer the channel fills on the daemon's own startup walk and every later event, a
// denial included, is dropped. Self-allowed events are noise; denials are logged.
func drainEphemeral(root string, g *guard.Guard, done <-chan struct{}) {
	for {
		select {
		case ev := <-g.Events():
			de := usecase.DaemonEvent{Resource: root, Event: ev}
			if !ev.Blocked || (noLogMetadataBlocks && foldable(&de)) {
				continue
			}
			log.Warnf("daemon: ephemeral guard %s DENIED op=%s comm=%s pid=%d uid=%d path=%s",
				logging.SanitizeText(root), ev.Op(), logging.SanitizeText(ev.Comm), ev.PID, ev.UID,
				logging.SanitizeText(ev.Path))
		case <-done:
			return
		}
	}
}

// lockRoots force-flushes every root this unlock provisioned; the ephemeral guards stay attached
// until stop(), so the tree is never unlocked and unguarded even if a lock-back fails.
func (p *pendingGroupUnlock) lockRoots(vault *fscrypt.Vault) {
	for _, root := range p.roots {
		if err := vault.Lock(root, true); err != nil && !errors.Is(err, repository.ErrKeyMissing) {
			log.Errorf("daemon: could not lock %s back after an aborted startup/reload "+
				"(ephemeral guard stays attached until it is retired): %v", root, err)
		}
	}
	p.roots = nil
}

// newEphemeralGuard guards root alone until its sections' guards exist.
func newEphemeralGuard(root string, self ebpf.BinaryEntry, pin pinCfg, left *leftStore) (*guard.Guard, error) {
	files, err := left.at(root, true) // the vault unlocks before those guards restore their own
	if err != nil {
		return nil, err
	}
	held, err := left.vaultFiles(root)
	if err != nil {
		return nil, err
	}
	return guard.NewGuard(root, guard.ModeWhitelist, nil, true, 0,
		// groupUnlockSelfEvents, not the baseline: buildGuards runs while this guard is
		// attached and must pre-create file-vault recovery sidecars.
		guard.WithSelfAllowBinary(self, groupUnlockSelfEvents),
		guard.WithLeftBehind(files, false),
		guard.WithVaultFiles(held),
		// Pin the ephemeral guard too: a SIGKILL during the unlock window must still leave the
		// root enforced.
		guard.WithPinning(pin.prefix(guard.EphemeralPinPath(root))))
}

// lockedGroupRoots lists the vaults whose sections' paths can't be reached yet. Not only the pending ones: a
// vault a killed run left unlocked let them resolve before relockStaleVaults locked it.
func lockedGroupRoots(cfg *daemonconfig.Config, isProvisioned func(root string) (bool, error)) []string {
	seen := make(map[string]bool)
	var roots []string
	for i := range cfg.Resources {
		r := &cfg.Resources[i]
		root := r.EncryptionRootOrPath()
		if seen[root] || !r.PathPending && (!r.NeedEncryption || root == r.Path) {
			continue
		}
		if !r.PathPending {
			if provisioned, err := isProvisioned(root); err != nil || provisioned {
				continue // an error stops the start later: verifyEncryptionStates, or the guard's own root
			}
		}
		seen[root] = true
		roots = append(roots, root)
	}
	return roots
}

// unlockPendingGroupRoots unlocks the vault of every PathPending grouped resource so buildGuards
// can resolve real sub-path inodes. Each root is unlocked UNDER an ephemeral recursive self-only
// guard attached first (denies every reader but the root daemon; same discipline as the running
// daemon and `install catalog refresh`). Returns an empty tracker when nothing is pending. reloading:
// a root already unlocked belongs to the running config and is never recorded for lock-back.
func unlockPendingGroupRoots(cfg *daemonconfig.Config, vault *fscrypt.Vault, pin pinCfg, left *leftStore, reloading bool) (*pendingGroupUnlock, error) {
	roots := lockedGroupRoots(cfg, vault.IsProvisioned)
	p := &pendingGroupUnlock{}
	if len(roots) == 0 {
		return p, nil
	}
	p.drained = make(chan struct{})

	self, err := ebpf.ComputeBinaryEntry("/proc/self/exe")
	if err != nil {
		return nil, fmt.Errorf("resolving daemon executable for the pending-vault guard: %w", err)
	}

	for _, root := range roots {
		g, guardErr := newEphemeralGuard(root, self, pin, left)
		if guardErr != nil {
			p.lockRoots(vault)
			p.stop()
			return nil, fmt.Errorf("attaching ephemeral guard for locked vault %s: %w (vault left locked)", root, guardErr)
		}
		p.guards = append(p.guards, g)
		go drainEphemeral(root, g, p.drained)
		// An aborted reload's lockRoots would pull the live vault's key out from under its open
		// files (left incompletely removed: new inodes undecryptable).
		if reloading {
			provisioned, provErr := vault.IsProvisioned(root)
			if provErr != nil {
				p.lockRoots(vault)
				p.stop()
				return nil, fmt.Errorf("checking lock state of vault %s for grouped watch paths: %w", root, provErr)
			}
			if provisioned {
				continue
			}
		}
		if unlockErr := unlockClaimed(cfg, vault, g, root, left); unlockErr != nil {
			p.lockRoots(vault)
			p.stop()
			return nil, fmt.Errorf("unlocking vault %s for grouped watch paths: %w (vault left locked)", root, unlockErr)
		}
		p.roots = append(p.roots, root)
		log.Infof("daemon: unlocked encryption root %s for grouped watch paths (under an ephemeral guard)", root)
	}
	return p, nil
}

// unlockClaimed hands what was taken out of the vault to one of its sections, whose guard outlives g and is
// built after the unlock: saved first, or the vault stays locked.
func unlockClaimed(cfg *daemonconfig.Config, vault *fscrypt.Vault, g *guard.Guard, root string, left *leftStore) error {
	if err := g.ClaimLockedTree(); err != nil {
		return err
	}
	if taken := g.TakenOut(); len(taken) > 0 {
		section, err := takenOutSection(cfg, root)
		if err != nil {
			return err
		}
		if err := left.ledger.AddLeftBehind(section, taken); err != nil {
			return fmt.Errorf("saving the files taken out of it: %w", err)
		}
	}
	return vault.UnlockHeld(root, g.HoldsRoot)
}

// takenOutSection is the section of the vault at root to guard its missing files: one anyone may read (lib_dir,
// [readable]) would give them away, and a scope's helper is no program of the vault's.
func takenOutSection(cfg *daemonconfig.Config, root string) (string, error) {
	for i := range cfg.Resources {
		r := &cfg.Resources[i]
		if r.EncryptionRootOrPath() == root && !r.ReadOnly && !r.Readable && !r.Scope {
			return r.Path, nil
		}
	}
	return "", fmt.Errorf("no section of the vault %s can guard the files taken out of it", root)
}

// runLockdown force-locks every encryption root in the resolved config and exits: the systemd
// ExecStopPost safety net (runs after EVERY exit: stop, crash, SIGKILL, timeout), so a daemon that
// died early still ends with keyless vaults. Best-effort per root (an open file makes a force flush
// fail); failures are logged CRITICAL and it still exits 0 so it never blocks the unit.
//
// A directory root's lock is a pure keyring op needing no self-access. A file-vault root rewrites
// its own bytes in place: if already locked that needs only a read (every self binary has it), but
// if the daemon died while unlocked, re-sealing needs the write access guard.WithSelfVaultAccess
// grants a live daemon, and this process has no live *guard.Guard. recoverPinState +
// lockRootRecovering close that gap by widening the crashed daemon's own PINNED guard (pinstate.go,
// guard.pinSelfMaps, guard.WithPinnedSelfVaultAccess).
func runLockdown() {
	configureDaemonLogging()
	pinBase := guard.ResolvePinBase(bpffsMount)
	if err := admitUnderLeftGuards(pinBase); err != nil { // the binary may have been updated under the daemon
		log.Warnf("lockdown: this binary is not admitted under the guards of the last run: %v", err)
	}
	stripTempJournal("lockdown", pinBase)

	configPath, err := resolveConfigPath()
	if err != nil {
		log.Errorf("lockdown: %v — nothing to lock", err)
		return
	}
	cfg, err := daemonconfig.Load(configPath)
	if err != nil {
		log.Errorf("lockdown: cannot parse %s (%v) — lock the watched directories manually: fscrypt lock <dir>", configPath, err)
		return
	}

	rec := recoverPinState("lockdown")

	vault := fscrypt.New()
	locked, stillUnlocked := 0, 0
	for _, root := range lockdownRoots(cfg, vault) {
		if lockRootRecovering(vault, root, pinBase, rec) {
			locked++
		} else {
			stillUnlocked++
		}
	}
	log.Infof("lockdown: %d encryption root(s) locked, %d still unlocked", locked, stillUnlocked)
}

// lockdownRoots are cfg's vaults and those the last run unlocked, which vault then finds wherever they were moved.
func lockdownRoots(cfg *daemonconfig.Config, vault *fscrypt.Vault) []string {
	l, err := binledger.Open(binledger.DefaultPath)
	if err != nil {
		log.Errorf("lockdown: opening the binary ledger: %v — locking the vaults by their paths only", err)
		return vaultRoots(cfg)
	}
	defer l.Close()
	s := &leftStore{}
	if s.dirs, err = recallVaults(l, vault); err != nil {
		log.Errorf("lockdown: CRITICAL: %v", err)
	}
	return s.allRoots(cfg)
}

// lockOneRoot force-flushes root's fscrypt key, retrying briefly on EBUSY. Reports whether the
// vault ended up keyless.
func lockOneRoot(vault *fscrypt.Vault, root string) bool {
	const attempts = 50
	for range attempts {
		err := vault.Lock(root, true)
		if err == nil || errors.Is(err, repository.ErrKeyMissing) {
			log.Infof("lockdown: %s is locked", root)
			return true
		}
		if errors.Is(err, repository.ErrNotEncrypted) {
			log.Errorf("lockdown: CRITICAL: %s is not encrypted and daemon.conf needs to be re-checked — need_encryption no longer matches this resource's actual on-disk state (was it decrypted, restored from a backup, or otherwise modified outside the daemon?): %v", root, err)
			return false
		}
		if !errors.Is(err, repository.ErrKeyBusy) {
			log.Errorf("lockdown: CRITICAL: could not lock %s: %v", root, err)
			return false
		}
		time.Sleep(100 * time.Millisecond)
	}
	log.Errorf("lockdown: CRITICAL: %s is STILL unlocked after %d attempts — a process holds files open in it "+
		"(lsof +D %q); its plaintext stays exposed until that process exits and the vault locks", root, attempts, root)
	return false
}

// lockRootRecovering is lockOneRoot, first widening this process's self-access under root's pinned
// guard when root is a file-vault and rec names a usable recovered generation (rec.Gen == "" =
// nothing safe to act on: no record, or its PID looks alive). Directories and already-locked file
// roots need no widening (checked first: a graceful shutdown already locked and unpinned it, so the
// pinned map is usually gone and widening would only warn confusingly). A widen that runs and fails
// structurally (pin missing/foreign/not GUARD_ALLOW_ROOT) falls back to the plain attempt.
func lockRootRecovering(vault *fscrypt.Vault, root, pinBase string, rec pinStateRecord) bool {
	if _, isFile := vault.FilePath(root); rec.Gen == "" || !isFile {
		return lockOneRoot(vault, root)
	}
	if open, err := vault.Unlocked(root); err == nil && !open {
		return lockOneRoot(vault, root)
	}

	var ok bool
	pinPrefix := guard.PinPrefix(pinBase, rec.Gen, root) // a file vault is never grouped: its root is the resource
	sharedPrefix := guard.SharedPinPrefix(pinBase, rec.Gen)
	if widenErr := guard.WithPinnedSelfVaultAccess(pinPrefix, sharedPrefix, func() error {
		ok = lockOneRoot(vault, root)
		return nil
	}); widenErr != nil {
		log.Warnf("lockdown: could not widen self-access for %s (%v) — attempting a plain lock anyway "+
			"(succeeds if it was already locked)", root, widenErr)
		return lockOneRoot(vault, root)
	}
	return ok
}

// relockStaleVaults runs before the daemon unlocks anything: a root already provisioned means the
// PREVIOUS daemon exited without locking it (SIGKILL, OOM, power loss). Its pinned guards may still
// enforce but the key is stale, so lock it back before re-provisioning. Best-effort and loud, never
// fatal (aborting would leave it unlocked longer). ExecStopPost `daemon lockdown` usually did this
// already; this covers the lockdown being killed mid-widen or never run, via the same
// recoverPinState/lockRootRecovering path.
func relockStaleVaults(roots []string, vault *fscrypt.Vault, pinBase string) {
	rec := recoverPinState("daemon")
	for _, root := range roots {
		provisioned, err := vault.Unlocked(root)
		if err != nil {
			log.Warnf("daemon: could not check the startup lock state of %s: %v", root, err)
			continue
		}
		if !provisioned {
			continue
		}
		log.Warnf("daemon: SECURITY: %s was already unlocked at startup — the previous daemon did not lock it back "+
			"(killed mid-run or mid-startup?). Locking it now before re-provisioning it under this run's guards.", root)
		lockRootRecovering(vault, root, pinBase, rec)
	}
}

// runBPFCheck is `daemon check`: verifies the BPF-LSM stack is active and every guard eBPF
// program passes THIS kernel's verifier, attaching nothing. `install` runs it on the deployed
// binary before enabling the service, so a verifier rejection fails the install cleanly instead of
// at runtime.
func runBPFCheck() error {
	if verifierOnly {
		log.Warn("--verifier-only: not checking that BPF-LSM is active — a pass says the programs " +
			"verify, not that this host enforces them")
	} else if lsmErr := common.CheckBPFLSM(); lsmErr != nil {
		return fmt.Errorf("BPF-LSM preflight failed: %w", lsmErr)
	}
	if loadErr := guard.VerifyLoad(); loadErr != nil {
		log.Error("this kernel cannot run the bundled guard programs — rebuild from source on " +
			"this host (`make build`) so the eBPF is compiled against this kernel's BTF; if the " +
			"rebuilt programs still fail, enforcement is not available on this kernel yet " +
			"(`monitor` mode, kprobes/observe-only, is unaffected)")
		return fmt.Errorf("guard eBPF preflight failed: %w", loadErr)
	}
	if verifierOnly {
		log.Info("verifier preflight OK: every guard eBPF program is accepted by this kernel")
		return nil
	}
	log.Info("BPF-LSM preflight OK: LSM stack active and every guard eBPF program is accepted by this kernel")
	return nil
}

// runGenKey implements `daemon genkey`: creates the master key, asking the operator first if one exists
// (regenerating invalidates every fscrypt directory using it).
func runGenKey() error {
	exists, err := fscrypt.MasterKeyExists()
	if err != nil {
		return fmt.Errorf("checking master key: %w", err)
	}
	if exists && !confirmMasterKeyOverwrite() {
		log.Info("master key already exists — aborting, no changes made")
		return nil
	}
	if err := fscrypt.GenerateMasterKey(exists); err != nil {
		return fmt.Errorf("generating master key: %w", err)
	}
	log.Infof("master key ready at %s", fscrypt.MasterKeyFile)
	return nil
}

// confirmMasterKeyOverwrite asks on the terminal before replacing the master key (invalidates every
// fscrypt directory provisioned with it).
func confirmMasterKeyOverwrite() bool {
	fmt.Fprintf(os.Stderr, "fscrypt master key %s already exists.\n", fscrypt.MasterKeyFile)
	fmt.Fprintf(os.Stderr, "Regenerating it invalidates every fscrypt-encrypted directory using it.\n")
	fmt.Fprintf(os.Stderr, "Regenerate? [y/N]: ")

	answer, _ := bufio.NewReader(os.Stdin).ReadString('\n')
	answer = strings.TrimSpace(strings.ToLower(answer))
	return answer == "y" || answer == "yes"
}

// resolveConfigPath: --config flag, /etc/app-listener/daemon.conf, then the daemon-samples
// template.
func resolveConfigPath() (string, error) {
	if configFlag != "" {
		if _, err := os.Stat(configFlag); err != nil {
			return "", fmt.Errorf("config file %s: %w", configFlag, err)
		}
		return configFlag, nil
	}
	if _, err := os.Stat(etcConfigPath); err == nil {
		return etcConfigPath, nil
	}
	if _, err := os.Stat(sampleConfigPath); err == nil {
		return sampleConfigPath, nil
	}
	return "", errors.New("no config file found: pass --config, install " + etcConfigPath +
		", or keep " + sampleConfigPath + " in the working directory")
}

// ensureRecoverySidecar pre-creates a file vault's crash-recovery sidecar, staged before every
// unlock/lock transform. It must exist before the resource's guard attaches: once live, creating a
// dentry beside a single-file watch root is denied (guard_path_rename destination-parent check).
// No-op for directories, and a daemon-made anchor is no vault.
func ensureRecoverySidecar(r *daemonconfig.Resource) {
	if r.Anchored() || r.NarrowOf != "" {
		return
	}
	if err := fscrypt.EnsureRecoverySidecarPlaceholder(r.Path); err != nil {
		log.Warnf("daemon: could not pre-create the recovery sidecar for %s (%v) — "+
			"a lock/unlock interrupted by a crash may not be recoverable", r.Path, err)
	}
}

// withResourceKind appends the event filters and the guard options r's kind of section adds.
func withResourceKind(cat *install.Catalog, opts []guard.GuardOption, r *daemonconfig.Resource) []guard.GuardOption {
	opts = append(opts, eventFilterOptions()...)
	if r.ReadOnly {
		opts = append(opts, guard.WithChmodDropWrite(), guard.WithMovePeer(r.MovePeer()))
	}
	if r.Port != 0 {
		opts = append(opts, guard.WithPort(r.Port))
	}
	if r.NarrowOf != "" {
		opts = append(opts, guard.WithNested())
	}
	if r.Runtime {
		opts = append(opts, guard.WithHandOver())
	}
	if len(cat.AgentSocketsIn(r.Path)) > 0 {
		opts = append(opts, guard.WithAgentSockets())
	}
	return opts
}

// buildOneGuard builds and attaches one resource's guard. Inputs (self, deviceSet, pin) are
// read-only and precomputed, and it touches nothing beyond r and its result, so buildGuards runs it
// concurrently.
func buildOneGuard(cat *install.Catalog, r *daemonconfig.Resource, self guard.BinaryEntry, deviceSet []uint32, pin pinCfg,
	system []daemonconfig.BinaryRule, vet *binaryVetter) (*guard.Guard, error) {
	binaries := make([]guard.BinaryEntry, 0, len(r.Binaries)+1)
	events := make(map[string][]ebpf.EventType, len(r.Binaries)+1)
	var deferred []daemonconfig.BinaryRule
	vetted := make(map[string]guard.VettedInode, len(r.Binaries))
	links := make(map[string]string)
	for _, b := range r.Binaries {
		// One confined open: the key admitted is the inode hashed, never resolved again (a symlinked
		// directory swapped after the catalog refresh vetted the path can't redirect it).
		entry, key, err := guard.ConfinedEntry(b.Path)
		if err != nil {
			// Binary is in a still-locked tree (or gone): defer it; denied until resolved after
			// unlock (fail closed).
			log.Warnf("binary %q for %s not readable yet, deferring: %v", b.Path, r.Path, err)
			deferred = append(deferred, b)
			continue
		}
		if !vet.judge(r, b, b.Path, key.File(), key.Key, entry.Hash) {
			key.Close()
			continue
		}
		binaries = append(binaries, entry)
		vetted[b.Path].Close() // a repeated line: keep one fd
		vetted[b.Path] = key
		events[b.Path] = b.Events
		if b.Link != "" {
			links[b.Link] = b.Path
		}
	}

	ensureRecoverySidecar(r) // before THIS guard attaches

	// lib_dir resource: every process must keep READING the tree (denying would break every binary
	// loading the .so) while modifications stay whitelist-gated; the write monopoly is what makes
	// the libraries trustworthy.
	// A [readable] is read-only to all too, but gets none of a lib_dir's options below.
	mode := guard.ModeWhitelist
	if r.ReadOnly || r.Readable {
		mode = guard.ModeReadOnly
	}

	left, err := vet.left.at(r.Path, false)
	if err != nil {
		return nil, err
	}
	var held []ebpf.InodeGen
	if r.NeedEncryption && r.EncryptionRootOrPath() == r.Path {
		if held, err = vet.left.vaultFiles(r.Path); err != nil {
			return nil, err
		}
	}

	opts := []guard.GuardOption{
		guard.WithBinaryEvents(events),
		guard.WithLeftBehind(left, true),
		guard.WithVaultFiles(held),
		guard.WithPendingBinaries(append(deferred, r.PendingBinaries...)),
		// Root-gated self access with the minimal event set the fscrypt lifecycle needs; non-root
		// executors of this binary stay denied (self-key bypass regression test).
		guard.WithSelfAllowBinary(self, selfEventsFor(r)),
		// Pin LSM links so a SIGKILL leaves the tree enforced until ExecStopPost locks the vault.
		guard.WithPinning(pin.prefix(r.Path)),
		guard.WithBackingDevices(deviceSet),
		guard.WithSystemPatterns(system, install.RefusedBinary),
		guard.WithReviewed(r.Reviewed),
		guard.WithVettedKeys(vetted),
		guard.WithBinaryLinks(links),
		guard.WithAdmissionCheck(func(rule daemonconfig.BinaryRule, resolved string, f *os.File,
			key guard.GuardInodeKey, hash [32]byte) bool {
			return vet.judge(r, rule, resolved, f, key, hash)
		}),
	}
	g, err := guard.NewGuard(r.Path, mode, binaries, true, 0, withResourceKind(cat, opts, r)...)
	if err != nil {
		return nil, err
	}
	if pin.base != "" && g.PinDegraded() {
		log.Errorf("daemon: CRITICAL: guard for %s could not pin its LSM links — it will not survive a SIGKILL", r.Path)
	}
	return g, nil
}

// buildGuards creates one whitelist guard per resource. The daemon's own executable is registered
// root-gated with a minimal mask (OPEN, READ) so fscrypt ioctls keep working without making it a
// universal key.
//
// Guards are built concurrently (bounded by usecase.ConcurrencyLimit); nothing here unlocks, so the
// invariant lives in the caller: it must not unlock ANY resource until buildGuards returns (every
// guard, incl. every member of a shared-vault `watch:` group, attached). On failure every guard
// built so far (a later resource can finish before an earlier one fails) is detached, so none stays
// attached across an error return.
func buildGuards(cat *install.Catalog, resources []daemonconfig.Resource, pin pinCfg, vet *binaryVetter) ([]repository.GuardRepository, error) {
	self, err := ebpf.ComputeBinaryEntry("/proc/self/exe")
	if err != nil {
		return nil, fmt.Errorf("resolving daemon executable: %w", err)
	}

	// The raw block-device gate is device-granular (debugfs/dd/fsck on a block device bypass
	// per-path checks), so it is enforced ONCE daemon-wide: one guard carries the union of every
	// resource's backing device, the rest opt out, avoiding N duplicate, misattributed stamps.
	// Computed up front (pure function of resources); workers only read it.
	rawDevices := backingDeviceUnion(resources)
	system := systemPatterns(cat, resources)

	built := make([]*guard.Guard, len(resources))
	errs := make([]error, len(resources))

	var wg sync.WaitGroup
	sem := make(chan struct{}, usecase.ConcurrencyLimit(len(resources)))
	for i := range resources {
		wg.Add(1)
		sem <- struct{}{}
		go func(i int) {
			defer wg.Done()
			defer func() { <-sem }()
			// Exactly one guard carries the union; the rest pass an empty set. Index-keyed (not
			// completion order) for determinism under concurrency.
			deviceSet := []uint32(nil)
			if i == 0 {
				deviceSet = rawDevices
			}
			built[i], errs[i] = buildOneGuard(cat, &resources[i], self, deviceSet, pin, system[i], vet)
		}(i)
	}
	wg.Wait()

	for i, buildErr := range errs {
		if buildErr == nil {
			continue
		}
		for _, g := range built {
			if g != nil {
				g.Stop()
			}
		}
		// A resource daemon.conf declares but guard.NewGuard refuses (symlink, multi-hardlink file,
		// special file, invalid path) fails identically on every run until fixed: permanent, not
		// transient.
		return nil, fmt.Errorf("%w: creating guard for %s: %w", constants.ErrCriticalStartup, resources[i].Path, buildErr)
	}

	guards := make([]repository.GuardRepository, len(resources))
	for i, g := range built {
		guards[i] = g
	}
	return guards, nil
}

// systemPatterns returns, per resource, its catalog entry's absolute whitelist patterns with the
// events they grant: a new system binary matching one is admitted by the re-sync, no reload
// (guard.WithSystemPatterns). A pattern naming an unknown event is dropped rather than widened. A
// [narrow] gets none: its parent's patterns would widen it. A scope gets its parent's (it holds its
// parent's lines), never its scoped ones: those are no section line's.
func systemPatterns(cat *install.Catalog, resources []daemonconfig.Resource) [][]daemonconfig.BinaryRule {
	out := make([][]daemonconfig.BinaryRule, len(resources))
	users, err := install.ListUsers()
	if err != nil {
		log.Warnf("daemon: listing users (%v) — new system binaries wait for a reload", err)
		return out
	}
	for i := range resources {
		entry, _ := cat.ResolveEntry(resources[i].EncryptionRootOrPath(), users)
		if entry == nil || resources[i].ReadOnly || resources[i].NarrowOf != "" && !resources[i].Scope {
			continue
		}
		for _, r := range entry.SystemWhitelist() {
			if rule, ok := systemRule(r); ok {
				out[i] = append(out[i], rule)
			}
		}
	}
	return out
}

func systemRule(r install.BinaryRule) (daemonconfig.BinaryRule, bool) {
	rule := daemonconfig.BinaryRule{Path: r.Path}
	for _, e := range r.Events {
		t, ok := ebpf.ParseEventType(e)
		if !ok {
			return rule, false
		}
		rule.Events = append(rule.Events, t)
	}
	return rule, true
}

// backingDeviceUnion is the deduplicated set of backing block devices in guard_fs_devices key form.
// Pseudo-filesystems (tmpfs/overlay) have no device to raw-read and are skipped; un-stat-able
// paths are reported and left uncovered rather than aborting.
func backingDeviceUnion(resources []daemonconfig.Resource) []uint32 {
	seen := make(map[uint32]bool, len(resources))
	out := make([]uint32, 0, len(resources))
	for i := range resources {
		r := &resources[i]
		if r.Anchored() {
			continue // a daemon-made root on tmpfs
		}
		rdevs, err := guard.BackingDevices(r.Path)
		if err != nil {
			log.Warnf("daemon: raw block-device gate: %v (raw access to this device is not blocked)", err)
			continue
		}
		for _, rdev := range rdevs {
			if !seen[rdev] {
				seen[rdev] = true
				out = append(out, rdev)
			}
		}
	}
	return out
}

// eventFilterOptions drops, before they queue, allowed events nobody reads: all of them under
// headless --blocked-only, and the daemon's own I/O always. Denials are always queued.
func eventFilterOptions() []guard.GuardOption {
	opts := []guard.GuardOption{guard.WithoutOwnAllowedEvents()}
	if headless && blockedOnly {
		opts = append(opts, guard.WithoutAllowedEvents())
	}
	return opts
}

var processStart = time.Now()

// markReadyWithLogin opens the login socket, then marks the daemon ready: a login ordered after the
// unit that finds no socket means no daemon. Closed by startCatalogRefresh's stop.
func markReadyWithLogin(d usecase.DaemonUseCase, cfg *daemonconfig.Config) *loginServer {
	login, err := startLoginServer(d, cfg)
	if err != nil {
		log.Errorf("daemon: CRITICAL: %v — runtime sections stay unguarded at every login", err)
	}
	markReady()
	return login
}

// markReady tells systemd the guards are up, then returns the startup peak (catalog, ELF closures,
// populate: well above the steady-state heap) to the OS now rather than over the scavenger's
// minutes, for small-RAM hosts.
func markReady() {
	notifySystemdReady()
	hashed, bytes, reused, cached := guard.HashStats()
	log.Infof("daemon: ready %s after start: hashed %d binaries (%d MiB), reused %d hashes, %d from the hash cache",
		time.Since(processStart).Round(time.Millisecond), hashed, bytes>>20, reused, cached)
	guard.WarnInodeOccupancy()
	go debug.FreeOSMemory()
}

// notifySystemdReady sends READY=1: the unit is Type=notify, so logins and cron, ordered after it,
// wait until every guard is attached.
func notifySystemdReady() {
	socket := os.Getenv("NOTIFY_SOCKET")
	if socket == "" {
		return
	}
	if strings.HasPrefix(socket, "@") {
		socket = "\x00" + socket[1:] // abstract namespace
	}
	conn, err := (&net.Dialer{}).DialContext(context.Background(), "unixgram", socket)
	if err == nil {
		defer conn.Close()
		_, err = conn.Write([]byte("READY=1\n"))
	}
	if err != nil {
		log.Warnf("daemon: could not notify systemd of readiness (%v) — the unit's start will time out", err)
	}
}

func writePidFile() error {
	if err := os.WriteFile(pidFile, fmt.Appendf(nil, "%d\n", os.Getpid()), 0o600); err != nil {
		return fmt.Errorf("writing pid file %s: %w", pidFile, err)
	}
	return nil
}

// Syslog priority markers journald maps to its priority field: <4> = warning (yellow), <6> = info.
// Gives level coloring without touching the parseable DAEMON|... layout.
const (
	syslogWarning = "<4>"
	syslogInfo    = "<6>"
)

// writeEvent prints one event to w with a syslog priority marker (denials yellow in journald).
// blockedOnly drops allowed events. Reports whether it wrote.
func writeEvent(w io.Writer, blockedOnly bool, uidr *common.UIDResolver, ev *usecase.DaemonEvent) bool {
	if !ev.Event.Blocked && blockedOnly {
		return false
	}
	who := uidr.Resolve(ev.Event.UID)
	// Sanitize event-controlled fields (path, comm, resource): newlines or terminal escapes in a
	// filename must not forge journald audit lines.
	resource := logging.SanitizeText(ev.Resource)
	path := logging.SanitizeText(ev.Event.Path)
	comm := logging.SanitizeText(ev.Event.Comm)
	op := ev.Event.Op()
	if ev.Event.Blocked {
		// commFullPath is best-effort telemetry, not identity: comm/pid come off the kernel event
		// and can be spoofed or recycled before this readlink (see checkCommSpoof); enforcement
		// keys on exe inode. "~" = unresolved (exited, unreadable, or pid reused).
		commFullPath := "~"
		if target, err := os.Readlink(fmt.Sprintf("/proc/%d/exe", ev.Event.PID)); err == nil {
			commFullPath = logging.SanitizeText(target)
		}
		fmt.Fprintf(w, "%sDAEMON DENIED  op=%s  comm=%s  commFullPath=%s  pid=%d  uid=%s  resource=%s  path=%s\n",
			syslogWarning, op, comm, commFullPath, ev.Event.PID, who, resource, path)
		return true
	}
	fmt.Fprintf(w, "%sDAEMON ALLOWED  op=%s  comm=%s  pid=%d  uid=%s  resource=%s  path=%s\n",
		syslogInfo, op, comm, ev.Event.PID, who, resource, path)
	return true
}

func runHeadless(events <-chan usecase.DaemonEvent, reload func(), termSig, hup <-chan os.Signal) {
	uidr := common.NewUIDResolver()
	// Folds repeated metadata-only process-gate denials into one summary per window (gatelog.go);
	// enforcement unaffected.
	limiter := newGateLogLimiter()
	agentHinted := false
	flush := time.NewTicker(gateLogWindow / 4)
	defer flush.Stop()
	defer limiter.Flush(os.Stderr, true)

	for {
		select {
		case <-flush.C:
			limiter.Flush(os.Stderr, false)
		case ev, ok := <-events:
			if !ok {
				return
			}
			if !admitEvent(limiter, &ev, noLogMetadataBlocks) {
				continue
			}
			if !writeEvent(os.Stderr, blockedOnly, uidr, &ev) {
				continue
			}
			agentHinted = hintUnguardedAgent(agentHinted, &ev)
		case <-hup:
			log.Info("daemon: SIGHUP received, reloading configuration")
			reload()
		case <-termSig:
			log.Info("daemon: caught termination signal, shutting down")
			return
		}
	}
}

// hintUnguardedAgent logs, once, how to move an agent ssh is refused onto the guarded socket.
func hintUnguardedAgent(hinted bool, ev *usecase.DaemonEvent) bool {
	if hinted || !ev.Event.Blocked || ev.Event.FsGate != guard.ConfinedConnectResourceLabel {
		return hinted
	}
	log.Warnf("daemon: an ssh client was refused an agent socket outside every guarded tree: it keeps "+
		"its key files, but no key reaches that agent. Point SSH_AUTH_SOCK at "+
		"/run/user/<uid>/%s/socket (`app-listener install` sets up its ssh-agent unit)", install.SSHAgentRuntimeDir)
	return true
}

func runTUI(events <-chan usecase.DaemonEvent, cfg *daemonconfig.Config, reload func(), termSig, hup <-chan os.Signal) error {
	p := tea.NewProgram(newDaemonModel(events, cfg), tea.WithAltScreen())

	quit := make(chan struct{})
	go func() {
		for {
			select {
			case <-hup:
				log.Info("daemon: SIGHUP received, reloading configuration")
				reload()
			case <-termSig:
				p.Quit()
				return
			case <-quit:
				return
			}
		}
	}()

	_, runErr := p.Run()
	close(quit)
	return runErr
}

func runServedTUI(events <-chan usecase.DaemonEvent, cfg *daemonconfig.Config, reload func(), serve common.ServeConfig) error {
	// Two independent models (local terminal, browser mirror), each on its own fanout stream so
	// events and counters never interfere.
	fan := tui.NewEventFanout(events)
	defer fan.Stop()
	return tui.Serve(
		newDaemonModel(fan.Local(), cfg),
		newDaemonModel(fan.Browser(), cfg),
		tui.ServeOptions{
			Address:  serve.Address,
			Username: serve.Username,
			Password: serve.Password,
			Reload:   reload,
		})
}

func newDaemonModel(events <-chan usecase.DaemonEvent, cfg *daemonconfig.Config) tea.Model {
	resources := make([]tui.DaemonResourceInfo, 0, len(cfg.Resources))
	for i := range cfg.Resources {
		r := &cfg.Resources[i]
		resources = append(resources, tui.DaemonResourceInfo{
			Path:           r.Path,
			NeedEncryption: r.NeedEncryption,
			Binaries:       len(r.Binaries),
		})
	}
	return tui.NewDaemonModel(events, resources)
}
