package daemon

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"reflect"
	"slices"
	"strings"
	"sync"
	"time"
	"unsafe"

	log "github.com/sirupsen/logrus"
	"golang.org/x/sys/unix"

	"github.com/Virgula0/app-listener/internal/daemonconfig"
	ebpf "github.com/Virgula0/app-listener/internal/infrastructure"
	"github.com/Virgula0/app-listener/internal/install"
	"github.com/Virgula0/app-listener/internal/logging"
)

const (
	// A refresh waits for refreshQuiet without events, at most refreshMaxWait after the first, and
	// runs at most every refreshMinGap: a flood of events costs one rescan per gap, never a stall.
	refreshQuiet   = 2 * time.Second
	refreshMaxWait = 10 * time.Second
	refreshMinGap  = 10 * time.Second
	// A system binary's re-sync is cheap (one stat per whitelisted path): shorter debounce.
	resyncQuiet   = 500 * time.Millisecond
	resyncMaxWait = 3 * time.Second
	resyncMinGap  = 2 * time.Second
)

// debouncer runs fire once events stop for quiet, at most maxWait after the first and never within
// minGap of the last run. Runs never overlap; a poke during a run schedules one more.
type debouncer struct {
	quiet, maxWait, minGap time.Duration
	fire                   func()

	mu      sync.Mutex
	first   time.Time
	lastRun time.Time
	timer   *time.Timer
	running bool
	again   bool
	stopped bool
}

func (d *debouncer) poke() { d.schedule(d.quiet) }

// now asks for a run as soon as minGap allows.
func (d *debouncer) now() { d.schedule(0) }

func (d *debouncer) schedule(quiet time.Duration) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.stopped {
		return
	}
	if d.running {
		d.again = true
		return
	}
	now := time.Now()
	if d.first.IsZero() {
		d.first = now
	}
	at := now.Add(quiet)
	if limit := d.first.Add(d.maxWait); at.After(limit) {
		at = limit
	}
	if gap := d.lastRun.Add(d.minGap); at.Before(gap) {
		at = gap
	}
	if d.timer == nil {
		d.timer = time.AfterFunc(at.Sub(now), d.run)
	} else {
		d.timer.Reset(at.Sub(now))
	}
}

func (d *debouncer) run() {
	d.mu.Lock()
	if d.running || d.stopped {
		d.mu.Unlock()
		return
	}
	d.running = true
	d.first = time.Time{}
	d.mu.Unlock()

	d.fire()

	d.mu.Lock()
	d.running = false
	d.lastRun = time.Now()
	again := d.again
	d.again = false
	d.mu.Unlock()
	if again {
		d.poke()
	}
}

// pending reports a run scheduled or in progress.
func (d *debouncer) pending() bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return !d.stopped && (!d.first.IsZero() || d.running || d.again)
}

func (d *debouncer) stop() {
	d.mu.Lock()
	d.stopped = true
	if d.timer != nil {
		d.timer.Stop()
	}
	d.mu.Unlock()
}

// catalogRefresher runs the catalog refresh inside the daemon: at startup, and whenever the
// catalog watch sees a binary appear. Home files go through the refresh (rewrite daemon.conf, then
// the in-process reload); system files through the guards' re-sync, no reload.
type catalogRefresher struct {
	configPath string
	engine     catalogEngine
	ledger     catalogLedger
	resync     func()
	editActive func() bool
	listUsers  func() ([]install.User, error)
	// listAccounts also lists the users whose home is missing now (stagedUnasked).
	listAccounts func() ([]install.User, error)

	mu         sync.Mutex
	cfg        *daemonconfig.Config // the running config: Raw for the compare-and-swap, the plan's source
	cat        *install.Catalog     // the catalog cfg runs with
	plan       []*watchPattern
	configured func(path string) bool // watchSet.configured for cfg
	// settled: cat's grants are in daemon.conf. Until then a refresh is a catalog change (applyChange).
	// Under the engine's lock.
	settled  bool
	leftover sync.Once // applyWaiting after the first refresh
	// cause and causes: what asked for the next refresh run (watchSet.takeCause), for its log line.
	cause  string
	causes int

	refreshes *debouncer
	resyncs   *debouncer
	wakeMu    sync.Mutex
	wake      int // eventfd: rebuild the watches, or stop; -1 once closed
	done      chan struct{}
	stopOnce  sync.Once
}

func newCatalogRefresher(configPath string, cat *install.Catalog, cfg *daemonconfig.Config, engine catalogEngine,
	ledger catalogLedger, resync func(), editActive func() bool) (*catalogRefresher, error) {
	wake, err := unix.Eventfd(0, unix.EFD_CLOEXEC|unix.EFD_NONBLOCK)
	if err != nil {
		return nil, fmt.Errorf("catalog watch: %w", err)
	}
	r := &catalogRefresher{configPath: configPath, engine: engine, ledger: ledger, resync: resync, editActive: editActive,
		listUsers: install.ListUsers, listAccounts: install.ListAccounts, wake: wake, done: make(chan struct{})}
	r.refreshes = &debouncer{quiet: refreshQuiet, maxWait: refreshMaxWait, minGap: refreshMinGap, fire: r.refresh}
	r.resyncs = &debouncer{quiet: resyncQuiet, maxWait: resyncMaxWait, minGap: resyncMinGap, fire: resync}
	r.settled = catalogSettled(ledger, cat)
	r.setConfig(cat, cfg)
	return r, nil
}

// start watches and runs the startup refresh.
func (r *catalogRefresher) start() {
	go r.watchLoop()
	r.noteCause("daemon start", 1)
	r.refreshes.now()
}

func (r *catalogRefresher) noteCause(cause string, n int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.causes == 0 {
		r.cause = cause
	}
	r.causes += n
}

// takeCause describes what asked for the run starting now, and clears it.
func (r *catalogRefresher) takeCause() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	cause, n := r.cause, r.causes
	r.cause, r.causes = "", 0
	switch {
	case n == 0:
		return "no recorded trigger"
	case n > 1:
		return fmt.Sprintf("%s, +%d more event(s)", logging.SanitizeText(cause), n-1)
	}
	return logging.SanitizeText(cause)
}

func (r *catalogRefresher) stop() {
	if r == nil {
		return
	}
	r.stopOnce.Do(func() {
		close(r.done)
		r.refreshes.stop()
		r.resyncs.stop()
		r.poke()
	})
}

// inUse returns the catalog and config the daemon runs.
func (r *catalogRefresher) inUse() (*install.Catalog, *daemonconfig.Config) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.cat, r.cfg
}

// setConfig records the config the daemon now runs (start, every reload) and rebuilds the watches.
func (r *catalogRefresher) setConfig(cat *install.Catalog, cfg *daemonconfig.Config) {
	users, err := r.listUsers()
	if err != nil {
		log.Warnf("daemon: catalog watch: listing users (%v) — watching nothing until the next reload", err)
	}
	plan := catalogWatchPlan(cat, cfg, users)
	configured := configuredUnder(cfg)
	r.mu.Lock()
	r.cat, r.cfg, r.plan, r.configured = cat, cfg, plan, configured
	r.mu.Unlock()
	r.poke()
}

func (r *catalogRefresher) poke() {
	var one uint64 = 1
	r.wakeMu.Lock()
	defer r.wakeMu.Unlock()
	if r.wake >= 0 {
		_, _ = unix.Write(r.wake, (*[8]byte)(unsafe.Pointer(&one))[:])
	}
}

// watchInstance is one inotify instance with the watches built on it.
type watchInstance struct {
	fd  int
	set *watchSet
}

// watchLoop owns the inotify instance, rebuilt on every config change and overflow. The old instance
// is read once more after its successor is built: an app installed meanwhile is in one or the other.
func (r *catalogRefresher) watchLoop() {
	var w *watchInstance
	defer func() {
		w.close()
		r.wakeMu.Lock()
		_ = unix.Close(r.wake)
		r.wake = -1
		r.wakeMu.Unlock()
	}()
	for {
		select {
		case <-r.done:
			return
		default:
		}
		next := r.openWatch()
		if w != nil {
			r.collect(w)
			w.close()
		}
		if w = next; w != nil {
			r.serve(w)
			continue
		}
		// inotify unavailable: the 30s re-sync and SIGHUP remain.
		select {
		case <-r.done:
			return
		case <-time.After(time.Minute):
		}
	}
}

// openWatch builds the current plan's watches on a new instance; nil: it could not be created.
func (r *catalogRefresher) openWatch() *watchInstance {
	fd, err := unix.InotifyInit1(unix.IN_CLOEXEC | unix.IN_NONBLOCK)
	if err != nil {
		log.Errorf("daemon: catalog watch unavailable (%v) — new app versions wait for a reload", err)
		return nil
	}
	drain(r.wake)
	set := newWatchSet(
		func(p string) (int32, error) {
			wd, err := unix.InotifyAddWatch(fd, p, watchMask)
			return int32(wd), err //nolint:gosec // inotify watch descriptors are int32 in the event ABI
		},
		func(wd int32) { _, _ = unix.InotifyRmWatch(fd, uint32(wd)) }, //nolint:gosec // see above
		time.Now)
	r.mu.Lock()
	plan := r.plan
	set.configured = r.configured
	r.mu.Unlock()
	set.build(plan)
	log.Infof("daemon: catalog watch: %d pattern(s), %d director(ies) watched", len(plan), len(set.dirs))
	return &watchInstance{fd: fd, set: set}
}

func (w *watchInstance) close() {
	if w != nil {
		_ = unix.Close(w.fd)
	}
}

// collect schedules what w's queued events ask for, and reports whether its watches need a rebuild.
func (r *catalogRefresher) collect(w *watchInstance) (rebuild bool) {
	readEvents(w.fd, make([]byte, 64*1024), w.set.handle)
	w.set.expire()
	refresh, resync, rebuild := w.set.take()
	if refresh {
		r.noteCause(w.set.takeCause())
		r.refreshes.poke()
	}
	if resync {
		r.resyncs.poke()
	}
	return rebuild
}

// serve handles w's events until a rebuild or stop is asked for.
func (r *catalogRefresher) serve(w *watchInstance) {
	fds := []unix.PollFd{{Fd: int32(w.fd), Events: unix.POLLIN}, {Fd: int32(r.wake), Events: unix.POLLIN}} //nolint:gosec // fds fit int32
	for {
		if _, err := unix.Poll(fds, int(time.Minute/time.Millisecond)); err != nil && !errors.Is(err, unix.EINTR) {
			log.Errorf("daemon: catalog watch: %v", err)
			return
		}
		if fds[1].Revents != 0 || r.collect(w) {
			return // rebuild or stop
		}
	}
}

func drain(fd int) {
	var b [8]byte
	_, _ = unix.Read(fd, b[:])
}

// readEvents parses every queued inotify event.
func readEvents(fd int, buf []byte, handle func(wd int32, mask uint32, name string)) {
	for {
		n, err := unix.Read(fd, buf)
		if n <= 0 || err != nil {
			return
		}
		for off := 0; off+unix.SizeofInotifyEvent <= n; {
			ev := (*unix.InotifyEvent)(unsafe.Pointer(&buf[off]))
			end := off + unix.SizeofInotifyEvent + int(ev.Len)
			if end > n {
				return
			}
			name := strings.TrimRight(string(buf[off+unix.SizeofInotifyEvent:end]), "\x00")
			handle(ev.Wd, ev.Mask, name)
			off = end
		}
	}
}

// refresh re-expands the catalog sections of the running config and applies the result through
// the in-process reload. Admission is exactly `install catalog refresh`'s (Catalog.Refresh).
// Any failure leaves the running config, and daemon.conf, as they were.
func (r *catalogRefresher) refresh() {
	if !r.exclusive("catalog refresh", func(cat *install.Catalog, cfg *daemonconfig.Config) {
		cause := r.takeCause()
		if err := r.refreshOnce(cat, cfg, cause); err != nil {
			log.Errorf("daemon: catalog refresh (%s): %v — keeping the running configuration", cause, err)
		}
	}) {
		return
	}
	// What was approved while the daemon was stopped and AtStart left to it (a rollback).
	r.leftover.Do(r.applyWaiting)
}

// exclusive runs fn with the catalog and config in use, no reload in between. False once stopped.
func (r *catalogRefresher) exclusive(what string, fn func(*install.Catalog, *daemonconfig.Config)) bool {
	defer func() {
		if p := recover(); p != nil {
			log.Errorf("daemon: %s failed (%v) — keeping the running configuration", what, p)
		}
	}()
	// A reload revokes a live edit-protected grant: wait for the session to end instead.
	for r.editActive() {
		select {
		case <-r.done:
			return false
		case <-time.After(time.Second):
		}
	}
	r.engine.Lock()
	defer r.engine.Unlock()
	fn(r.inUse())
	return true
}

// refreshPlan is what a refresh makes of daemon.conf.
type refreshPlan struct {
	cur, text []byte
	// bare is cur without the lines a rollback withdraws, on disk before the older catalog is stored.
	bare    []byte
	cfg     *daemonconfig.Config // text parsed; the running config when nothing changes
	changes []install.SectionChange
	onDisk  []byte // what daemon.conf holds now: cur, bare or text
}

func (p *refreshPlan) changed() bool { return !bytes.Equal(p.cur, p.text) }

// errUnloadedEdit: an operator's edit not yet reloaded is theirs to apply.
var errUnloadedEdit = errors.New("changed since the daemon loaded it — reload " +
	"(systemctl reload app-listener-daemon) to apply it")

// expand re-expands cfg's catalog sections with cat, writing nothing. leaving, set for a rollback, is
// the newer catalog: what only it admits goes first (Catalog.Withdraw).
func (r *catalogRefresher) expand(cat, leaving *install.Catalog, cfg *daemonconfig.Config) (*refreshPlan, error) {
	cur, err := os.ReadFile(r.configPath)
	if err != nil {
		return nil, err
	}
	// Compare-and-swap: only a file that is still the running config is rewritten.
	if !bytes.Equal(cur, cfg.Raw) {
		return nil, fmt.Errorf("%s %w", r.configPath, errUnloadedEdit)
	}
	users, err := r.listUsers()
	if err != nil {
		return nil, fmt.Errorf("listing users: %w", err)
	}
	live := func(res *daemonconfig.Resource, expand func() []install.BinaryRule) ([]install.BinaryRule, bool, error) {
		return expand(), res.NeedEncryption, nil
	}
	base := &refreshPlan{cur: cur, bare: cur, text: cur, cfg: cfg, onDisk: cur}
	if leaving != nil {
		if withdrawErr := r.withdraw(base, cat, leaving); withdrawErr != nil {
			return nil, withdrawErr
		}
	}
	// A line the operator added that the catalog doesn't produce stays while its file exists.
	text, changes, err := cat.Refresh(string(base.bare), base.cfg, users,
		install.RefreshOptions{Live: true, KeepExisting: true, Scan: live, Admit: refreshAdmits})
	if errors.Is(err, install.ErrNoCatalogMatch) {
		return base, nil
	}
	if err != nil {
		return nil, err
	}
	next, err := daemonconfig.Parse([]byte(text))
	if err != nil {
		return nil, fmt.Errorf("the refreshed configuration does not parse: %w", err)
	}
	if sameConfig(next, base.cfg) {
		return base, nil // only formatting moved: no reload for nothing
	}
	base.text, base.cfg, base.changes = []byte(text), next, append(base.changes, changes...)
	return base, nil
}

// withdraw makes p's text and config the ones without the lines only leaving admits.
func (r *catalogRefresher) withdraw(p *refreshPlan, cat, leaving *install.Catalog) error {
	accounts, err := r.listAccounts()
	if err != nil {
		return fmt.Errorf("listing users: %w", err)
	}
	text, changes := cat.Withdraw(string(p.cur), leaving, accounts)
	cfg, err := daemonconfig.Parse([]byte(text))
	if err != nil {
		return fmt.Errorf("the configuration without what catalog %s gave does not parse: %w", leaving.Version(), err)
	}
	p.bare, p.text, p.cfg, p.changes = []byte(text), []byte(text), cfg, changes
	return nil
}

func (r *catalogRefresher) refreshOnce(cat *install.Catalog, cfg *daemonconfig.Config, cause string) error {
	if !r.settled {
		return r.settle(cat, cfg, cause)
	}
	p, err := r.expand(cat, nil, cfg)
	if errors.Is(err, errUnloadedEdit) {
		log.Warnf("daemon: catalog refresh skipped: %v", err)
		return nil
	}
	if err != nil {
		return err
	}
	if !p.changed() {
		log.Infof("daemon: catalog refresh (%s): no change", cause)
		return nil
	}
	log.Infof("daemon: catalog refresh (%s): applying %d changed section(s)", cause, len(p.changes))
	if err := r.write(p); err != nil {
		return err
	}
	if next, err := r.engine.reload(cat); next == nil {
		_ = r.unwrite(p, p.cur) // logged
		return fmt.Errorf("the reload of the refreshed configuration failed: %w", err)
	}
	return nil
}

// put makes daemon.conf hold text, while it still holds what p last left there.
func (r *catalogRefresher) put(p *refreshPlan, text []byte) error {
	if bytes.Equal(p.onDisk, text) {
		return nil
	}
	if err := swapFile(r.configPath, p.onDisk, text); err != nil {
		return err
	}
	p.onDisk = text
	return nil
}

// write puts p's text in daemon.conf.
func (r *catalogRefresher) write(p *refreshPlan) error {
	if err := r.put(p, p.text); err != nil {
		return err
	}
	for _, c := range p.changes {
		logRefreshChange(os.Stderr, c)
	}
	return nil
}

// unwrite puts text, p's cur or bare, back after a failure, so the file keeps describing the running config.
func (r *catalogRefresher) unwrite(p *refreshPlan, text []byte) error {
	err := r.put(p, text)
	if err != nil {
		log.Errorf("daemon: CRITICAL: catalog refresh: restoring %s after a failed reload: %v", r.configPath, err)
	}
	return err
}

// refreshAdmits vets a match the refresh would add. One in the section user's home passes the
// refresh's own rules (homeMatchConfined, the trust guard's name reservations); any other only when
// root placed it, as for live admission (ebpf.OpenSystemPlaced): the reload that follows resolves
// it by path, and a user can point a name it controls at any root-owned binary.
func refreshAdmits(u install.User, b install.BinaryRule) bool {
	if inHome(b.Path, u.Home) {
		return true
	}
	f, err := ebpf.OpenSystemPlaced(b.Path)
	if err != nil {
		log.Warnf("daemon: catalog refresh: not admitting %s (%v) — only names root placed are admitted "+
			"automatically; whitelist it by hand and reload if intended", logging.SanitizeText(b.Path),
			logging.SanitizeText(err.Error()))
		return false
	}
	f.Close()
	return true
}

// configuredUnder reports whether a path of cfg (a binary line, its link, a resource) lies at or
// under path: a departure there has lines for the refresh to drop.
func configuredUnder(cfg *daemonconfig.Config) func(string) bool {
	var paths []string
	for i := range cfg.Resources {
		r := &cfg.Resources[i]
		paths = append(paths, r.Path)
		for _, b := range slices.Concat(r.Binaries, r.PendingBinaries) {
			paths = append(paths, b.Path)
			if b.Link != "" {
				paths = append(paths, b.Link)
			}
		}
	}
	return func(path string) bool {
		return slices.ContainsFunc(paths, func(p string) bool { return p == path || strings.HasPrefix(p, path+"/") })
	}
}

func sameConfig(a, b *daemonconfig.Config) bool {
	x, y := *a, *b
	x.Raw, y.Raw = nil, nil
	return reflect.DeepEqual(x, y)
}

// swapFile writes next over path, in place, only while it still holds want. On disk before it returns: a
// catalog stored after it must not survive a power loss that this write doesn't.
func swapFile(path string, want, next []byte) error {
	cur, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if !bytes.Equal(cur, want) {
		return fmt.Errorf("%s changed meanwhile — not overwriting it", path)
	}
	if err := writeSynced(path, next); err != nil {
		return errors.Join(err, writeSynced(path, want)) // the caller takes a failure for no change
	}
	return nil
}

func writeSynced(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	return errors.Join(err, f.Close())
}

// logRefreshChange prints one refreshed section as a journal line.
func logRefreshChange(w io.Writer, c install.SectionChange) {
	list := func(paths []string) string {
		if len(paths) == 0 {
			return "-"
		}
		return logging.SanitizeText(strings.Join(paths, ","))
	}
	fmt.Fprintf(w, "%sDAEMON catalog-refresh  resource=%s  admitted=%s  dropped=%s\n", syslogInfo,
		logging.SanitizeText(c.Section), list(c.Admitted), list(c.Dropped))
}
