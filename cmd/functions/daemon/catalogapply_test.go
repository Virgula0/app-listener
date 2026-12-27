package daemon

import (
	"errors"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/Virgula0/app-listener/internal/binledger"
	"github.com/Virgula0/app-listener/internal/catalog"
	"github.com/Virgula0/app-listener/internal/daemonconfig"
	"github.com/Virgula0/app-listener/internal/install"
)

// fakeEngine records the order of the steps, and what each found on disk.
type fakeEngine struct {
	sync.Mutex
	t           *testing.T
	confPath    string
	onStep      func(step string)
	onReload    func(*install.Catalog, *daemonconfig.Config) // committed
	steps       []string
	reloads     int
	failReload  int // this many reloads fail, without a change
	failTrust   int // this many reloads commit, but fail to apply the trusted set
	failTighten error
	gained      []string
}

func (e *fakeEngine) step(s string) {
	e.steps = append(e.steps, s)
	if e.onStep != nil {
		e.onStep(s)
	}
}

func (e *fakeEngine) reload(cat *install.Catalog) (*daemonconfig.Config, error) {
	if e.TryLock() && e.onStep != nil {
		e.t.Error("reload without the lock")
	}
	e.reloads++
	e.step("reload " + cat.Version())
	if e.failReload > 0 {
		e.failReload--
		return nil, errors.New("reload failed")
	}
	cfg, err := daemonconfig.Load(e.confPath)
	if err != nil {
		e.t.Fatal(err)
	}
	if e.onReload != nil {
		e.onReload(cat, cfg)
	}
	if e.failTrust > 0 {
		e.failTrust--
		return cfg, errors.New("trusted set failed")
	}
	return cfg, nil
}

func (e *fakeEngine) tighten(prev, next *install.Catalog, running, planned *daemonconfig.Config) error {
	e.gained = gainedBinaries(running, planned)
	e.step("tighten " + prev.Version() + "+" + next.Version())
	return e.failTighten
}

func (e *fakeEngine) restore(prev *install.Catalog, _ *daemonconfig.Config, committed bool) {
	s := "restore " + prev.Version()
	if committed {
		s += " reloading"
	}
	e.step(s)
}

// fakeCatalogs is the ledger: one approved release and what became of it.
type fakeCatalogs struct {
	engine       *fakeEngine
	approved     *binledger.StoredCatalog
	staged       *binledger.StoredCatalog
	active       string
	rejected     string
	why, note    string
	settled      string
	failActivate error
}

func (f *fakeCatalogs) step(s string) {
	if f.engine != nil {
		f.engine.step(s)
	}
}

func (f *fakeCatalogs) CatalogIn(state binledger.CatalogState) (*binledger.StoredCatalog, error) {
	switch state {
	case binledger.CatalogApproved:
		return f.approved, nil
	case binledger.CatalogStaged:
		return f.staged, nil
	}
	return nil, nil
}

func (f *fakeCatalogs) StageCatalog(b *catalog.Bundle) (bool, error) {
	if b.Version == f.rejected {
		return false, nil
	}
	f.staged = &binledger.StoredCatalog{Bundle: *b, State: binledger.CatalogStaged}
	return true, nil
}

func (f *fakeCatalogs) ActivateCatalog(version string) error {
	f.step("store " + version)
	if f.failActivate != nil {
		return f.failActivate
	}
	f.approved, f.staged, f.active = nil, nil, version
	return nil
}

func (f *fakeCatalogs) RejectCatalog(version, prev, why string) error {
	f.step("reject " + version)
	if f.active == version {
		f.active = prev
	}
	f.approved, f.staged, f.rejected, f.why = nil, nil, version, why
	return nil
}

func (f *fakeCatalogs) NoteCatalog(_, note string) error { f.note = note; return nil }
func (f *fakeCatalogs) SettledCatalog() (string, error)  { return f.settled, nil }
func (f *fakeCatalogs) SettleCatalog(version string) error {
	f.step("settle " + version)
	f.settled = version
	return nil
}

// applyFixture: the Discord fixture with an approved release that whitelists one more program.
func applyFixture(t *testing.T) (r *catalogRefresher, e *fakeEngine, l *fakeCatalogs, confPath, newBin string) {
	t.Helper()
	r, confPath, _, newBin, e = discordRefreshFixture(t)
	next := newerCatalog(t)
	l = &fakeCatalogs{engine: e, settled: r.cat.Version(), active: r.cat.Version(),
		approved: &binledger.StoredCatalog{Bundle: catalog.Bundle{Version: next.Version()}, State: binledger.CatalogApproved}}
	r.ledger = l
	old := loadCatalog
	t.Cleanup(func() { loadCatalog = old })
	loadCatalog = func(*catalog.Bundle) (*install.Catalog, error) { return next, nil }
	return r, e, l, confPath, newBin
}

// newerCatalog is the embedded catalog as release 1.99.0, with each old, new pair replaced.
func newerCatalog(t *testing.T, oldNew ...string) *install.Catalog {
	t.Helper()
	cur := install.Embedded().Version()
	text := strings.Replace(string(install.EmbeddedBundle().Catalog), `"`+cur+`"`, `"1.99.0"`, 1)
	for i := 0; i < len(oldNew); i += 2 {
		if !strings.Contains(text, oldNew[i]) {
			t.Fatalf("the catalog has no %s", oldNew[i])
		}
		text = strings.Replace(text, oldNew[i], oldNew[i+1], 1)
	}
	c, err := install.DecodeCatalog([]byte(text))
	if err != nil {
		t.Fatal(err)
	}
	if c.Version() != "1.99.0" {
		t.Fatalf("version %s", c.Version())
	}
	return c
}

func TestApplyApprovedRestrictsBeforeItAdmits(t *testing.T) {
	r, e, l, confPath, newBin := applyFixture(t)
	old := r.cat.Version()
	e.onStep = func(step string) {
		text, _ := os.ReadFile(confPath)
		if granted := strings.Contains(string(text), newBin); granted != (strings.HasPrefix(step, "reload") || strings.HasPrefix(step, "settle")) {
			t.Errorf("at %q the new program is in daemon.conf: %v", step, granted)
		}
	}
	r.applyWaiting()
	want := []string{"tighten " + old + "+1.99.0", "store 1.99.0", "reload 1.99.0", "settle 1.99.0"}
	if !slices.Equal(e.steps, want) {
		t.Errorf("steps %q, want %q", e.steps, want)
	}
	if !slices.Equal(e.gained, []string{newBin}) {
		t.Errorf("programs gaining access: %q", e.gained)
	}
	if l.active != "1.99.0" || !r.settled {
		t.Errorf("active %s, settled %v", l.active, r.settled)
	}
}

func TestApplyApprovedUndoesAFailure(t *testing.T) {
	for name, c := range map[string]struct {
		fail     func(*fakeEngine, *fakeCatalogs)
		undo     []string // the steps after tighten
		rejected bool
	}{
		"rules not loaded": {func(e *fakeEngine, _ *fakeCatalogs) { e.failTighten = errors.New("no") },
			[]string{"restore OLD"}, false},
		"not stored": {func(_ *fakeEngine, l *fakeCatalogs) { l.failActivate = errors.New("no") },
			[]string{"store 1.99.0", "restore OLD"}, false},
		"reload refused": {func(e *fakeEngine, _ *fakeCatalogs) { e.failReload = 1 },
			[]string{"store 1.99.0", "reload 1.99.0", "reject 1.99.0", "restore OLD"}, true},
		"trusted set after the reload": {func(e *fakeEngine, _ *fakeCatalogs) { e.failTrust = 1 },
			[]string{"store 1.99.0", "reload 1.99.0", "reject 1.99.0", "restore OLD reloading"}, true},
	} {
		t.Run(name, func(t *testing.T) {
			r, e, l, confPath, _ := applyFixture(t)
			old := r.cat.Version()
			before, _ := os.ReadFile(confPath)
			c.fail(e, l)
			r.applyWaiting()
			want := []string{"tighten " + old + "+1.99.0"}
			for _, s := range c.undo {
				want = append(want, strings.Replace(s, "OLD", old, 1))
			}
			if !slices.Equal(e.steps, want) {
				t.Errorf("steps %q, want %q", e.steps, want)
			}
			if after, _ := os.ReadFile(confPath); string(after) != string(before) {
				t.Errorf("daemon.conf changed:\n%s", after)
			}
			if l.active != old || l.settled != old {
				t.Errorf("active %s, settled %s", l.active, l.settled)
			}
			if c.rejected != (l.rejected == "1.99.0") || c.rejected == (l.approved != nil) {
				t.Errorf("rejected %q, approved %v", l.rejected, l.approved)
			}
			if !c.rejected && l.note == "" {
				t.Error("nothing says why it waits")
			}
		})
	}
}

// daemon.conf keeps the new grants: the new rules must stay with them, now and at the next start.
func TestApplyApprovedKeepsTheRulesWhenTheFileCannotBeRestored(t *testing.T) {
	r, e, l, confPath, _ := applyFixture(t)
	old := install.Current()
	defer install.Use(old)
	e.failReload = 1
	e.onStep = func(step string) {
		if strings.HasPrefix(step, "reload") {
			text, _ := os.ReadFile(confPath)
			if err := os.WriteFile(confPath, append(text, "# edited meanwhile\n"...), 0o600); err != nil {
				t.Error(err)
			}
		}
	}
	r.applyWaiting()
	if want := []string{"tighten " + old.Version() + "+1.99.0", "store 1.99.0", "reload 1.99.0"}; !slices.Equal(e.steps, want) {
		t.Errorf("steps %q, want %q", e.steps, want)
	}
	if l.active != "1.99.0" || install.Current().Version() != "1.99.0" || r.settled {
		t.Errorf("stored %s, in use %s, settled %v", l.active, install.Current().Version(), r.settled)
	}
}

func TestApplyApprovedLeavesAnUnloadedEditAlone(t *testing.T) {
	r, e, l, confPath, _ := applyFixture(t)
	edited := string(r.cfg.Raw) + "# operator edit\n"
	if err := os.WriteFile(confPath, []byte(edited), 0o600); err != nil {
		t.Fatal(err)
	}
	r.applyWaiting()
	if got, _ := os.ReadFile(confPath); string(got) != edited || len(e.steps) != 0 {
		t.Errorf("steps %q, file:\n%s", e.steps, got)
	}
	if l.approved == nil || l.note == "" {
		t.Errorf("must stay approved, with the reason: %+v", l)
	}
}

func TestApplyApprovedRejectsWhatDoesNotVerify(t *testing.T) {
	r, e, l, _, _ := applyFixture(t)
	loadCatalog = func(*catalog.Bundle) (*install.Catalog, error) { return nil, errors.New("bad signature") }
	r.applyWaiting()
	if l.rejected != "1.99.0" || l.why != "bad signature" || !slices.Equal(e.steps, []string{"reject 1.99.0"}) {
		t.Errorf("steps %q, %+v", e.steps, l)
	}
}

func TestApplyApprovedGoesBackOnlyForARollback(t *testing.T) {
	for _, rollback := range []bool{false, true} {
		r, _, l, _, _ := applyFixture(t)
		older := r.cat
		r.cat = newerCatalog(t)
		loadCatalog = func(*catalog.Bundle) (*install.Catalog, error) { return older, nil }
		l.approved.Version, l.approved.Rollback = older.Version(), rollback
		r.applyWaiting()
		if applied := l.active == older.Version() && l.rejected == ""; applied != rollback {
			t.Errorf("rollback %v: applied %v (%s)", rollback, applied, l.why)
		}
	}
}

func TestFirstRefreshOfANewCatalogIsOrdered(t *testing.T) {
	r, e, l, _, _ := applyFixture(t)
	l.approved, l.settled, r.settled = nil, "0.9.0", false
	v := r.cat.Version()
	r.refresh()
	if want := []string{"tighten " + v + "+" + v, "reload " + v, "settle " + v}; !slices.Equal(e.steps, want) {
		t.Errorf("steps %q, want %q", e.steps, want)
	}
	// Failing, it is tried again in order: the settled catalog stays the old one.
	r, e, l, _, _ = applyFixture(t)
	l.approved, l.settled, r.settled, e.failReload = nil, "0.9.0", false, 1
	r.refresh()
	if r.settled || l.settled != "0.9.0" || l.rejected != "" {
		t.Errorf("settled %v %s, rejected %q", r.settled, l.settled, l.rejected)
	}
}

func TestGainedBinaries(t *testing.T) {
	res := func(path string, rules ...daemonconfig.BinaryRule) daemonconfig.Resource {
		return daemonconfig.Resource{Path: path, Binaries: rules}
	}
	dir := t.TempDir()
	parse := func(line string) daemonconfig.BinaryRule {
		cfg, err := daemonconfig.Parse([]byte("[watch " + dir + "]\nneed_encryption: false\n" + line + "\n"))
		if err != nil {
			t.Fatal(err)
		}
		all := slices.Concat(cfg.Resources[0].Binaries, cfg.Resources[0].PendingBinaries)
		return all[0]
	}
	running := &daemonconfig.Config{Resources: []daemonconfig.Resource{
		res("/a", parse("/x/all"), parse("/x/read READ")), res("/b", parse("/x/b"))}}
	planned := &daemonconfig.Config{Resources: []daemonconfig.Resource{
		res("/a", parse("/x/all READ"), parse("/x/read READ,WRITE"), parse("/x/b"), parse("/x/new")), res("/b", parse("/x/b"))}}
	if got, want := gainedBinaries(running, planned), []string{"/x/b", "/x/new", "/x/read"}; !slices.Equal(got, want) {
		t.Errorf("gained %q, want %q", got, want)
	}
}
