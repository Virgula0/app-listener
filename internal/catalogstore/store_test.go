package catalogstore

import (
	"cmp"
	"context"
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Virgula0/app-listener/internal/binledger"
	"github.com/Virgula0/app-listener/internal/catalog"
	"github.com/Virgula0/app-listener/internal/install"
)

func openLedger(t *testing.T) *binledger.Ledger {
	t.Helper()
	l, err := binledger.Open(filepath.Join(t.TempDir(), "binaries.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	return l
}

// release is the embedded catalog as version, its text also the bundle's.
func release(t *testing.T, version string) *catalog.Bundle {
	t.Helper()
	own := install.EmbeddedBundle()
	text := strings.Replace(string(own.Catalog), `"`+own.Version+`"`, `"`+version+`"`, 1)
	return &catalog.Bundle{Version: version, Index: []byte("index"), Signature: []byte("sig"), Catalog: []byte(text)}
}

// unsigned makes load skip the signature: a test can't sign. A catalog in bad is damaged.
func unsigned(t *testing.T, bad ...string) {
	t.Helper()
	old := load
	t.Cleanup(func() { load = old })
	load = func(b *catalog.Bundle) (*install.Catalog, error) {
		if slices.Contains(bad, b.Version) {
			return nil, errors.New("damaged")
		}
		return install.DecodeCatalog(b.Catalog)
	}
}

func approve(t *testing.T, l *binledger.Ledger, version string, rollback, activate bool) {
	t.Helper()
	if err := l.ApproveCatalog(release(t, version), rollback); err != nil {
		t.Fatal(err)
	}
	if activate {
		if err := l.ActivateCatalog(version); err != nil {
			t.Fatal(err)
		}
	}
}

func TestLoadRefusesAnUnsignedRelease(t *testing.T) {
	if _, err := Load(release(t, "1.99.0")); err == nil {
		t.Fatal("loaded")
	}
	if cat, err := Load(install.EmbeddedBundle()); err != nil {
		t.Skipf("a catalog-dev build: %v", err)
	} else if cat.Version() != install.Embedded().Version() {
		t.Errorf("version %s", cat.Version())
	}
}

func TestAtStart(t *testing.T) {
	own := install.Embedded().Version()
	fits := func(*install.Catalog) error { return nil }
	for name, c := range map[string]struct {
		setup func(*testing.T, *binledger.Ledger)
		bad   []string
		unfit string
		want  string
		state map[string]binledger.CatalogState // after; "" = gone
	}{
		"nothing stored": {func(*testing.T, *binledger.Ledger) {}, nil, "", own, nil},
		"active": {func(t *testing.T, l *binledger.Ledger) { approve(t, l, "1.98.0", false, true) }, nil, "", "1.98.0",
			nil},
		"approved while stopped": {func(t *testing.T, l *binledger.Ledger) {
			approve(t, l, "1.98.0", false, true)
			approve(t, l, "1.99.0", false, false)
		}, nil, "", "1.99.0", map[string]binledger.CatalogState{"1.99.0": binledger.CatalogActive, "1.98.0": binledger.CatalogPrevious}},
		"approved, damaged": {func(t *testing.T, l *binledger.Ledger) {
			approve(t, l, "1.98.0", false, true)
			approve(t, l, "1.99.0", false, false)
		}, []string{"1.99.0"}, "", "1.98.0", map[string]binledger.CatalogState{"1.99.0": binledger.CatalogRejected, "1.98.0": binledger.CatalogActive}},
		"approved, does not fit the config": {func(t *testing.T, l *binledger.Ledger) { approve(t, l, "1.99.0", false, false) },
			nil, "1.99.0", own, map[string]binledger.CatalogState{"1.99.0": binledger.CatalogRejected}},
		"approved, but older": {func(t *testing.T, l *binledger.Ledger) {
			approve(t, l, "1.99.0", false, true)
			approve(t, l, "1.98.0", false, false)
		}, nil, "", "1.99.0", map[string]binledger.CatalogState{"1.98.0": binledger.CatalogRejected, "1.99.0": binledger.CatalogActive}},
		"rollback waits for the running daemon": {func(t *testing.T, l *binledger.Ledger) {
			approve(t, l, "1.99.0", false, true)
			approve(t, l, own, true, false)
		}, nil, "", "1.99.0", map[string]binledger.CatalogState{own: binledger.CatalogApproved, "1.99.0": binledger.CatalogActive}},
		// Its grants are in daemon.conf: only the start itself may refuse it.
		"active, does not fit the config": {func(t *testing.T, l *binledger.Ledger) { approve(t, l, "1.99.0", false, true) },
			nil, "1.99.0", "1.99.0", map[string]binledger.CatalogState{"1.99.0": binledger.CatalogActive}},
		"active damaged": {func(t *testing.T, l *binledger.Ledger) {
			approve(t, l, "1.98.0", false, true)
			approve(t, l, "1.99.0", false, true)
		}, []string{"1.99.0"}, "", "1.98.0", nil},
		"both damaged": {func(t *testing.T, l *binledger.Ledger) {
			approve(t, l, "1.98.0", false, true)
			approve(t, l, "1.99.0", false, true)
		}, []string{"1.98.0", "1.99.0"}, "", own, nil},
		"app-listener brought a newer one": {func(t *testing.T, l *binledger.Ledger) { approve(t, l, "0.9.0", false, true) },
			nil, "", own, map[string]binledger.CatalogState{"0.9.0": ""}},
	} {
		t.Run(name, func(t *testing.T) {
			unsigned(t, c.bad...)
			l := openLedger(t)
			c.setup(t, l)
			f := fits
			if c.unfit != "" {
				f = func(cat *install.Catalog) error {
					if cat.Version() == c.unfit {
						return errors.New("too many rules")
					}
					return nil
				}
			}
			if got := AtStart(l, f).Version(); got != c.want {
				t.Errorf("starts with %s, want %s", got, c.want)
			}
			all, err := l.Catalogs()
			if err != nil {
				t.Fatal(err)
			}
			states := map[string]binledger.CatalogState{}
			for _, r := range all {
				states[r.Version] = r.State
			}
			for v, want := range c.state {
				if states[v] != want {
					t.Errorf("%s is %q, want %q", v, states[v], want)
				}
			}
		})
	}
}

func TestWithdrawOnlyBeforeTheGrants(t *testing.T) {
	unsigned(t)
	own := install.Embedded().Version()
	for _, c := range []struct{ settled, want string }{{"", "1.98.0"}, {own, "1.98.0"}, {"1.98.0", "1.98.0"}, {"1.99.0", ""}, {"1.98.5", ""}} {
		l := openLedger(t)
		approve(t, l, "1.98.0", false, true)
		approve(t, l, "1.99.0", false, true)
		if c.settled != "" {
			if err := l.SettleCatalog(c.settled); err != nil {
				t.Fatal(err)
			}
		}
		cat, err := Active(l)
		if err != nil {
			t.Fatal(err)
		}
		got := ""
		if before := Withdraw(l, cat, errors.New("no")); before != nil {
			got = before.Version()
		}
		after, err := Active(l)
		if err != nil {
			t.Fatal(err)
		}
		if want := cmp.Or(c.want, "1.99.0"); got != c.want || after.Version() != want {
			t.Errorf("settled %q: back to %q, want %q; stored %s", c.settled, got, c.want, after.Version())
		}
	}
	if Withdraw(openLedger(t), install.Embedded(), errors.New("no")) != nil {
		t.Error("gave up the built-in catalog")
	}
}

func TestRollbackTarget(t *testing.T) {
	unsigned(t)
	own := install.Embedded().Version()
	l := openLedger(t)
	if _, _, err := RollbackTarget(l, install.Embedded()); err == nil {
		t.Error("nothing is older than the built-in catalog")
	}
	for _, c := range []struct{ version, want string }{{"1.98.0", own}, {"1.99.0", "1.98.0"}} {
		approve(t, l, c.version, false, true)
		running, err := Active(l)
		if err != nil {
			t.Fatal(err)
		}
		b, cat, err := RollbackTarget(l, running)
		if err != nil || b.Version != c.want || cat.Version() != c.want {
			t.Errorf("from %s: %v, want %s (%v)", c.version, b, c.want, err)
		}
	}
}

type fakeSource struct {
	index *catalog.Index
	text  []byte
	err   error
}

func (s *fakeSource) Index(context.Context) (ix *catalog.Index, data, sig []byte, err error) {
	return s.index, []byte("index"), []byte("sig"), s.err
}

func (s *fakeSource) Catalog(context.Context, *catalog.Release) ([]byte, error) { return s.text, nil }

func TestCheck(t *testing.T) {
	unsigned(t)
	own := install.Embedded()
	rel := func(version string) catalog.Release { return catalog.Release{Version: version} }
	l := openLedger(t)
	src := &fakeSource{index: &catalog.Index{Serial: 5, Versions: []catalog.Release{rel(own.Version())}}}
	up, blocked, err := Check(t.Context(), l, src, own)
	if up != nil || blocked != "" || err != nil {
		t.Errorf("same version: %v %q %v", up, blocked, err)
	}
	src.index = &catalog.Index{Serial: 6, Versions: []catalog.Release{rel("1.99.0")}}
	src.text = release(t, "1.99.0").Catalog
	if up, _, err = Check(t.Context(), l, src, own); err != nil || up == nil || up.Catalog.Version() != "1.99.0" {
		t.Errorf("newer: %v %v", up, err)
	}
	src.index.Serial = 5
	if _, _, err = Check(t.Context(), l, src, own); !errors.Is(err, catalog.ErrOldIndex) {
		t.Errorf("replayed index: %v", err)
	}
	last, err := l.LastCatalogCheck()
	if err != nil || last.Serial != 6 || last.Error == "" || last.Succeeded.IsZero() {
		t.Errorf("last check %+v (%v)", last, err)
	}
	src.index.Serial = 7
	src.text = []byte(strings.Replace(string(src.text), `"/usr/bin/aws"`, `"/usr/bin/awz"`, 1))
	if up, _, err = Check(t.Context(), l, src, own); up != nil || err == nil {
		t.Errorf("a line dropped without being retired: %v %v", up, err)
	}
}
