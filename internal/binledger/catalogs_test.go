package binledger

import (
	"errors"
	"testing"

	"github.com/Virgula0/app-listener/internal/catalog"
)

func bundle(version string) *catalog.Bundle {
	return &catalog.Bundle{Version: version, Index: []byte("i" + version), Signature: []byte("s"), Catalog: []byte("c" + version)}
}

func states(t *testing.T, l *Ledger) map[string]CatalogState {
	t.Helper()
	all, err := l.Catalogs()
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]CatalogState{}
	for i := range all {
		out[all[i].Version] = all[i].State
	}
	return out
}

func wantStates(t *testing.T, l *Ledger, want map[string]CatalogState) {
	t.Helper()
	got := states(t, l)
	if len(got) != len(want) {
		t.Fatalf("catalogs %v, want %v", got, want)
	}
	for v, s := range want {
		if got[v] != s {
			t.Fatalf("catalogs %v, want %v", got, want)
		}
	}
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func TestCatalogLifecycle(t *testing.T) {
	l := openTemp(t)
	must(t, l.ApproveCatalog(bundle("1.1.0"), false))
	must(t, l.ApproveCatalog(bundle("1.2.0"), false))
	wantStates(t, l, map[string]CatalogState{"1.2.0": CatalogApproved})
	if err := l.ActivateCatalog("1.1.0"); !errors.Is(err, ErrCatalogNotApproved) {
		t.Fatalf("activated a catalog another approval replaced: %v", err)
	}
	must(t, l.ActivateCatalog("1.2.0"))
	for _, v := range []string{"1.3.0", "1.4.0"} {
		must(t, l.ApproveCatalog(bundle(v), false))
		must(t, l.ActivateCatalog(v))
	}
	wantStates(t, l, map[string]CatalogState{"1.3.0": CatalogPrevious, "1.4.0": CatalogActive})
	if err := l.ApproveCatalog(bundle("1.4.0"), false); err == nil {
		t.Fatal("approved the active catalog")
	}

	must(t, l.ApproveCatalog(bundle("1.3.0"), true))
	must(t, l.ActivateCatalog("1.3.0"))
	wantStates(t, l, map[string]CatalogState{"1.3.0": CatalogActive, "1.4.0": CatalogRejected})
	c, err := l.CatalogIn(CatalogActive)
	if err != nil || c == nil || string(c.Catalog) != "c1.3.0" || c.Rollback {
		t.Fatalf("active %+v, %v", c, err)
	}
}

func TestRejectCatalogRestoresTheOneBefore(t *testing.T) {
	l := openTemp(t)
	must(t, l.ApproveCatalog(bundle("1.1.0"), false))
	must(t, l.ActivateCatalog("1.1.0"))
	must(t, l.ApproveCatalog(bundle("1.2.0"), false))
	must(t, l.RejectCatalog("1.2.0", "1.1.0", "never applied"))
	wantStates(t, l, map[string]CatalogState{"1.1.0": CatalogActive, "1.2.0": CatalogRejected})

	must(t, l.ApproveCatalog(bundle("1.2.0"), false))
	must(t, l.ActivateCatalog("1.2.0"))
	must(t, l.RejectCatalog("1.2.0", "1.1.0", "the reload failed"))
	wantStates(t, l, map[string]CatalogState{"1.1.0": CatalogActive, "1.2.0": CatalogRejected})

	// A failed rollback: the catalog rolled back from was already demoted to rejected.
	must(t, l.ApproveCatalog(bundle("1.0.5"), true))
	must(t, l.ActivateCatalog("1.0.5"))
	must(t, l.RejectCatalog("1.0.5", "1.1.0", "the reload failed"))
	if got := states(t, l)["1.1.0"]; got != CatalogActive {
		t.Fatalf("1.1.0 is %s after the rollback from it failed", got)
	}
}

func TestCatalogCheckKeepsTheHighestSerial(t *testing.T) {
	l := openTemp(t)
	if c, err := l.LastCatalogCheck(); err != nil || c != (CatalogCheck{}) {
		t.Fatalf("no check yet: %+v, %v", c, err)
	}
	must(t, l.RecordCatalogCheck(7, nil))
	must(t, l.RecordCatalogCheck(0, errors.New("offline")))
	c, err := l.LastCatalogCheck()
	if err != nil || c.Serial != 7 || c.Error != "offline" || c.Succeeded.IsZero() || c.CheckedAt.IsZero() {
		t.Fatalf("%+v, %v", c, err)
	}
}

func TestSettledCatalog(t *testing.T) {
	l := openTemp(t)
	if v, err := l.SettledCatalog(); err != nil || v != "" {
		t.Fatalf("%q, %v", v, err)
	}
	must(t, l.SettleCatalog("1.0.0"))
	if v, err := l.SettledCatalog(); err != nil || v != "1.0.0" {
		t.Fatalf("%q, %v", v, err)
	}
}
