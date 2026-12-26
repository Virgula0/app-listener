package update

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Virgula0/app-listener/internal/binledger"
	"github.com/Virgula0/app-listener/internal/catalog"
	inst "github.com/Virgula0/app-listener/internal/install"
)

func catalogLedger(t *testing.T) *binledger.Ledger {
	t.Helper()
	l, err := binledger.Open(filepath.Join(t.TempDir(), "binaries.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	return l
}

func TestAwaitCatalog(t *testing.T) {
	const v = "1.99.0"
	for name, c := range map[string]struct {
		daemon func(*binledger.Ledger) error
		want   string // in the error; "" = applied
	}{
		"applied": {func(l *binledger.Ledger) error {
			if err := l.ActivateCatalog(v); err != nil {
				return err
			}
			return l.SettleCatalog(v)
		}, ""},
		"stored, not granted yet": {func(l *binledger.Ledger) error { return l.ActivateCatalog(v) }, "not applied yet"},
		"refused":                 {func(l *binledger.Ledger) error { return l.RejectCatalog(v, "", "bad rules") }, "bad rules"},
		"waits":                   {func(l *binledger.Ledger) error { return l.NoteCatalog(v, "unloaded edit") }, "unloaded edit"},
		"no answer":               {func(*binledger.Ledger) error { return nil }, "not applied yet"},
	} {
		t.Run(name, func(t *testing.T) {
			l := catalogLedger(t)
			b := &catalog.Bundle{Version: v, Index: []byte("i"), Signature: []byte("s"), Catalog: []byte("c")}
			if err := l.ApproveCatalog(b, false); err != nil {
				t.Fatal(err)
			}
			if err := c.daemon(l); err != nil {
				t.Fatal(err)
			}
			var out strings.Builder
			err := awaitCatalog(&out, l, v, time.Millisecond)
			if c.want == "" && err != nil || c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)) {
				t.Errorf("err = %v, want %q", err, c.want)
			}
			out.Reset()
			if err := catalogStatus(&out, l, inst.Embedded()); err != nil || !strings.Contains(out.String(), "Last check: never") {
				t.Errorf("status %q, %v", out.String(), err)
			}
		})
	}
}

func TestVerifyCatalog(t *testing.T) {
	var out strings.Builder
	if err := verifyCatalog(&out, "../../../internal/install/embeds/catalog.json"); err != nil && !strings.Contains(err.Error(), "signed index") {
		t.Errorf("the built-in catalog: %v", err) // a catalog-dev build is not in the index
	}
	if err := verifyCatalog(&out, "catalog_test.go"); err == nil {
		t.Error("accepted a file that is no catalog")
	}
}
