package update

import (
	"path/filepath"
	"strings"
	"testing"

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

func TestCatalogStatusSaysWhatWaits(t *testing.T) {
	l := catalogLedger(t)
	b := &catalog.Bundle{Version: "1.99.0", Index: []byte("i"), Signature: []byte("s"), Catalog: []byte("c")}
	if _, err := l.StageCatalog(b); err != nil {
		t.Fatal(err)
	}
	if err := l.NoteCatalog(b.Version, "it allows 2 more"); err != nil {
		t.Fatal(err)
	}
	var out strings.Builder
	if err := catalogStatus(&out, l, inst.Embedded()); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"staged:     1.99.0 (it allows 2 more)", "Last check: never"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("status lacks %q:\n%s", want, out.String())
		}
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
