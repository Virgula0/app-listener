package catalogstore

import (
	"strings"
	"testing"
	"time"

	"github.com/Virgula0/app-listener/internal/binledger"
)

func TestAwait(t *testing.T) {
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
			l := openLedger(t)
			approve(t, l, v, false, false)
			if err := c.daemon(l); err != nil {
				t.Fatal(err)
			}
			err := Await(l, v, time.Millisecond)
			if c.want == "" && err != nil || c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)) {
				t.Errorf("err = %v, want %q", err, c.want)
			}
		})
	}
}
