package editprotected

import (
	"strings"
	"testing"

	"github.com/Virgula0/app-listener/internal/catalogstore"
	"github.com/Virgula0/app-listener/internal/editbackend"
)

func TestBackendUsesOnlyTheCatalogItOffered(t *testing.T) {
	b, _ := newTestBackend(t)
	for name, offer := range map[string]*catalogstore.Offer{"nothing offered": nil, "another version": {From: "1.0.0", Version: "1.2.0"}} {
		b.offer = offer
		if m := call(b, editbackend.Request{Op: editbackend.OpCatalogUse, Version: "1.3.0"}); !strings.Contains(m.Err, "not reviewed") {
			t.Errorf("%s: err=%q", name, m.Err)
		}
	}
	b.state = stEditing
	for _, op := range []string{editbackend.OpCatalogStatus, editbackend.OpCatalogCheck, editbackend.OpCatalogRollback, editbackend.OpCatalogUse} {
		if m := call(b, editbackend.Request{Op: op}); !strings.Contains(m.Err, "not allowed") {
			t.Errorf("%s inside an edit session: err=%q", op, m.Err)
		}
	}
}
