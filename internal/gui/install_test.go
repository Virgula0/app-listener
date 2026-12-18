//go:build gui

package gui

import (
	"strings"
	"testing"
	"time"

	"github.com/Virgula0/app-listener/internal/protected"
)

func actionFor(t *testing.T, mode InstallMode) *installAction {
	t.Helper()
	for i := range installActions {
		if installActions[i].mode == mode {
			return &installActions[i]
		}
	}
	t.Fatalf("no action %d", mode)
	return nil
}

func TestInstallActionNotes(t *testing.T) {
	p := &installPage{loaded: true}
	refresh, wizard := actionFor(t, InstallRefreshCatalog), actionFor(t, InstallWizard)
	cert := &protected.InstallCert{Version: "v0.4.0", CompletedAt: time.Now()}
	cases := []struct {
		name         string
		up, proc     bool
		cert         *protected.InstallCert
		refresh, wiz string
	}{
		{"stopped", false, false, nil, "", ""},
		{"running under systemd", true, true, nil, "", ""},
		{"outside systemd", false, true, nil, outsideSystemdNote, outsideSystemdNote},
		// A completed install refuses only the wizard: refresh is maintenance of that install.
		{"installed", true, true, cert, "", "Already installed"},
	}
	for _, c := range cases {
		p.daemonUp, p.daemonProc, p.cert = c.up, c.proc, c.cert
		if got := p.actionNote(refresh); (got == "") != (c.refresh == "") || !strings.Contains(got, c.refresh) {
			t.Errorf("%s: refresh note %q, want %q", c.name, got, c.refresh)
		}
		if got := p.actionNote(wizard); (got == "") != (c.wiz == "") || !strings.Contains(got, c.wiz) {
			t.Errorf("%s: wizard note %q, want %q", c.name, got, c.wiz)
		}
	}
}
