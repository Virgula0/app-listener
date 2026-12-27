//go:build gui

package gui

import (
	"strings"
	"testing"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/test"
	"fyne.io/fyne/v2/theme"

	"github.com/Virgula0/app-listener/internal/editbackend"
)

func catalogShell(t *testing.T, link *fakeLink) (*shell, *catalogCard) {
	t.Helper()
	a := test.NewApp()
	t.Cleanup(a.Quit)
	a.Settings().SetTheme(&appTheme{variant: theme.VariantDark})
	w := a.NewWindow("app-listener")
	s := newShell(a, w, &Options{Version: "dev"})
	s.syncBackground = true
	s.startBackend = func() (backendLink, error) { return link, nil }
	w.SetContent(s.view())
	w.Resize(fyne.NewSize(1280, 820))
	s.show(pageUpdate)
	return s, s.catalog
}

func TestCatalogCardUsesTheReviewedVersion(t *testing.T) {
	link := newFakeLink(true)
	link.catalog.Stored = []editbackend.CatalogRelease{{Version: "1.2.0", State: "staged", Note: "it allows 1 more"}}
	link.offer = &editbackend.CatalogOffer{From: "1.0.0", Version: "1.2.0", Changes: 3, Gains: []string{"/usr/bin/x may READ"}}
	s, c := catalogShell(t, link)
	if !s.nav[pageUpdate].badge || !strings.Contains(c.note.Text, "1.2.0 is available and waits for your yes") {
		t.Fatalf("badge %v, note %q", s.nav[pageUpdate].badge, c.note.Text)
	}
	if !c.backBtn.Disabled() {
		t.Error("offers to go back from the built-in catalog")
	}
	c.review(editbackend.OpCatalogCheck, "")
	if c.link == nil || !s.sessionOpen() {
		t.Fatal("the backend holding the offer was closed before the answer")
	}
	for _, op := range link.ops() {
		if op == editbackend.OpCatalogUse {
			t.Fatal("used before the confirmation")
		}
	}
	link.catalog.Stored = nil
	confirmOpen(t, s)
	if got := lastRequest(t, link, editbackend.OpCatalogUse).Version; got != "1.2.0" {
		t.Errorf("used %q", got)
	}
	if c.link != nil || s.nav[pageUpdate].badge {
		t.Errorf("link %v, badge %v", c.link, s.nav[pageUpdate].badge)
	}
}

func TestCatalogCardUpToDateAndRollback(t *testing.T) {
	link := newFakeLink(true)
	link.catalog.InUse = "1.2.0"
	s, c := catalogShell(t, link)
	if c.backBtn.Disabled() || s.nav[pageUpdate].badge {
		t.Fatalf("back disabled %v, badge %v", c.backBtn.Disabled(), s.nav[pageUpdate].badge)
	}
	c.review(editbackend.OpCatalogCheck, "")
	if c.link != nil || c.checkBtn.Disabled() {
		t.Error("an answer without an offer must end the review")
	}
	s.trust.link = link
	c.review(editbackend.OpCatalogRollback, "")
	if c.link != nil {
		t.Error("started during another review")
	}
}
