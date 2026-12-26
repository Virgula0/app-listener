package install

import (
	"slices"
	"testing"

	"github.com/Virgula0/app-listener/internal/daemonconfig"
)

func TestCatalogIDs(t *testing.T) {
	seen := map[string]bool{}
	for _, e := range Current().Entries() {
		if e.ID == "" || seen[e.ID] {
			t.Errorf("%s: id %q is empty or taken", e.Name, e.ID)
		}
		seen[e.ID] = true
	}
	for i := range BrowserPolicies {
		if Current().Entry(BrowserPolicies[i].Entry) == nil {
			t.Errorf("%s: no entry %q", BrowserPolicies[i].Browser, BrowserPolicies[i].Entry)
		}
	}
}

// A catalog with an unknown hook is refused; the hook alone would still grant nothing: no script path
// to run, no units, and a refused location.
func TestUnknownHooksFailClosed(t *testing.T) {
	e := CandidateDir{ID: "x", AbsPaths: []string{"/x"}, Maintainer: "nope", Services: "nope", ConfigInputs: "nope"}
	for _, bad := range []CandidateDir{{Maintainer: "nope"}, {Services: "nope"}, {ConfigInputs: "nope"}} {
		if _, err := NewCatalog([]CandidateDir{bad}); err == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
	if got := e.ExpandMaintainer("u", "/home/u"); got != "" {
		t.Errorf("maintainer = %q", got)
	}
	if got := (&Catalog{entries: []CandidateDir{e}}).ServicesAt("/x"); len(got) != 0 {
		t.Errorf("services = %v", got)
	}
	if e.vetConfigInputs("/x") == nil {
		t.Error("the location was not refused")
	}
}

func TestLaunchRulesAreCopies(t *testing.T) {
	cat, err := NewCatalog([]CandidateDir{{ID: "x", Whitelist: map[string][]string{"/usr/bin/x": nil}, OwnMounts: true,
		LaunchRules: map[string][]daemonconfig.LaunchRule{"x": {deny("a")}}}})
	if err != nil {
		t.Fatal(err)
	}
	cat.LaunchRules("x")[0].Warn = true
	got := cat.LaunchRules("x")
	if len(got) != 2 || got[0].Warn || !got[1].OwnMounts {
		t.Errorf("rules = %+v", got)
	}
	if slices.ContainsFunc(cat.LaunchRules("y"), func(r daemonconfig.LaunchRule) bool { return r.OwnMounts }) {
		t.Error("the exemption reaches another basename")
	}
}
