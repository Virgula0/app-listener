package install

import (
	"slices"
	"testing"

	"github.com/Virgula0/app-listener/internal/daemonconfig"
)

// Code that names an entry, or a directory one guards, must find it in the catalog.
func TestCatalogNamesWhatCodeUses(t *testing.T) {
	for i := range BrowserPolicies {
		if id := BrowserPolicies[i].Entry; !slices.Contains(requiredEntries, id) {
			t.Errorf("%s: %q is not a required entry", BrowserPolicies[i].Browser, id)
		}
	}
	if e := Current().Entry("ssh-agent-socket"); e == nil || e.RuntimeDir != SSHAgentRuntimeDir {
		t.Errorf("no entry guards the ssh-agent unit's %s: %+v", SSHAgentRuntimeDir, e)
	}
	if e := Current().Entry("gnome-keyring-sockets"); e == nil || e.Whitelist[SecretProvider] == nil {
		t.Errorf("the Secret Service provider %s can't bind its sockets: %+v", SecretProvider, e)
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
