package install

import (
	"fmt"
	"strings"

	log "github.com/sirupsen/logrus"

	"github.com/Virgula0/app-listener/internal/daemonconfig"
	inst "github.com/Virgula0/app-listener/internal/install"
	"github.com/Virgula0/app-listener/internal/wizard"
)

// browserPolicyRoot is where the policy paths start; tests point it elsewhere.
var browserPolicyRoot = "/"

// entryConfigured reports whether cfg guards the catalog entry name for any of users.
func entryConfigured(cfg *daemonconfig.Config, users []inst.User, name string) bool {
	for i := range inst.Catalog {
		if inst.Catalog[i].Name != name {
			continue
		}
		for j := range users {
			if bunEntryConfigured(cfg, &inst.Catalog[i], users[j]) {
				return true
			}
		}
	}
	return false
}

// entryPresent reports whether the catalog entry name is configured in cfg or found in a user's home.
func entryPresent(cfg *daemonconfig.Config, users []inst.User, name string) bool {
	if entryConfigured(cfg, users, name) {
		return true
	}
	for i := range users {
		cands := inst.Discover(users[i])
		for j := range cands {
			if cands[j].Entry.Name == name {
				return true
			}
		}
	}
	return false
}

// browserPolicyLabel names what the policy blocks and where.
func browserPolicyLabel(b *inst.BrowserPolicy) string {
	return fmt.Sprintf("Block file:// in %s for every user: %s", b.Browser, b.Path(browserPolicyRoot))
}

// browserPolicyOffer is b unless its policy is installed or an organization's would be overridden
// (logged).
func browserPolicyOffer(b *inst.BrowserPolicy) bool {
	if b.Installed(browserPolicyRoot) {
		return false
	}
	conflicts, err := b.Conflicts(browserPolicyRoot)
	switch {
	case err != nil:
		log.Warnf("%s file:// policy not offered: reading its managed policies: %v", b.Browser, err)
	case len(conflicts) > 0:
		log.Infof("%s file:// policy not offered: %s already lets file:// through", b.Browser,
			strings.Join(conflicts, ", "))
	default:
		return true
	}
	return false
}

// offerBrowserPolicies is the wizard's question, asked once the daemon is deployed for the browsers
// cfg guards. The install is complete by then, so a failure only warns.
func offerBrowserPolicies(cfg *daemonconfig.Config) error {
	users, err := inst.ListUsers()
	if err != nil {
		return err
	}
	var offered []*inst.BrowserPolicy
	var paths []string
	for i := range inst.BrowserPolicies {
		b := &inst.BrowserPolicies[i]
		if entryConfigured(cfg, users, b.Entry) && browserPolicyOffer(b) {
			offered = append(offered, b)
			paths = append(paths, "  "+b.Path(browserPolicyRoot))
		}
	}
	if len(offered) == 0 {
		return nil
	}
	set, err := wizard.Confirm(wizard.Question{
		Title: "Block file:// URLs in the guarded browsers?",
		Description: "A browser handed a file:// URL of a file in its guarded profile shows it, or downloads it\n" +
			"to an unguarded folder: on its command line or, with no new process at all, over a running\n" +
			"browser's remote socket. The guard can't tell that read from the browser's own. This writes\n" +
			"each browser's managed policy, for every user, blocking every file:// URL:\n" +
			strings.Join(paths, "\n") + "\n" +
			"Those browsers then open no local file (drag and drop, Ctrl+O, a saved page or PDF).\n" +
			"`app-listener uninstall facultatives` removes it.",
		Affirmative: "Block it",
		Negative:    skipLabel,
		Default:     true,
	})
	if err != nil {
		return err
	}
	if !set {
		log.Info("skipping the browser file:// policies: a whitelisted browser can still be handed a " +
			"file:// URL of its profile (`app-listener install facultatives` adds them later)")
		return nil
	}
	for _, b := range offered {
		if err := installBrowserPolicy(b); err != nil {
			log.Warnf("the %s file:// policy was not written: %v", b.Browser, err)
		}
	}
	return nil
}

func installBrowserPolicy(b *inst.BrowserPolicy) error {
	if err := b.Install(browserPolicyRoot); err != nil {
		return err
	}
	log.Infof("%s blocks file:// URLs: %s (restart a running %s to apply it)", b.Browser,
		b.Path(browserPolicyRoot), b.Browser)
	return nil
}
