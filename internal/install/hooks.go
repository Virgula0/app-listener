package install

import "fmt"

// Hooks are what root runs or writes for an entry: a script, systemd units, a config parser. An
// entry names one by id and never carries it, so catalog data can turn on only what this binary ships.
const (
	HookSteam     = "steam"
	HookNordVPN   = "nordvpn"
	HookSSHConfig = "ssh-config"
)

// maintainerHooks: home-relative launcher scripts (CandidateDir.Maintainer).
var maintainerHooks = map[string]string{HookSteam: ".local/share/Steam/steam.sh"}

// serviceHooks: the units reading an entry's location (CandidateDir.Services).
var serviceHooks = map[string][]ServiceUnit{
	// The kill switch runs before the network is up, so the network waits for the unlock too: started
	// earlier it can't read its settings and leaves the boot unprotected.
	HookNordVPN: {{Name: "nordvpnd.service"}, {Name: "nordvpnd-killswitch.service", BootOnly: true}},
}

// configInputHooks: what of a location the app parses as configuration (CandidateDir.ConfigInputs).
var configInputHooks = map[string]func(location string) (map[string]bool, error){HookSSHConfig: sshConfigInputs}

// checkHooks refuses an entry naming a hook this binary doesn't have.
func (c *CandidateDir) checkHooks() error {
	if _, ok := maintainerHooks[c.Maintainer]; c.Maintainer != "" && !ok {
		return fmt.Errorf("%s: unknown maintainer hook %q", c.ID, c.Maintainer)
	}
	if _, ok := serviceHooks[c.Services]; c.Services != "" && !ok {
		return fmt.Errorf("%s: unknown services hook %q", c.ID, c.Services)
	}
	if _, ok := configInputHooks[c.ConfigInputs]; c.ConfigInputs != "" && !ok {
		return fmt.Errorf("%s: unknown config inputs hook %q", c.ID, c.ConfigInputs)
	}
	return nil
}
