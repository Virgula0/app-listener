package install

import (
	"slices"
	"strings"
	"testing"

	"github.com/Virgula0/app-listener/internal/daemonconfig"
)

func TestVaultServices(t *testing.T) {
	want := []ServiceUnit{{Name: "nordvpnd.service"}, {Name: "nordvpnd-killswitch.service", BootOnly: true}}
	conf := func(encrypted string) *daemonconfig.Config {
		cfg, err := daemonconfig.Parse([]byte("[watch /var/lib/nordvpn/data]\nneed_encryption: " + encrypted + "\n"))
		if err != nil {
			t.Fatal(err)
		}
		return cfg
	}
	if got := VaultServices(conf("true")); !slices.Equal(got, want) {
		t.Errorf("NordVPN's vault: %v, want %v", got, want)
	}
	if got := VaultServices(conf("false")); len(got) != 0 {
		t.Errorf("unencrypted, nothing is ever locked: %v", got)
	}
}

// systemd.SyncServices writes paths built from these names.
func TestCatalogServiceNames(t *testing.T) {
	for i := range Catalog {
		e := &Catalog[i]
		if len(e.Services) > 0 && !e.IsSystem() {
			t.Errorf("%s: a system service on a per-user location", e.Name)
		}
		for _, s := range e.Services {
			if !strings.HasSuffix(s.Name, ".service") || strings.ContainsAny(s.Name, "/@ ") {
				t.Errorf("%s: %q is not a plain service name", e.Name, s.Name)
			}
		}
	}
}
