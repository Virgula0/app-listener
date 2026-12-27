package install

import (
	"maps"
	"slices"

	"github.com/Virgula0/app-listener/internal/daemonconfig"
)

// ServiceUnit is a systemd service that reads an entry's location. Its vault is locked until the
// daemon has started and can't be locked again while the service holds files open, so systemd orders
// the two (systemd.SyncServices).
type ServiceUnit struct {
	// Name is the unit's full name. Never from daemon.conf: root writes and starts units by it.
	Name string
	// BootOnly: a one-shot that must run after the unlock and holds nothing open: ordered, never stopped.
	BootOnly bool
}

// AllServices are the units of every services hook, whatever the catalog uses: what an earlier
// catalog had systemd order is still found and undone.
func AllServices() []ServiceUnit {
	var out []ServiceUnit
	for _, hook := range slices.Sorted(maps.Keys(serviceHooks)) {
		out = append(out, serviceHooks[hook]...)
	}
	return out
}

// ServicesAt are the units reading one of paths, each an entry's location.
func (cat *Catalog) ServicesAt(paths ...string) []ServiceUnit {
	var out []ServiceUnit
	for i := range cat.entries {
		e := &cat.entries[i]
		if slices.ContainsFunc(e.AbsPaths, func(p string) bool { return slices.Contains(paths, p) }) {
			out = append(out, serviceHooks[e.Services]...)
		}
	}
	return out
}

// VaultServices are the units reading a vault cfg has the daemon unlock.
func (cat *Catalog) VaultServices(cfg *daemonconfig.Config) []ServiceUnit {
	var roots []string
	for i := range cfg.Resources {
		if cfg.Resources[i].NeedEncryption {
			roots = append(roots, cfg.Resources[i].EncryptionRootOrPath())
		}
	}
	return cat.ServicesAt(roots...)
}
