package install

import (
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

// AllServices are the units of every catalog entry.
func AllServices() []ServiceUnit {
	var out []ServiceUnit
	for i := range Catalog {
		out = append(out, Catalog[i].Services...)
	}
	return out
}

// ServicesAt are the units reading one of paths, each an entry's location.
func ServicesAt(paths ...string) []ServiceUnit {
	var out []ServiceUnit
	for i := range Catalog {
		if slices.ContainsFunc(Catalog[i].AbsPaths, func(p string) bool { return slices.Contains(paths, p) }) {
			out = append(out, Catalog[i].Services...)
		}
	}
	return out
}

// VaultServices are the units reading a vault cfg has the daemon unlock.
func VaultServices(cfg *daemonconfig.Config) []ServiceUnit {
	var roots []string
	for i := range cfg.Resources {
		if cfg.Resources[i].NeedEncryption {
			roots = append(roots, cfg.Resources[i].EncryptionRootOrPath())
		}
	}
	return ServicesAt(roots...)
}
