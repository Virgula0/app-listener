package install

import (
	"github.com/Virgula0/app-listener/internal/daemonconfig"
	"github.com/Virgula0/app-listener/internal/fscrypt"
	inst "github.com/Virgula0/app-listener/internal/install"
)

// cleanOrphanedFscrypt removes fscrypt policy/protector metadata left by directories that no longer
// exist. The live set mirrors the installer's scope: every discoverable catalog dir, system entries
// and the final config resources. Runs before the daemon starts (see runInstall).
func cleanOrphanedFscrypt(cfg *daemonconfig.Config) error {
	users, err := inst.ListUsers()
	if err != nil {
		return err
	}
	return fscrypt.CleanOrphanedMetadata(orphanScanPaths(cfg, users))
}

// orphanScanPaths lists the paths whose policies stay live, NoVault resources left out.
func orphanScanPaths(cfg *daemonconfig.Config, users []inst.User) []string {
	var paths []string
	catalog := inst.Current().DiscoverForUsers(users)
	for i := range catalog {
		paths = append(paths, catalog[i].Path)
	}
	system := inst.Current().DiscoverSystem()
	for i := range system {
		paths = append(paths, system[i].Path)
	}
	for i := range cfg.Resources {
		r := &cfg.Resources[i]
		if r.NoVault() {
			continue
		}
		// Keep both the guarded watch path and its encryption root: grouped sections carry the
		// policy on the root, which must not be classified as orphaned.
		paths = append(paths, r.Path, r.EncryptionRootOrPath())
	}
	return paths
}
