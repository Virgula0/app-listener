package install

import (
	"github.com/Virgula0/app-listener/internal/daemonconfig"
	"github.com/Virgula0/app-listener/internal/fscrypt"
	inst "github.com/Virgula0/app-listener/internal/install"
	"github.com/Virgula0/app-listener/internal/protected"
)

// cleanOrphanedFscrypt removes fscrypt policy/protector metadata left by directories that no longer
// exist. The live set mirrors the installer's scope: every discoverable catalog dir, system entries
// and the final config resources. Runs before the daemon starts (see runInstall).
func cleanOrphanedFscrypt(cfg *daemonconfig.Config) error {
	users, err := inst.ListUsers()
	if err != nil {
		return err
	}
	return fscrypt.CleanOrphanedMetadata(protected.LivePolicyPaths(cfg, users))
}
