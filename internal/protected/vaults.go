package protected

import (
	"errors"
	"os"
	"slices"
	"strings"

	log "github.com/sirupsen/logrus"

	"github.com/Virgula0/app-listener/internal/daemonconfig"
	"github.com/Virgula0/app-listener/internal/install"
)

type encryptionCheck interface {
	IsEncrypted(path string) (bool, error)
}

// LivePolicyPaths lists the paths whose fscrypt policies an orphan cleanup must keep: every catalog
// location and every vault of cfg. A policy left out is deleted, and its folder never unlocks again: cfg
// names what the catalog in use doesn't (a folder added by hand, an app a catalog rollback took away),
// its turned-off sections included.
func LivePolicyPaths(cfg *daemonconfig.Config, users []install.User) []string {
	paths := catalogPaths(users)
	for i := range cfg.Resources {
		// The policy of a grouped section is on its root.
		if r := &cfg.Resources[i]; !r.NoVault() {
			paths = append(paths, r.Path, r.EncryptionRootOrPath())
		}
	}
	return append(paths, turnedOffRoots(cfg)...)
}

// turnedOffRoots are the vaults of the sections cfg's text has turned off (install.TurnOffSections).
func turnedOffRoots(cfg *daemonconfig.Config) []string {
	var out []string
	for _, s := range install.ListTurnedOff(string(cfg.Raw)) {
		if s.Kind == install.SectionWatch {
			out = append(out, s.Key)
		}
	}
	return out
}

func catalogPaths(users []install.User) []string {
	candidates := install.Current().DiscoverForUsers(users)
	paths := make([]string, 0, len(candidates))
	for i := range candidates {
		paths = append(paths, candidates[i].Path)
	}
	return paths
}

// ScanEncryptedCatalogDirs re-scans the catalog for every local user (plus system entries) and
// returns the directories currently fscrypt-encrypted, mirroring what the installer would have
// picked.
func ScanEncryptedCatalogDirs(vault encryptionCheck) ([]string, error) {
	return ScanEncryptedVaults(vault, &daemonconfig.Config{})
}

// ScanEncryptedVaults is ScanEncryptedCatalogDirs plus the vaults only cfg names.
func ScanEncryptedVaults(vault encryptionCheck, cfg *daemonconfig.Config) ([]string, error) {
	users, err := install.ListUsers()
	if err != nil {
		return nil, err
	}
	return scanEncrypted(vault, cfg, users)
}

func scanEncrypted(vault encryptionCheck, cfg *daemonconfig.Config, users []install.User) ([]string, error) {
	encrypted, err := ExistingEncryptedDirs(vault, catalogPaths(users))
	if err != nil {
		return nil, err
	}
	var roots []string
	for i := range cfg.Resources {
		r := &cfg.Resources[i]
		if root := r.EncryptionRootOrPath(); r.NeedEncryption && !r.NoVault() && !slices.Contains(roots, root) {
			roots = append(roots, root)
		}
	}
	for _, root := range turnedOffRoots(cfg) {
		// A folder deleted since then is no vault any more.
		if _, err := os.Lstat(root); !errors.Is(err, os.ErrNotExist) && !slices.Contains(roots, root) {
			roots = append(roots, root)
		}
	}
	slices.Sort(roots) // a vault before what lies in it
	for _, root := range roots {
		// Anything in a vault reports the vault's policy: it is not one of its own.
		if slices.ContainsFunc(encrypted, func(p string) bool { return strings.HasPrefix(root+"/", p+"/") }) {
			continue
		}
		own, err := ExistingEncryptedDirs(vault, []string{root})
		if err != nil {
			return nil, err
		}
		encrypted = append(encrypted, own...)
	}
	if len(encrypted) == 0 {
		log.Info("no protected directory is encrypted")
	}
	return encrypted, nil
}
