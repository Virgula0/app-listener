// The `app-listener uninstall` command reverts the installer: refuses while the daemon runs,
// re-scans the catalog and daemon.conf for encrypted dirs, verifies the master key, asks per dir
// to decrypt permanently (default no), removes units/hook/binary/symlink/config, reverts
// sample-matching ssh-agent units after a separate confirmation, and deletes the key only with
// --delete-key.
package uninstall

import (
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"sync"

	log "github.com/sirupsen/logrus"
	"github.com/spf13/cobra"

	"github.com/Virgula0/app-listener/internal/backups"
	"github.com/Virgula0/app-listener/internal/catalogstore"
	"github.com/Virgula0/app-listener/internal/daemonconfig"
	"github.com/Virgula0/app-listener/internal/forensics"
	"github.com/Virgula0/app-listener/internal/fscrypt"
	"github.com/Virgula0/app-listener/internal/guard"
	inst "github.com/Virgula0/app-listener/internal/install"
	"github.com/Virgula0/app-listener/internal/protected"
	"github.com/Virgula0/app-listener/internal/systemd"
	"github.com/Virgula0/app-listener/internal/wizard"
)

// deleteKeyFlag removes the master key at the end; default false, since
// without it still-encrypted directories can never be unlocked again.
var deleteKeyFlag bool

// keepGUIFlag leaves the desktop build (systemd.GUIBinaryPath) installed.
var keepGUIFlag bool

// forensicsTooFlag deletes the forensics store without the question at the end.
var forensicsTooFlag bool

func init() {
	UninstallCmd.Flags().BoolVar(&deleteKeyFlag, "delete-key", false,
		"Also delete the fscrypt master key (without it, directories left encrypted can never be unlocked)")
	UninstallCmd.Flags().BoolVar(&keepGUIFlag, "keep-gui", false,
		"Keep the desktop build (/usr/local/sbin/app-listener-gui) and its PATH symlink")
	UninstallCmd.Flags().BoolVar(&forensicsTooFlag, "forensics-too", false,
		"Also delete the forensics data (datasets, findings, models) without asking")
}

var UninstallCmd = &cobra.Command{
	Use:   "uninstall",
	Short: "Remove the install: decrypt the directories you pick, remove the service",
	Long: `Revert what install did. Refused while the daemon runs. It re-scans the catalog
and daemon.conf for encrypted directories, checks each unlocks with the master key, decrypts
the ones you pick, then removes the service, binaries and config, and offers
to remove the ssh-agent setup, the forensics data and the migration backups.
The master key is kept unless --delete-key. --forensics-too deletes the
forensics data without asking.`,
	Args: cobra.NoArgs,
	RunE: runUninstall,
}

// runUninstall drives the whole uninstall flow.
func runUninstall(cmd *cobra.Command, args []string) error {
	return run(Request{DeleteKey: deleteKeyFlag, KeepGUI: keepGUIFlag, ForensicsToo: forensicsTooFlag})
}

// Request is one uninstall: the --delete-key, --keep-gui and --forensics-too choices. Facultatives
// runs `uninstall facultatives` instead, which leaves the rest of the install (and the daemon) alone.
type Request struct {
	DeleteKey, KeepGUI, ForensicsToo, Facultatives bool
}

var runMu sync.Mutex

// RunWith uninstalls with every prompt on ui: the desktop GUI's uninstaller. One run at a time:
// wizard.Use is process-wide.
func RunWith(ui wizard.UI, req Request) error {
	if !runMu.TryLock() {
		return errors.New("an uninstall is already in progress")
	}
	defer runMu.Unlock()
	defer wizard.Use(ui)()
	return run(req)
}

func run(req Request) error {
	if os.Geteuid() != 0 {
		return errors.New("uninstall must be run as root: sudo app-listener uninstall")
	}
	catalogstore.UseActive()
	if req.Facultatives {
		return removeFacultatives()
	}
	return uninstallAll(req)
}

func uninstallAll(req Request) error {

	// The daemon guards the very dirs being decrypted/deleted; refuse while
	// it lives instead of stopping it — nothing gets re-enabled afterwards.
	wizard.Stage("Checking the daemon is stopped")
	if err := protected.RequireDaemonStopped(); err != nil {
		return err
	}
	// A clean stop leaves the runtime sections guarded for a next start that won't come.
	if err := guard.RetireHandover(guard.ResolvePinBase(guard.DefaultPinMount)); err != nil {
		log.Warnf("retiring the stopped daemon's runtime-section guards: %v (they go at the next reboot)", err)
	}
	cfg, err := loadVaults(systemd.SystemConfigPath)
	if err != nil {
		return err
	}
	// First: an uninstall interrupted past this point leaves a system the wizard may resume.
	if certErr := protected.RemoveInstallCert(); certErr != nil {
		return certErr
	}

	vault := fscrypt.New()

	wizard.Stage("Decrypting")
	var paused systemd.ServicePause
	defer paused.Resume()
	stillEncrypted, err := decryptStep(vault, cfg, &paused)
	if err != nil {
		return err
	}
	deleteKey := req.DeleteKey
	if deleteKey && len(stillEncrypted) > 0 {
		if deleteKey, err = confirmKeyDeletion(stillEncrypted); err != nil {
			return err
		}
	}

	// Scan for migration backups while daemon.conf still exists (it names manual dirs the catalog
	// doesn't); the prompt runs at the end, after revertSystemFiles.
	cleanup, err := findCleanup()
	if err != nil {
		return err
	}

	wizard.Stage("Reverting the per-user setup")
	if err := revertFacultatives(); err != nil {
		return err
	}

	wizard.Stage("Removing the installed files")
	if err := revertSystemFiles(req.KeepGUI); err != nil {
		return err
	}

	if deleteKey {
		if err := removeMasterKey(); err != nil {
			return err
		}
	} else {
		log.Infof("keeping the fscrypt master key at %s (pass --delete-key to remove it)", fscrypt.MasterKeyFile)
	}

	if err := cleanup.offer(req.ForensicsToo); err != nil {
		return err
	}
	log.Info("uninstall complete")
	return nil
}

// loadVaults reads daemon.conf, the only place naming the vaults outside the catalog; nil when there is
// none. One that can't be read stops the uninstall, which would delete it.
func loadVaults(path string) (*daemonconfig.Config, error) {
	cfg, err := daemonconfig.Load(path)
	switch {
	case errors.Is(err, os.ErrNotExist):
		return nil, nil
	case err != nil:
		return nil, fmt.Errorf("%s says which folders are encrypted, and can't be read: %w", path, err)
	}
	return cfg, nil
}

// offerBackupCleanup asks at the end whether to delete the .app_listener.backup dirs the migration
// left. They're plain unencrypted copies, usually pointless but harmless to keep, so the user
// chooses (all preselected, one confirmation).
func offerBackupCleanup(entries []backups.Backup) error {
	if len(entries) == 0 {
		return nil
	}
	entries, err := backups.Select(entries,
		"Migration backups found — select the ones to delete",
		"Left by the install-time fscrypt migration: plain, unencrypted copies of the original directories. All are preselected; unselect any you want to keep.")
	if err != nil {
		return err
	}
	if len(entries) == 0 {
		log.Info("keeping all migration backups")
		return nil
	}
	ok, err := wizard.ConfirmOnce(fmt.Sprintf("Delete %d selected backup(s) permanently?", len(entries)), "Delete all")
	if err != nil {
		return err
	}
	if !ok {
		log.Info("keeping all migration backups")
		return nil
	}
	if err := backups.Delete(entries); err != nil {
		return err
	}
	log.Infof("deleted %d migration backup(s)", len(entries))
	return nil
}

// cleanupCandidates: what the end of the uninstall offers to delete.
type cleanupCandidates struct {
	backups   []backups.Backup
	leftovers []string
}

func (c cleanupCandidates) offer(forensicsToo bool) error {
	wizard.Stage("Cleaning up the forensics data")
	if err := offerForensicsCleanup(forensics.Dir, forensicsToo); err != nil {
		return err
	}
	wizard.Stage("Cleaning up backups")
	if err := offerBackupCleanup(c.backups); err != nil {
		return err
	}
	return offerLeftoverCleanup(c.leftovers)
}

func findCleanup() (cleanupCandidates, error) {
	found, err := backups.Find()
	if err != nil {
		return cleanupCandidates{}, err
	}
	leftovers, err := backups.FindLeftovers()
	return cleanupCandidates{backups: found, leftovers: leftovers}, err
}

// offerLeftoverCleanup offers to delete the ciphertext trees a decryption couldn't (default: yes).
// Their plaintext is already in place; a tree that still won't go is only warned about.
func offerLeftoverCleanup(leftovers []string) error {
	if len(leftovers) == 0 {
		return nil
	}
	ok, err := wizard.Confirm(wizard.Question{
		Title: fmt.Sprintf("Delete %d encrypted leftover(s) of decrypted directories?", len(leftovers)),
		Description: "Encrypted originals the decryption swapped out but could not delete. The plaintext " +
			"is already in place: they hold no data you need.\n  " + strings.Join(leftovers, "\n  "),
		Affirmative: "Delete",
		Negative:    "Keep",
		Default:     true,
	})
	if err != nil || !ok {
		return err
	}
	for _, p := range leftovers {
		if err := fscrypt.RemoveLeftover(p); err != nil {
			log.Warnf("could not delete %s: %v", p, err)
			continue
		}
		log.Infof("deleted %s", p)
	}
	return nil
}

// confirmKeyDeletion asks before --delete-key locks the still-encrypted dirs forever (default: keep).
func confirmKeyDeletion(stillEncrypted []string) (bool, error) {
	del, err := wizard.Confirm(wizard.Question{
		Title: fmt.Sprintf("Delete the master key although %d directory(ies) stay encrypted?", len(stillEncrypted)),
		Description: "Without the key these can never be unlocked again:\n  " +
			strings.Join(stillEncrypted, "\n  "),
		Affirmative: "Delete the key",
		Negative:    "Keep the key",
	})
	if err != nil {
		return false, err
	}
	if !del {
		log.Infof("keeping the fscrypt master key at %s: directories stay encrypted", fscrypt.MasterKeyFile)
	}
	return del, nil
}

// decryptStep scans for the fscrypt-encrypted dirs of the catalog and cfg, verifies the master key against each, asks
// per dir whether to decrypt permanently, decrypts the confirmed ones and cleans the fscrypt
// metadata they orphan; it returns the dirs left encrypted. No-op when nothing is encrypted. The
// services using a decrypted dir are left in paused.
func decryptStep(vault *fscrypt.Vault, cfg *daemonconfig.Config, paused *systemd.ServicePause) ([]string, error) {
	known := cfg
	if known == nil {
		known = &daemonconfig.Config{}
	}
	encrypted, scanErr := protected.ScanEncryptedVaults(vault, known)
	if scanErr != nil {
		return nil, scanErr
	}
	if len(encrypted) == 0 {
		return nil, nil
	}
	if verifyErr := protected.VerifyEncryptedKeys(vault, encrypted); verifyErr != nil {
		return nil, verifyErr
	}
	toDecrypt, pickErr := pickDirsToDecrypt(encrypted)
	if pickErr != nil {
		return nil, pickErr
	}
	kept := slices.DeleteFunc(slices.Clone(encrypted), func(p string) bool { return slices.Contains(toDecrypt, p) })
	if err := paused.Stop(toDecrypt...); err != nil {
		return nil, err
	}
	if decErr := decryptDirectories(vault, toDecrypt); decErr != nil {
		return nil, decErr
	}
	if len(toDecrypt) == 0 {
		return kept, nil
	}
	log.Infof("permanently decrypted %d directory(ies)", len(toDecrypt))
	// Decrypted dirs left orphaned /.fscrypt metadata behind; remove it
	// while keeping the still-encrypted directories' metadata.
	return kept, cleanOrphanedMetadata(cfg)
}

// pickDirsToDecrypt confirms permanent decryption per encrypted dir (default: no).
func pickDirsToDecrypt(encrypted []string) ([]string, error) {
	var toDecrypt []string
	for _, path := range encrypted {
		answer, err := askDecrypt(path)
		if err != nil {
			return nil, err
		}
		if !answer {
			log.Infof("%s stays encrypted", path)
			continue
		}
		toDecrypt = append(toDecrypt, path)
	}
	return toDecrypt, nil
}

// askDecrypt shows path's permanent-decryption confirmation (default: no).
func askDecrypt(path string) (bool, error) {
	return wizard.Confirm(wizard.Question{
		Title:       fmt.Sprintf("Permanently remove fscrypt encryption from %s?", path),
		Description: "The directory remains readable, but the encryption — and its confidentiality — is permanently removed.",
		Affirmative: "Decrypt & unprotect",
		Negative:    "Keep encrypted",
	})
}

// decryptDirectories decrypts each dir behind a progress bar, failing
// fatally on the first error (dir stays encrypted; plaintext copy discarded).
func decryptDirectories(vault *fscrypt.Vault, toDecrypt []string) error {
	if len(toDecrypt) == 0 {
		return nil
	}
	for _, path := range toDecrypt {
		log.Infof("decrypting %s ...", path)
		err := wizard.WithBottomBar(func(bar *wizard.BottomBar) error {
			return vault.DecryptWithProgress(path, func(copied, total int64) {
				fraction := 0.0
				if total > 0 {
					fraction = float64(copied) / float64(total)
				}
				bar.Set(fmt.Sprintf("Decrypting %s", path), fraction)
			})
		})
		if err != nil {
			return fmt.Errorf("fatal: %v", err)
		}
		log.Infof("%s is no longer encrypted", path)
	}
	return nil
}

// cleanOrphanedMetadata removes policy/protector metadata orphaned by the just-decrypted dirs,
// scoped like the installer (protected.LivePolicyPaths); only app-listener-key-* pairs are deleted.
func cleanOrphanedMetadata(cfg *daemonconfig.Config) error {
	if cfg == nil {
		log.Info("no daemon.conf to tell which other folders are encrypted: leaving the fscrypt metadata in place")
		return nil
	}
	users, err := inst.ListUsers()
	if err != nil {
		return err
	}
	return fscrypt.CleanOrphanedMetadata(protected.LivePolicyPaths(cfg, users))
}
