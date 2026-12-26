package uninstall

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	log "github.com/sirupsen/logrus"
	"golang.org/x/sys/unix"

	"github.com/Virgula0/app-listener/cmd/functions/editprotected"
	"github.com/Virgula0/app-listener/internal/binledger"
	"github.com/Virgula0/app-listener/internal/fscrypt"
	inst "github.com/Virgula0/app-listener/internal/install"
	"github.com/Virgula0/app-listener/internal/safeio"
	"github.com/Virgula0/app-listener/internal/systemd"
	"github.com/Virgula0/app-listener/internal/systemdbus"
	"github.com/Virgula0/app-listener/internal/wizard"
)

// revertSystemFiles removes every file the installer deployed: the daemon unit, the legacy
// catalog-refresh unit and pacman/apt hooks an earlier install left, the binary at
// /usr/local/sbin, the PATH symlink, the desktop build and its symlink, /etc/app-listener/daemon.conf
// and the edit-protected password hash; keepGUI leaves the desktop build. Both units are disabled first (best effort) and systemd reloaded. /etc/app-listener itself stays: the master key lives there
// and only removeMasterKey deletes it.
func revertSystemFiles(keepGUI bool) error {
	for _, unit := range []string{systemd.DaemonServiceName, systemd.CatalogRefreshServiceName} {
		if err := systemdbus.Disable(unit); err != nil {
			log.Warnf("%v", err)
		}
	}

	// The PATH symlink must go before the binary it points to.
	systemd.RemoveBinSymlink()
	if keepGUI {
		log.Infof("keeping the desktop build at %s", systemd.GUIBinaryPath)
	} else if err := systemd.RemoveGUIBinary(); err != nil {
		return err
	}

	removed := 0
	for _, path := range append([]string{
		filepath.Join(systemd.SystemdDir, systemd.DaemonServiceName+".service"),
		systemd.InstallBinaryPath,
		systemd.SystemConfigPath,
		editprotected.LegacyHashFile,
		binledger.DefaultPath,
		binledger.JournalPath(binledger.DefaultPath),
		systemd.PinStatePath,
		systemd.TempGrantJournalPath,
	}, systemd.LegacyCatalogRefreshFiles()...) {
		if _, err := os.Lstat(path); os.IsNotExist(err) {
			continue
		}
		if err := os.Remove(path); err != nil {
			return fmt.Errorf("removing %s: %w", path, err)
		}
		log.Infof("removed %s", path)
		removed++
	}

	if err := systemd.SyncServices(inst.Current(), nil); err != nil {
		return err
	}
	dropped, err := removeSessionHooks()
	if err != nil {
		return err
	}
	removed += dropped

	// Stale runtime files from a crash that never cleaned them up.
	if err := os.Remove("/run/app-listener-daemon.pid"); err == nil {
		log.Info("removed stale /run/app-listener-daemon.pid")
	}
	if err := os.Remove(editprotected.ControlSocket); err == nil {
		log.Infof("removed stale %s", editprotected.ControlSocket)
	}

	if err := systemdbus.DaemonReload(); err != nil {
		return err
	}
	if removed == 0 {
		log.Info("no installed daemon files found")
	}
	log.Infof("reverted %d installed daemon file(s)", removed)
	return nil
}

// removeSessionHooks removes the login and OOM drop-ins and the Secret Service gate's bus policy and
// keyring drop-in, counting what it removed.
func removeSessionHooks() (int, error) {
	removed := 0
	for _, remove := range []func() (bool, error){systemd.RemoveLoginDropIn, systemd.RemoveOOMDropIn} {
		if dropped, err := remove(); err != nil {
			return removed, err
		} else if dropped {
			removed++
		}
	}
	if dropped, err := systemd.SyncSecretServiceFiles(false); err != nil {
		return removed, err
	} else if dropped {
		log.Infof("removed %s and %s", systemd.SecretBusPolicyFile, systemd.SecretKeyringDropIn)
		removed++
	}
	return removed, nil
}

// userSSHAgentUnit is one installed per-user ssh-agent unit (owned by the
// user it was installed for).
type userSSHAgentUnit struct {
	User inst.User
	Path string
}

// detectSSHAgentUnits finds per-user ssh-agent units the installer deployed:
// ~/.config/systemd/user/ssh-agent.service whose content matches a bundled unit (this release's or
// an earlier one's). Root is skipped (never installed for it); a differing unit isn't ours and is
// never touched.
func detectSSHAgentUnits() ([]userSSHAgentUnit, error) {
	users, err := inst.ListUsers()
	if err != nil {
		return nil, err
	}
	var units []userSSHAgentUnit
	for i := range users {
		u := &users[i]
		if u.UID == 0 {
			continue
		}
		path := inst.SSHAgentUnitPath(u.Home)
		if isInstallerSSHAgentUnit(path) {
			units = append(units, userSSHAgentUnit{User: *u, Path: path})
		}
	}
	return units, nil
}

// isInstallerSSHAgentUnit: the unit at path is one the installer deployed. A missing or modified
// unit isn't ours; the user's own unit is never touched.
func isInstallerSSHAgentUnit(path string) bool {
	data, err := os.ReadFile(path)
	return err == nil && inst.IsInstallerSSHAgentUnit(data)
}

// revertSSHAgents reverts the installer's per-user ssh-agent setup: one TUI confirmation (default
// no) precedes removing every detected unit, its default.target.wants symlink and the shell-rc
// SSH_AUTH_SOCK block. Blocks left for a user with no unit at all are dangling and go too.
func revertSSHAgents() error {
	units, err := detectSSHAgentUnits()
	if err != nil {
		return err
	}
	users, err := inst.ListUsers()
	if err != nil {
		return err
	}
	removing := map[string]bool{}
	for _, u := range units {
		removing[u.User.Name] = true
	}
	stale := staleRCUsers(users, removing)
	if len(units) > 0 {
		ok, err := wizard.ConfirmOnce(
			fmt.Sprintf("Remove the per-user ssh-agent units and shell SSH_AUTH_SOCK lines installed by the installer for %d user(s)?", len(units)),
			"Remove units")
		if err != nil {
			return err
		}
		if !ok {
			log.Info("ssh-agent units kept")
			return nil
		}
	}
	for _, u := range units {
		if err := removeSSHAgentUnit(u); err != nil {
			return err
		}
	}
	for i := range users {
		if removing[users[i].Name] || stale[users[i].Name] {
			if err := removeSSHAgentEnv(users[i], false); err != nil {
				return err
			}
		}
	}
	if len(units) == 0 {
		log.Info("no installer-provided ssh-agent units found")
		return nil
	}
	log.Infof("reverted %d ssh-agent unit(s)", len(units))
	return nil
}

// revertFacultatives reverts every optional setup the installer added.
func revertFacultatives() error {
	if err := revertSSHAgents(); err != nil {
		return err
	}
	if err := revertBunLaunchers(); err != nil {
		return err
	}
	if err := revertClaudePolicy(); err != nil {
		return err
	}
	for i := range inst.BrowserPolicies {
		if err := revertBrowserPolicy(&inst.BrowserPolicies[i]); err != nil {
			return err
		}
	}
	return nil
}

// revertBunLaunchers strips the installer's Bun launcher wrappers from every user's shell startup
// files. The private cache dir (~/.cache/app-listener/bun) is left in place: it holds only
// regenerable extractions and is no longer reserved once the daemon is gone.
func revertBunLaunchers() error {
	users, err := inst.ListUsers()
	if err != nil {
		return err
	}
	for i := range users {
		if err := removeBunLauncherEnv(users[i]); err != nil {
			return err
		}
	}
	return nil
}

// revertClaudePolicy removes the Claude Code managed-settings drop-in the installer wrote; one
// edited since stays.
func revertClaudePolicy() error {
	p := inst.ClaudePolicyPath(inst.ClaudeManagedDir)
	removed, kept, err := inst.RemoveClaudePolicy(inst.ClaudeManagedDir)
	switch {
	case err != nil:
		return fmt.Errorf("removing %s: %w", p, err)
	case removed:
		log.Infof("removed Claude Code managed settings %s", p)
	case kept:
		log.Warnf("%s was edited since the installer wrote it: left in place", p)
	}
	return nil
}

// revertBrowserPolicy takes the file:// block out of b's managed policy; a file edited since stays.
func revertBrowserPolicy(b *inst.BrowserPolicy) error {
	p := b.Path("/")
	removed, kept, err := b.Remove("/")
	switch {
	case err != nil:
		return fmt.Errorf("removing the file:// block from %s: %w", p, err)
	case removed:
		log.Infof("removed the %s file:// block from %s", b.Browser, p)
	case kept:
		log.Warnf("%s was edited since the installer wrote it, or no longer parses: left in place", p)
	}
	return nil
}

func removeBunLauncherEnv(u inst.User) error {
	files, err := inst.RemoveBunLauncherEnv(u)
	for _, f := range files {
		log.Infof("removed Bun launcher wrapper from %s", f)
	}
	if err != nil {
		return fmt.Errorf("reverting Bun launchers for %s: %w", u.Name, err)
	}
	return nil
}

// staleRCUsers returns the non-root users with no ssh-agent unit file at all and not being
// removed now: any SSH_AUTH_SOCK block of ours in their shell rc points at nothing. A user with a
// custom (non-sample) unit is excluded — the block may still serve it.
func staleRCUsers(users []inst.User, removing map[string]bool) map[string]bool {
	stale := map[string]bool{}
	for i := range users {
		u := users[i]
		if u.UID == 0 || removing[u.Name] {
			continue
		}
		unit := inst.SSHAgentUnitPath(u.Home)
		if _, err := os.Lstat(unit); os.IsNotExist(err) {
			stale[u.Name] = true
		}
	}
	return stale
}

// removeSSHAgentEnv strips the installer's SSH_AUTH_SOCK block from u's shell startup files and,
// unless keepSSHConfig (a guarded ~/.ssh), its AddKeysToAgent block from ~/.ssh/config.
func removeSSHAgentEnv(u inst.User, keepSSHConfig bool) error {
	remove := inst.RemoveSSHAgentEnv
	if keepSSHConfig {
		remove = inst.RemoveSSHAgentShellEnv
	}
	files, err := remove(u)
	for _, f := range files {
		log.Infof("removed SSH_AUTH_SOCK block from %s", f)
	}
	if err != nil {
		return fmt.Errorf("reverting SSH_AUTH_SOCK for %s: %w", u.Name, err)
	}
	return nil
}

// userSystemctl is systemd.UserCtl; tests replace it.
var userSystemctl = systemd.UserCtl

// removeSSHAgentUnit reverts one per-user unit: stops the agent it runs, removes the
// default.target.wants symlink (created by the installer instead of `systemctl --user enable`) and
// the unit file, then reloads the user's manager. Unreloaded, it keeps the deleted unit loaded until
// logout, and that unit's Restart= respawns a killed agent. Only on the user's choice to remove it.
func removeSSHAgentUnit(u userSSHAgentUnit) error {
	name := u.User.Name
	stopErr := userSystemctl(name, "stop", "ssh-agent.service")
	wants := filepath.Join(filepath.Dir(u.Path), "default.target.wants", "ssh-agent.service")
	if err := os.Remove(wants); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("removing symlink %s: %w", wants, err)
	}
	if err := os.Remove(u.Path); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("removing unit %s: %w", u.Path, err)
	}
	log.Infof("reverted ssh-agent unit for %s", name)
	restored := restoreCompetingAgents(u.User, filepath.Dir(u.Path))
	if err := userSystemctl(name, "daemon-reload"); err != nil {
		// No user manager (logged out): nothing runs the unit, and the next login won't load it.
		log.Infof("no running systemd user session for %s to reload; the unit is gone from its next login", name)
		log.Debugf("reloading %s's user manager: %v", name, err)
		return nil
	}
	if len(restored) > 0 {
		if err := userSystemctl(name, append([]string{"start"}, restored...)...); err != nil {
			log.Warnf("could not start %s for %s now: %v (it starts at the next login)", strings.Join(restored, ", "), name, err)
		}
	}
	if stopErr != nil {
		log.Warnf("could not stop %s's ssh-agent: %v; as %s run: systemctl --user stop ssh-agent", name, stopErr, name)
		return nil
	}
	log.Infof("stopped %s's ssh-agent and reloaded its systemd user manager", name)
	return nil
}

// restoreCompetingAgents unmasks the agent sockets the installer masked in u's unitDir
// (inst.AgentMaskRecord), each only while it is still a mask, and drops the record. The dir is
// resolved no-follow from the home: a symlinked parent must not steer root to the admin's masks.
func restoreCompetingAgents(u inst.User, unitDir string) []string {
	rel, err := filepath.Rel(u.Home, unitDir)
	if err != nil || strings.HasPrefix(rel, "..") {
		return nil
	}
	homeFD, err := unix.Open(u.Home, unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil
	}
	defer unix.Close(homeFD)
	dirFD, err := safeio.DescendNoFollow(homeFD, strings.Split(rel, string(filepath.Separator)), false, 0)
	if err != nil {
		return nil
	}
	defer unix.Close(dirFD)
	data, err := readFileAt(dirFD, inst.AgentMaskRecord)
	if err != nil {
		return nil
	}
	var restored []string
	buf := make([]byte, len(os.DevNull)+1)
	for _, unit := range inst.ParseAgentMaskRecord(data) {
		if n, rerr := unix.Readlinkat(dirFD, unit, buf); rerr != nil || string(buf[:n]) != os.DevNull {
			continue
		}
		if err := unix.Unlinkat(dirFD, unit, 0); err != nil {
			log.Warnf("unmasking %s for %s: %v", unit, u.Name, err)
			continue
		}
		restored = append(restored, unit)
	}
	_ = unix.Unlinkat(dirFD, inst.AgentMaskRecord, 0)
	if len(restored) > 0 {
		log.Infof("unmasked %s for %s", strings.Join(restored, ", "), u.Name)
	}
	return restored
}

// readFileAt reads dirFD/name, never through a symlink.
func readFileAt(dirFD int, name string) ([]byte, error) {
	fd, err := unix.Openat(dirFD, name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), name)
	defer f.Close()
	return io.ReadAll(f)
}

// removeMasterKey deletes the fscrypt master key and the directory if it becomes empty. Only after
// every intended decryption completed and only with --delete-key.
func removeMasterKey() error {
	return removeKeyAndEmptyDir(fscrypt.MasterKeyFile, systemd.SystemConfigDir)
}

// removeKeyAndEmptyDir deletes the key file and, if dir becomes empty, dir. An already-gone key is
// success; a non-empty dir (a stray operator file) is left.
func removeKeyAndEmptyDir(keyFile, dir string) error {
	if err := os.Remove(keyFile); err != nil {
		if os.IsNotExist(err) {
			log.Info("master key already gone")
			return nil
		}
		return fmt.Errorf("removing master key %s: %w", keyFile, err)
	}
	log.Infof("removed master key %s", keyFile)

	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil // directory already gone: nothing left to clean
		}
		return fmt.Errorf("reading %s: %w", dir, err)
	}
	if len(entries) == 0 {
		if err := os.Remove(dir); err != nil {
			return fmt.Errorf("removing empty %s: %w", dir, err)
		}
		log.Infof("removed empty %s", dir)
	}
	return nil
}
