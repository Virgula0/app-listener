// Package systemd centralizes the systemd integration and installed-binary
// lifecycle shared by install/uninstall/update: file locations, unit
// stop/enable/start/verify and /usr/local/bin PATH symlink management.
package systemd

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	log "github.com/sirupsen/logrus"

	"github.com/Virgula0/app-listener/internal/daemonconfig"
	"github.com/Virgula0/app-listener/internal/fscrypt"
	"github.com/Virgula0/app-listener/internal/protected"
)

const (
	// InstallBinaryPath is where the service unit expects the binary.
	InstallBinaryPath = "/usr/local/sbin/app-listener"
	// BinSymlinkPath exposes the binary as app-listener: /usr/local/bin is
	// in every user's default PATH, /usr/local/sbin normally is not.
	BinSymlinkPath = "/usr/local/bin/app-listener"
	// GUIBinaryPath and GUISymlinkPath are the desktop (fyne) build, deployed next to the daemon by
	// the GUI's installer and kept on the daemon's release by update. Never the service binary.
	GUIBinaryPath  = "/usr/local/sbin/app-listener-gui"
	GUISymlinkPath = "/usr/local/bin/app-listener-gui"
	// SystemConfigDir and SystemConfigPath hold the installed daemon config.
	SystemConfigDir  = "/etc/app-listener"
	SystemConfigPath = "/etc/app-listener/daemon.conf"
	// PinStatePath and TempGrantJournalPath are daemon state (cmd/functions/daemon pinstate.go,
	// tempjournal.go) that uninstall removes.
	PinStatePath         = "/etc/app-listener/pin-state.json"
	TempGrantJournalPath = "/etc/app-listener/temp-grants.json"
	// SystemdDir is the system unit directory.
	SystemdDir = "/etc/systemd/system"
	// DaemonServiceName is the systemd unit name (without .service).
	DaemonServiceName = "app-listener-daemon"

	// Legacy catalog-refresh triggers, superseded by the daemon's own catalog watch: earlier
	// installers deployed them; install, update and uninstall remove them (RemoveLegacyCatalogRefresh).
	PacmanHooksDir            = "/etc/pacman.d/hooks"
	PacmanHookName            = "50-app-listener-reload.hook"
	AptHooksDir               = "/etc/apt/apt.conf.d"
	AptHookName               = "95app-listener-reload"
	CatalogRefreshServiceName = "app-listener-catalog-refresh"
)

// LegacyCatalogRefreshFiles are the files an earlier installer deployed for the legacy refresh.
func LegacyCatalogRefreshFiles() []string {
	return []string{
		filepath.Join(SystemdDir, CatalogRefreshServiceName+".service"),
		filepath.Join(PacmanHooksDir, PacmanHookName),
		filepath.Join(AptHooksDir, AptHookName),
	}
}

// RemoveLegacyCatalogRefresh disables the boot-time refresh unit and deletes it and the
// package-manager hooks an earlier install deployed. The daemon refreshes its catalog itself now;
// a hook left behind would stop the daemon (non-live) or race it on every package transaction.
// The caller reloads systemd.
func RemoveLegacyCatalogRefresh() error {
	unit := filepath.Join(SystemdDir, CatalogRefreshServiceName+".service")
	if _, err := os.Lstat(unit); err == nil {
		if err := RunCmd("systemctl", "disable", CatalogRefreshServiceName); err != nil {
			log.Warnf("systemctl disable %s failed: %v", CatalogRefreshServiceName, err)
		}
	}
	return removeLegacy(LegacyCatalogRefreshFiles())
}

// dropLegacyCatalogRefresh is RemoveLegacyCatalogRefresh for a binary deploy: only logged on
// failure, since the new binary is already in place and the daemon must still come back up.
func dropLegacyCatalogRefresh() {
	if err := RemoveLegacyCatalogRefresh(); err != nil {
		log.Warnf("%v — remove it by hand", err)
	}
}

func removeLegacy(paths []string) error {
	for _, path := range paths {
		if err := os.Remove(path); err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return fmt.Errorf("removing the legacy catalog refresh %s: %w", path, err)
		}
		log.Infof("removed %s: the daemon now refreshes its catalog itself", path)
	}
	return nil
}

const (
	daemonEnabledState = "enabled"
	daemonActiveState  = "active"
)

// StopDaemonIfRunning cleanly stops an active unit (the caller re-enables it) and fatally refuses
// daemons running outside systemd; afterwards the installed config's resources are verified locked.
func StopDaemonIfRunning() error {
	if strings.TrimSpace(SystemctlOutput("is-active", DaemonServiceName)) == daemonActiveState {
		log.Infof("daemon is running under systemd: stopping it ...")
		if err := RunCmd("systemctl", "stop", "--no-block", DaemonServiceName); err != nil {
			return fmt.Errorf("stopping %s: %w", DaemonServiceName, err)
		}
		if err := waitDaemonStopped(func() string { active, _ := DaemonUnitState(); return active },
			func() (*protected.LockdownStatus, error) {
				return protected.ReadLockdownStatus(protected.LockdownStatusPath)
			},
			func(msg string) { log.Warn(msg) }, func() { time.Sleep(stopPollInterval) }); err != nil {
			return fmt.Errorf("stopping %s: %w", DaemonServiceName, err)
		}
		// The lock check reads a key removed with files still open as locked: no daemon may remain.
		if pids, err := protected.FindDaemonProcesses("/proc"); err != nil {
			return fmt.Errorf("scanning for a running daemon process: %w", err)
		} else if len(pids) > 0 {
			return fmt.Errorf("fatal: %s is inactive but daemon process(es) %v still run: wait for them to "+
				"exit, then re-run", DaemonServiceName, pids)
		}
		log.Infof("daemon stopped")
		return VerifyInstalledResourcesLocked()
	}
	pids, err := protected.FindDaemonProcesses("/proc")
	if err != nil {
		return fmt.Errorf("scanning for a running daemon process: %w", err)
	}
	if len(pids) > 0 {
		return fmt.Errorf("fatal: the daemon is running outside systemd (pid(s) %v) — stop it first, e.g. kill %d", pids, pids[0])
	}
	log.Info("daemon is not running: nothing to stop")
	return nil
}

// VerifyInstalledResourcesLocked loads the installed config and checks every encrypted resource is
// keyless: the daemon exits only after its lockdown, so a violation means it was killed and
// continuing would leave trees unguarded.
func VerifyInstalledResourcesLocked() error {
	if _, err := os.Stat(SystemConfigPath); os.IsNotExist(err) {
		log.Debug("no installed config yet: nothing to verify")
		return nil
	}
	cfg, err := daemonconfig.Load(SystemConfigPath)
	if err != nil {
		return fmt.Errorf("cannot verify the stopped daemon's lockdown: parsing %s: %w — stop any stray daemon process and close files in the watched directories first", SystemConfigPath, err)
	}
	return VerifyResourcesLocked(cfg.Resources, fscrypt.New().IsProvisioned)
}

// VerifyResourcesLocked errors if any encrypted resource is still provisioned. Grouped resources
// share one vault keyed on the encryption root, so state is checked once per root, not per watch
// sub-path.
func VerifyResourcesLocked(resources []daemonconfig.Resource, provisioned func(string) (bool, error)) error {
	var unlocked []string
	seen := make(map[string]bool)
	for i := range resources {
		r := &resources[i]
		if !r.NeedEncryption {
			continue
		}
		root := r.EncryptionRootOrPath()
		if seen[root] {
			continue
		}
		seen[root] = true
		provisionedNow, err := provisioned(root)
		if err != nil {
			return fmt.Errorf("checking lock state of %s: %w", root, err)
		}
		if provisionedNow {
			unlocked = append(unlocked, root)
		}
	}
	if len(unlocked) > 0 {
		return fmt.Errorf("fatal: the daemon exited with %d directory(ies) still unlocked: %v — its lockdown did not run or could not finish. Close every file in these directories (lsof +D <dir>, fuser -v <dir>) and re-run the installer",
			len(unlocked), unlocked)
	}
	return nil
}

// RunCmd runs a command, wrapping errors with the combined output.
func RunCmd(prog string, args ...string) error {
	cmd := exec.CommandContext(context.Background(), prog, args...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s %s: %w\n%s", prog, strings.Join(args, " "), err, out)
	}
	return nil
}

// UserCtl runs systemctl on user's own service manager (systemctl --user --machine=<user>@), which
// fails when the user has no running session.
func UserCtl(user string, args ...string) error {
	return RunCmd("systemctl", append([]string{"--user", "--machine=" + user + "@"}, args...)...)
}

// SystemctlOutput runs a read-only systemctl query (trimmed, "" on failure).
func SystemctlOutput(args ...string) string {
	cmd := exec.CommandContext(context.Background(), "systemctl", args...)
	out, err := cmd.Output()
	if err != nil {
		return ""
	}
	return string(out)
}

// IsDaemonActive reports whether the unit is active (running daemon: vaults unlocked, guards
// attached; vs stopped).
func IsDaemonActive() bool {
	return strings.TrimSpace(SystemctlOutput("is-active", DaemonServiceName)) == daemonActiveState
}

// IsDaemonEnabled reports whether the unit starts at boot.
func IsDaemonEnabled() bool {
	return strings.TrimSpace(SystemctlOutput("is-enabled", DaemonServiceName)) == daemonEnabledState
}

// DaemonUnitState is the daemon unit's systemd ActiveState and SubState ("" when unknown).
func DaemonUnitState() (active, sub string) {
	for line := range strings.Lines(SystemctlOutput("show", "-p", "ActiveState", "-p", "SubState", DaemonServiceName)) {
		k, v, _ := strings.Cut(strings.TrimSpace(line), "=")
		switch k {
		case "ActiveState":
			active = v
		case "SubState":
			sub = v
		}
	}
	return active, sub
}

// StartDaemon starts the daemon unit (Type=notify: systemctl returns once the guards are attached and
// the vaults unlocked) and verifies it is active. A daemon outside systemd is refused.
func StartDaemon() error {
	if IsDaemonActive() {
		log.Info("daemon is already running")
		return nil
	}
	pids, err := protected.FindDaemonProcesses("/proc")
	if err != nil {
		return fmt.Errorf("scanning for a running daemon process: %w", err)
	}
	if len(pids) > 0 {
		return fmt.Errorf("the daemon is running outside systemd (pid(s) %v): stop it first, e.g. kill %d", pids, pids[0])
	}
	log.Infof("starting %s ...", DaemonServiceName)
	if err := RunCmd("systemctl", "start", DaemonServiceName); err != nil {
		return fmt.Errorf("systemctl start %s: %w — inspect with: journalctl -u %s -e", DaemonServiceName, err, DaemonServiceName)
	}
	if !IsDaemonActive() {
		return fmt.Errorf("daemon is not running after start — inspect with: journalctl -u %s -e", DaemonServiceName)
	}
	log.Info("daemon is running")
	return nil
}

// ReloadDaemonIfActive sends SIGHUP (systemctl reload) if running, else no-op. For changes picked
// up on reload, e.g. the edit-protected password file.
func ReloadDaemonIfActive() error {
	if !IsDaemonActive() {
		return nil
	}
	return RunCmd("systemctl", "reload", DaemonServiceName)
}

// EnableAndVerify brings the daemon to enabled-and-running from any state: a changed config on a
// running daemon is delivered via SIGHUP (restart fallback); both states verified.
func EnableAndVerify(configChanged bool) error {
	if err := WriteLoginDropIn(); err != nil {
		return err
	}
	if err := RunCmd("systemctl", "daemon-reload"); err != nil {
		return fmt.Errorf("systemctl daemon-reload: %w", err)
	}

	active := strings.TrimSpace(SystemctlOutput("is-active", DaemonServiceName))
	switch {
	case active == daemonActiveState && configChanged:
		log.Infof("daemon is running with a changed config: reloading (SIGHUP) ...")
		if err := RunCmd("systemctl", "reload", DaemonServiceName); err != nil {
			log.Warnf("systemctl reload failed (%v): restarting instead", err)
			if err := RunCmd("systemctl", "restart", DaemonServiceName); err != nil {
				return fmt.Errorf("systemctl restart %s: %w", DaemonServiceName, err)
			}
		}
		log.Infof("daemon reloaded with the new config")
	case active != daemonActiveState:
		log.Infof("daemon is not running: starting ...")
		if err := RunCmd("systemctl", "start", DaemonServiceName); err != nil {
			return fmt.Errorf("systemctl start %s: %w — inspect with: journalctl -u %s -e", DaemonServiceName, err, DaemonServiceName)
		}
	}

	enabled := strings.TrimSpace(SystemctlOutput("is-enabled", DaemonServiceName))
	if enabled != daemonEnabledState {
		log.Infof("daemon is %q: enabling across reboots ...", enabled)
		if err := RunCmd("systemctl", "enable", DaemonServiceName); err != nil {
			return fmt.Errorf("systemctl enable %s: %w", DaemonServiceName, err)
		}
	}
	enabled = strings.TrimSpace(SystemctlOutput("is-enabled", DaemonServiceName))
	if enabled != daemonEnabledState {
		return fmt.Errorf("daemon is not enabled across reboots (is-enabled: %q)", enabled)
	}
	log.Infof("daemon is enabled across reboots (%s)", enabled)

	active = strings.TrimSpace(SystemctlOutput("is-active", DaemonServiceName))
	if active != daemonActiveState {
		return fmt.Errorf("daemon is not running (is-active: %q) — inspect with: journalctl -u %s -e", active, DaemonServiceName)
	}
	log.Infof("daemon is running (%s)", active)
	return nil
}

// EnsureBinSymlink symlinks the PATH entry to the installed binary.
func EnsureBinSymlink() error {
	return EnsureBinSymlinkAt(BinSymlinkPath, InstallBinaryPath)
}

// EnsureBinSymlinkAt creates linkPath -> targetPath idempotently: a correct symlink is kept,
// regular files and foreign symlinks are refused with a warning, a missing parent dir is only a
// warning.
func EnsureBinSymlinkAt(linkPath, targetPath string) error {
	info, err := os.Lstat(linkPath)
	switch {
	case err == nil && info.Mode()&os.ModeSymlink == 0:
		log.Warnf("refusing to replace %s: it is a regular file", linkPath)
		return nil
	case err == nil:
		target, readErr := os.Readlink(linkPath)
		if readErr != nil {
			return fmt.Errorf("reading symlink %s: %w", linkPath, readErr)
		}
		if target == targetPath {
			log.Infof("symlink %s already points at %s: keeping it", linkPath, targetPath)
			return nil
		}
		log.Warnf("refusing to replace %s: it already points at %s (not %s)", linkPath, target, targetPath)
		return nil
	case !os.IsNotExist(err):
		return fmt.Errorf("reading %s: %w", linkPath, err)
	}
	if _, statErr := os.Stat(filepath.Dir(linkPath)); statErr != nil {
		log.Warnf("cannot create the %s symlink: %s does not exist (%v)", linkPath, filepath.Dir(linkPath), statErr)
		return nil
	}
	if err := os.Symlink(targetPath, linkPath); err != nil {
		return fmt.Errorf("creating symlink %s -> %s: %w", linkPath, targetPath, err)
	}
	log.Infof("created symlink %s -> %s", linkPath, targetPath)
	return nil
}

// RemoveBinSymlink deletes the PATH symlink when it targets our binary.
func RemoveBinSymlink() {
	RemoveBinSymlinkAt(BinSymlinkPath, InstallBinaryPath)
}

// RemoveBinSymlinkAt removes linkPath only when it is a symlink pointing at
// targetPath; anything else is left untouched.
func RemoveBinSymlinkAt(linkPath, targetPath string) {
	target, err := os.Readlink(linkPath)
	if err != nil {
		return
	}
	if target != targetPath {
		log.Warnf("not removing %s: it points at %s, not %s", linkPath, target, targetPath)
		return
	}
	if err := os.Remove(linkPath); err != nil {
		log.Warnf("removing symlink %s: %v", linkPath, err)
		return
	}
	log.Infof("removed symlink %s", linkPath)
}

// GUIInstalled reports whether the desktop build is deployed at GUIBinaryPath.
func GUIInstalled() bool {
	_, err := os.Lstat(GUIBinaryPath)
	return err == nil
}

// DeployGUIBinary installs srcPath (a verified desktop build) at GUIBinaryPath and its PATH symlink.
// The daemon is untouched: it never runs this file, and a running window keeps its old inode.
func DeployGUIBinary(srcPath string) error {
	if err := os.MkdirAll(filepath.Dir(GUIBinaryPath), 0o755); err != nil {
		return fmt.Errorf("creating %s: %w", filepath.Dir(GUIBinaryPath), err)
	}
	if err := ReplaceInstalledBinary(srcPath, GUIBinaryPath); err != nil {
		return err
	}
	return EnsureBinSymlinkAt(GUISymlinkPath, GUIBinaryPath)
}

// RemoveGUIBinary deletes the desktop build and its PATH symlink (a foreign symlink is kept).
func RemoveGUIBinary() error {
	RemoveBinSymlinkAt(GUISymlinkPath, GUIBinaryPath)
	if err := os.Remove(GUIBinaryPath); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("removing %s: %w", GUIBinaryPath, err)
	} else if err == nil {
		log.Infof("removed %s", GUIBinaryPath)
	}
	return nil
}

// ReplaceInstalledBinary swaps srcPath into dstPath atomically (mode 0700): staged in a sibling
// temp file renamed over the destination, so replacing a running binary never hits ETXTBSY.
func ReplaceInstalledBinary(srcPath, dstPath string) error {
	tmp, err := os.CreateTemp(filepath.Dir(dstPath), ".app-listener-new-*")
	if err != nil {
		return fmt.Errorf("staging the new binary: %w", err)
	}
	defer os.Remove(tmp.Name())
	in, err := os.Open(srcPath)
	if err != nil {
		return err
	}
	if _, err := io.Copy(tmp, in); err != nil {
		in.Close()
		tmp.Close()
		return err
	}
	in.Close()
	if err := tmp.Chmod(0o700); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), dstPath); err != nil {
		return fmt.Errorf("replacing %s: %w", dstPath, err)
	}
	log.Infof("replaced %s with the new binary", dstPath)
	return nil
}

// daemonUnitFile is the on-disk path of the daemon service unit; a package
// var so tests can point it at a temp directory.
var daemonUnitFile = filepath.Join(SystemdDir, DaemonServiceName+".service")

// DaemonUnitInstalled reports whether the daemon unit file exists. Binary-only/update flows skip
// enable/start/verify when only the binary was deployed (one-line installer): replacing it is the
// whole job; `sudo app-listener install` sets up the daemon later.
func DaemonUnitInstalled() bool {
	_, err := os.Stat(daemonUnitFile)
	return err == nil
}

// DeployInstalledBinary installs srcPath as the service binary: stops the daemon (outside-systemd
// is fatal), replaces it atomically, recreates the PATH symlink, writes unit (nil keeps the
// installed daemon unit) and restores enabled-and-running. Shared by update/install. If the unit
// isn't installed it stops after the replace and symlink.
func DeployInstalledBinary(srcPath string, unit []byte) error {
	if err := StopDaemonIfRunning(); err != nil {
		return err
	}

	if err := ReplaceInstalledBinary(srcPath, InstallBinaryPath); err != nil {
		return err
	}
	log.Infof("installed binary at %s", InstallBinaryPath)

	if err := EnsureBinSymlink(); err != nil {
		return err
	}
	dropLegacyCatalogRefresh()

	if !DaemonUnitInstalled() {
		log.Infof("daemon service is not installed: binary deployed at %s — run `sudo app-listener install` to set up the protective daemon", InstallBinaryPath)
		return nil
	}

	// Written while stopped, so the next start is the first to run under the new unit. A failure
	// leaves the daemon stopped: its vaults were verified locked by StopDaemonIfRunning.
	if unit != nil {
		if err := WriteDaemonUnit(unit); err != nil {
			return fmt.Errorf("%w — the new binary is installed but the daemon is left stopped (vaults locked): fix the unit, then systemctl daemon-reload && systemctl start %s", err, DaemonServiceName)
		}
	}

	return EnableAndVerify(false)
}

// DeployInstalledBinaryNoRestart installs the service binary WITHOUT stopping a running daemon: the
// atomic rename-over means it keeps executing its old unlinked inode, so guards stay attached and
// unlocked vaults are untouched. A non-nil unit is written and daemon-reloaded, taking effect on the
// next restart. For `install binary` when the admin skips the restart; the caller must tell
// them to restart manually.
func DeployInstalledBinaryNoRestart(srcPath string, unit []byte) error {
	if err := ReplaceInstalledBinary(srcPath, InstallBinaryPath); err != nil {
		return err
	}
	log.Infof("installed binary at %s (daemon restart skipped)", InstallBinaryPath)
	if err := EnsureBinSymlink(); err != nil {
		return err
	}
	dropLegacyCatalogRefresh()
	if unit != nil {
		if err := WriteDaemonUnit(unit); err != nil {
			return err
		}
	}
	if DaemonUnitInstalled() {
		if err := WriteLoginDropIn(); err != nil {
			return err
		}
	}
	return RunCmd("systemctl", "daemon-reload")
}
