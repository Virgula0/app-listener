package systemd

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"

	log "github.com/sirupsen/logrus"

	"github.com/Virgula0/app-listener/internal/daemonconfig"
	"github.com/Virgula0/app-listener/internal/fscrypt"
	"github.com/Virgula0/app-listener/internal/install"
	"github.com/Virgula0/app-listener/internal/systemdbus"
)

// manager is what this file asks of systemd; tests replace it.
type manager struct {
	fileState func(unit string) (string, error)
	active    func(unit string) (string, string, error)
	addWants  func(unit, wanted string) error
	reload    func() error
	start     func(unit string) error
	stop      func(unit string) error
}

var (
	sysd = manager{fileState: systemdbus.UnitFileState, active: systemdbus.UnitState, addWants: systemdbus.AddWants,
		reload: systemdbus.DaemonReload, start: systemdbus.StartNoWait, stop: systemdbus.Stop}
	// systemUnitDir is SystemdDir (a test seam).
	systemUnitDir = SystemdDir
)

func serviceDropInFile(unit string) string {
	return filepath.Join(systemUnitDir, unit+".d", "app-listener.conf")
}

// serviceWantsFile is the symlink systemdbus.AddWants makes; `systemctl disable <unit>` removes it.
func serviceWantsFile(unit string) string {
	return filepath.Join(systemUnitDir, DaemonServiceName+".service.wants", unit)
}

// serviceDropIn orders s after the daemon's unlock. Ordering only, no Requires=: a daemon that fails
// to start must not keep the service (NordVPN's holds the network back) from being tried. PartOf=
// makes systemd stop s before the daemon, whose lockdown waits for every open file.
func serviceDropIn(s install.ServiceUnit) []byte {
	body := "# Installed by app-listener: this service's files are in a vault its daemon unlocks at start\n" +
		"# and locks at stop.\n[Unit]\nAfter=" + DaemonServiceName + ".service\n"
	if !s.BootOnly {
		body += "PartOf=" + DaemonServiceName + ".service\n"
	}
	return []byte(body)
}

// SyncServices has systemd start each service reading one of cfg's vaults after the daemon and stop
// it before, and start it with the daemon while it is enabled (a stop took it down too); what an
// earlier config needed is removed. nil removes everything.
func SyncServices(cat *install.Catalog, cfg *daemonconfig.Config) error {
	changed, err := writeServiceFiles(cat, cfg)
	if changed {
		err = errors.Join(err, sysd.reload())
	}
	return err
}

func writeServiceFiles(cat *install.Catalog, cfg *daemonconfig.Config) (changed bool, err error) {
	var want []install.ServiceUnit
	if cfg != nil && DaemonUnitInstalled() {
		want = cat.VaultServices(cfg)
	}
	for _, s := range install.AllServices() {
		state := ""
		if slices.Contains(want, s) {
			if state, err = sysd.fileState(s.Name); err != nil {
				return changed, err
			}
		}
		did, err := syncService(s, state)
		changed = changed || did
		if err != nil {
			return changed, err
		}
	}
	return changed, nil
}

// syncService writes or removes s's files; state is its unit file's, "" when it is not to be tied to
// the daemon (or isn't installed).
func syncService(s install.ServiceUnit, state string) (changed bool, err error) {
	if state == "" {
		return unsyncService(s.Name)
	}
	changed, err = installFile(serviceDropInFile(s.Name), serviceDropIn(s))
	if err != nil {
		return changed, err
	}
	if changed {
		log.Infof("installed %s: %s starts once the daemon has unlocked its folder", serviceDropInFile(s.Name), s.Name)
	}
	if s.BootOnly || state != daemonEnabledState {
		return changed, nil
	}
	if _, err := os.Lstat(serviceWantsFile(s.Name)); err == nil {
		return changed, nil
	}
	if err := sysd.addWants(DaemonServiceName, s.Name); err != nil {
		return changed, err
	}
	return true, nil
}

func unsyncService(unit string) (bool, error) {
	dropIn, err := removeFile(serviceDropInFile(unit), true)
	if err != nil {
		return dropIn, err
	}
	wants, err := removeFile(serviceWantsFile(unit), true)
	if dropIn || wants {
		log.Infof("%s no longer starts and stops with the daemon", unit)
	}
	return dropIn || wants, err
}

// syncInstalledServices is SyncServices on the installed config. Never fatal: it only orders units,
// and the daemon does it again once it is up.
func syncInstalledServices() {
	cfg, err := daemonconfig.Load(SystemConfigPath)
	if err == nil {
		err = SyncServices(install.Current(), cfg)
	}
	if err != nil {
		log.Warnf("ordering the services that use a protected folder: %v (the daemon retries at its start)", err)
	}
}

// ServicesStoppedWithDaemon are the services systemd stops before the daemon.
func ServicesStoppedWithDaemon() []string {
	var out []string
	for _, s := range install.AllServices() {
		if _, err := os.Lstat(serviceDropInFile(s.Name)); err == nil && !s.BootOnly {
			out = append(out, s.Name)
		}
	}
	return out
}

// ServicePause keeps the services reading a folder stopped while it is encrypted or decrypted: the
// copy of a file being written would be torn, and what is written after it lost.
type ServicePause struct {
	paused map[string]string // unit -> the folder it reads
	locked func(path string) (bool, error)
}

// Stop stops the services reading paths. A failure leaves the folder to its service: don't migrate it.
func (p *ServicePause) Stop(paths ...string) error {
	for _, path := range paths {
		for _, s := range install.Current().ServicesAt(path) {
			if s.BootOnly {
				continue
			}
			if err := p.stop(s.Name, path); err != nil {
				return fmt.Errorf("%s uses %s and could not be stopped: %w (stop it, then run this again)", s.Name, path, err)
			}
		}
	}
	return nil
}

func (p *ServicePause) stop(unit, path string) error {
	active, _, err := sysd.active(unit)
	if err != nil {
		return err
	}
	if active == "inactive" || active == "failed" {
		// Stopped with the daemon: it is due back unless its owner disabled it.
		if state, err := sysd.fileState(unit); err != nil || state != daemonEnabledState {
			return err
		}
	} else {
		log.Infof("stopping %s: it uses %s", unit, path)
		if err := sysd.stop(unit); err != nil {
			return err
		}
	}
	if p.paused == nil {
		p.paused = map[string]string{}
	}
	p.paused[unit] = path
	return nil
}

// Resume starts again what Stop stopped, but a service whose folder is locked: it starts with the
// daemon (SyncServices).
func (p *ServicePause) Resume() {
	locked := p.locked
	if locked == nil {
		locked = vaultLocked
	}
	for unit, path := range p.paused {
		if is, err := locked(path); err != nil || is {
			log.Infof("%s stays stopped until the daemon runs: %s is locked", unit, path)
			continue
		}
		if err := sysd.start(unit); err != nil {
			log.Warnf("%v: start it yourself with systemctl start %s", err, unit)
			continue
		}
		log.Infof("started %s", unit)
	}
	p.paused = nil
}

func vaultLocked(path string) (bool, error) {
	v := fscrypt.New()
	encrypted, err := v.IsEncrypted(path)
	if err != nil || !encrypted {
		return false, err
	}
	provisioned, err := v.IsProvisioned(path)
	return !provisioned, err
}
