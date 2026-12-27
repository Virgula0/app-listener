package systemd

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Virgula0/app-listener/internal/daemonconfig"
	"github.com/Virgula0/app-listener/internal/install"
)

const (
	nordData   = "/var/lib/nordvpn/data"
	nordUnit   = "nordvpnd.service"
	nordSwitch = "nordvpnd-killswitch.service"
)

type fakeManager struct {
	dir           string
	files, states map[string]string
	calls         []string
	down          error
}

func useFakeManager(t *testing.T) *fakeManager {
	t.Helper()
	f := &fakeManager{dir: t.TempDir(), files: map[string]string{nordUnit: "enabled", nordSwitch: "static"},
		states: map[string]string{}}
	oldSysd, oldDir, oldUnit := sysd, systemUnitDir, daemonUnitFile
	t.Cleanup(func() { sysd, systemUnitDir, daemonUnitFile = oldSysd, oldDir, oldUnit })
	systemUnitDir, daemonUnitFile = f.dir, filepath.Join(f.dir, DaemonServiceName+".service")
	if err := os.WriteFile(daemonUnitFile, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	note := func(s string) error { f.calls = append(f.calls, s); return f.down }
	sysd = manager{
		fileState: func(u string) (string, error) { return f.files[u], f.down },
		active: func(u string) (string, string, error) {
			if f.states[u] == "" {
				return "inactive", "dead", f.down
			}
			return f.states[u], "", f.down
		},
		addWants: func(unit, wanted string) error {
			link := serviceWantsFile(wanted)
			if err := os.MkdirAll(filepath.Dir(link), 0o755); err != nil {
				return err
			}
			return errors.Join(note("wants "+wanted), os.Symlink("/usr/lib/systemd/system/"+wanted, link))
		},
		reload: func() error { return note("reload") },
		start:  func(u string) error { f.states[u] = "active"; return note("start " + u) },
		stop:   func(u string) error { f.states[u] = "inactive"; return note("stop " + u) },
	}
	return f
}

// nordConfig is not parsed: Parse skips a watch path this host doesn't have.
func nordConfig(encrypted bool) *daemonconfig.Config {
	return &daemonconfig.Config{Resources: []daemonconfig.Resource{{Path: nordData, NeedEncryption: encrypted}}}
}

func (f *fakeManager) sync(t *testing.T, cfg *daemonconfig.Config, want ...string) {
	t.Helper()
	f.calls = nil
	if err := SyncServices(install.Current(), cfg); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(f.calls, want) {
		t.Errorf("systemd calls %q, want %q", f.calls, want)
	}
}

func TestSyncServices(t *testing.T) {
	f := useFakeManager(t)
	f.sync(t, nordConfig(true), "wants "+nordUnit, "reload")
	body, err := os.ReadFile(serviceDropInFile(nordUnit))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"\nAfter=app-listener-daemon.service\n", "\nPartOf=app-listener-daemon.service\n"} {
		if !strings.Contains(string(body), want) {
			t.Errorf("%s lacks %q:\n%s", nordUnit, want, body)
		}
	}
	// A daemon that fails to start must not hold the network back.
	if strings.Contains(string(body), "Requires") || strings.Contains(string(body), "BindsTo") {
		t.Errorf("%s depends on the daemon:\n%s", nordUnit, body)
	}
	body, err = os.ReadFile(serviceDropInFile(nordSwitch))
	if err != nil || !strings.Contains(string(body), "\nAfter=") || strings.Contains(string(body), "PartOf") {
		t.Errorf("the kill switch is ordered only: %v\n%s", err, body)
	}
	if got := ServicesStoppedWithDaemon(); !slices.Equal(got, []string{nordUnit}) {
		t.Errorf("stopped with the daemon: %v", got)
	}
	f.sync(t, nordConfig(true))

	f.sync(t, nordConfig(false), "reload")
	left, err := os.ReadDir(f.dir)
	if err != nil || len(left) != 1 {
		t.Errorf("without a vault nothing may stay but the daemon's unit: %v %v", left, err)
	}
}

func TestSyncServicesOnlyInstalledAndEnabledUnits(t *testing.T) {
	f := useFakeManager(t)
	f.files[nordUnit] = "disabled"
	delete(f.files, nordSwitch)
	f.sync(t, nordConfig(true), "reload")
	if _, err := os.Lstat(serviceWantsFile(nordUnit)); err == nil {
		t.Error("a disabled service must not start with the daemon")
	}
	if _, err := os.Lstat(serviceDropInFile(nordSwitch)); err == nil {
		t.Error("a drop-in for a unit that isn't installed")
	}
	if err := os.Remove(daemonUnitFile); err != nil {
		t.Fatal(err)
	}
	f.sync(t, nordConfig(true), "reload")
	if got := ServicesStoppedWithDaemon(); len(got) != 0 {
		t.Errorf("without the daemon's unit: %v", got)
	}
}

func TestSyncServicesKeepsFilesWhenSystemdIsSilent(t *testing.T) {
	f := useFakeManager(t)
	f.sync(t, nordConfig(true), "wants "+nordUnit, "reload")
	f.down = errors.New("down")
	if err := SyncServices(install.Current(), nordConfig(true)); err == nil {
		t.Error("an unreachable systemd must be an error")
	}
	if got := ServicesStoppedWithDaemon(); len(got) != 1 {
		t.Error("an unreachable systemd must not undo the ordering")
	}
}

func TestServicePause(t *testing.T) {
	f := useFakeManager(t)
	f.states[nordUnit] = "active"
	locked := false
	p := ServicePause{locked: func(string) (bool, error) { return locked, nil }}
	if err := p.Stop("/home/u/.ssh", nordData); err != nil {
		t.Fatal(err)
	}
	p.Resume()
	p.Resume()
	if want := []string{"stop " + nordUnit, "start " + nordUnit}; !slices.Equal(f.calls, want) {
		t.Errorf("calls %q, want %q", f.calls, want)
	}

	// Stopped with the daemon beforehand: due back while enabled, left alone when disabled.
	f.calls, f.states[nordUnit] = nil, ""
	if err := p.Stop(nordData); err != nil {
		t.Fatal(err)
	}
	p.Resume()
	f.files[nordUnit], f.states[nordUnit] = "disabled", ""
	if err := p.Stop(nordData); err != nil {
		t.Fatal(err)
	}
	p.Resume()
	if want := []string{"start " + nordUnit}; !slices.Equal(f.calls, want) {
		t.Errorf("calls %q, want %q", f.calls, want)
	}

	f.calls, f.states[nordUnit], locked = nil, "active", true
	if err := p.Stop(nordData); err != nil {
		t.Fatal(err)
	}
	p.Resume()
	if want := []string{"stop " + nordUnit}; !slices.Equal(f.calls, want) {
		t.Errorf("a locked folder: calls %q, want %q", f.calls, want)
	}

	f.down = errors.New("down")
	if err := p.Stop(nordData); err == nil {
		t.Error("a service that can't be stopped must refuse the migration")
	}
}
