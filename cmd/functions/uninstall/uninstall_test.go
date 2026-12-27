package uninstall

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Virgula0/app-listener/internal/fscrypt"
	inst "github.com/Virgula0/app-listener/internal/install"
)

// TestIsInstallerSSHAgentUnit verifies that a unit matching the bundled sample is recognized as
// installer-installed: a missing file and a modified unit are not ours.
func TestIsInstallerSSHAgentUnit(t *testing.T) {
	sample, err := inst.SampleContent("ssh-agent.service")
	if err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()
	ours := filepath.Join(dir, "ours.service")
	if err := os.WriteFile(ours, sample, 0o600); err != nil {
		t.Fatal(err)
	}
	theirs := filepath.Join(dir, "theirs.service")
	if err := os.WriteFile(theirs, append([]byte("# custom\n"), sample...), 0o600); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name string
		path string
		want bool
	}{
		{"matches the bundled sample", ours, true},
		{"modified unit is not ours", theirs, false},
		{"missing unit is not ours", filepath.Join(dir, "nope"), false},
	}
	for _, c := range cases {
		if got := isInstallerSSHAgentUnit(c.path); got != c.want {
			t.Errorf("%s: isInstallerSSHAgentUnit = %v, want %v", c.name, got, c.want)
		}
	}
}

// TestRemoveSSHAgentUnit verifies that reverting one per-user unit removes
// both the default.target.wants symlink and the unit file itself.
func TestRemoveSSHAgentUnit(t *testing.T) {
	home := t.TempDir()
	unitDir := filepath.Join(home, ".config", "systemd", "user")
	unitPath := filepath.Join(unitDir, "ssh-agent.service")
	if err := os.MkdirAll(unitDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(unitPath, []byte("[Unit]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	wantsDir := filepath.Join(unitDir, "default.target.wants")
	if err := os.MkdirAll(wantsDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(unitPath, filepath.Join(wantsDir, "ssh-agent.service")); err != nil {
		t.Fatal(err)
	}

	defer func(prev func(string, ...string) error) { userSystemctl = prev }(userSystemctl)
	var calls []string
	userSystemctl = func(user string, args ...string) error {
		_, unitPresent := os.Lstat(unitPath)
		calls = append(calls, fmt.Sprintf("%s %s unit-present=%v", user, strings.Join(args, " "), unitPresent == nil))
		return nil
	}

	if err := removeSSHAgentUnit(userSSHAgentUnit{
		User: inst.User{Name: "alice"},
		Path: unitPath,
	}); err != nil {
		t.Fatalf("removeSSHAgentUnit: %v", err)
	}
	// Stop while the unit is still loaded, reload once it is gone, both on alice's own manager.
	want := []string{"alice stop ssh-agent.service unit-present=true", "alice daemon-reload unit-present=false"}
	if !slices.Equal(calls, want) {
		t.Errorf("systemctl calls = %q, want %q", calls, want)
	}
	if _, err := os.Lstat(unitPath); !os.IsNotExist(err) {
		t.Errorf("unit file still present after revert: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(wantsDir, "ssh-agent.service")); !os.IsNotExist(err) {
		t.Errorf("wants symlink still present after revert: %v", err)
	}
}

// TestRemoveKeyAndEmptyDir verifies the --delete-key behavior: the key file
// is removed and the parent directory is removed too when it becomes empty,
// but kept when it still holds files. A missing key is a no-op success.
func TestRemoveKeyAndEmptyDir(t *testing.T) {
	// Parent becomes empty: both key and directory are removed.
	dir1 := t.TempDir()
	key1 := filepath.Join(dir1, "key")
	if err := os.WriteFile(key1, make([]byte, 32), 0o400); err != nil {
		t.Fatal(err)
	}
	if err := removeKeyAndEmptyDir(key1, dir1); err != nil {
		t.Fatalf("removeKeyAndEmptyDir(empty): %v", err)
	}
	if _, err := os.Lstat(key1); !os.IsNotExist(err) {
		t.Errorf("key still exists: %v", err)
	}
	if _, err := os.Lstat(dir1); !os.IsNotExist(err) {
		t.Errorf("empty parent directory was not removed: %v", err)
	}

	// Parent not empty: key removed, directory kept.
	dir2 := t.TempDir()
	key2 := filepath.Join(dir2, "key")
	if err := os.WriteFile(key2, make([]byte, 32), 0o400); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir2, "other"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := removeKeyAndEmptyDir(key2, dir2); err != nil {
		t.Fatalf("removeKeyAndEmptyDir(non-empty): %v", err)
	}
	if _, err := os.Lstat(key2); !os.IsNotExist(err) {
		t.Errorf("key still exists: %v", err)
	}
	if _, err := os.Lstat(dir2); err != nil {
		t.Errorf("non-empty parent dir must be kept: %v", err)
	}

	// Missing key is a no-op success.
	if err := removeKeyAndEmptyDir(filepath.Join(t.TempDir(), "missing"), dir1); err != nil {
		t.Errorf("missing key must be a no-op success: %v", err)
	}
}

// TestDecryptDirectoriesEmpty is a defensive check that the progress bar
// wrapper is never called with nothing to do.
func TestDecryptDirectoriesEmpty(t *testing.T) {
	if err := decryptDirectories(fscrypt.New(), nil); err != nil {
		t.Errorf("decryptDirectories(nil) = %v, want nil", err)
	}
	if err := decryptDirectories(fscrypt.New(), []string{}); err != nil {
		t.Errorf("decryptDirectories(empty) = %v, want nil", err)
	}
}

func TestRunWithRefusesConcurrentRun(t *testing.T) {
	runMu.Lock()
	defer runMu.Unlock()
	if err := RunWith(nil, Request{}); err == nil || !strings.Contains(err.Error(), "already in progress") {
		t.Fatalf("RunWith during a run = %v, want an in-progress refusal", err)
	}
}

// Uninstall unmasks only what the installer recorded and is still a mask: the user's own mask of
// another agent, and a recorded one they have since replaced with a unit file, stay.
func TestRemoveSSHAgentUnitRestoresOnlyRecordedMasks(t *testing.T) {
	home := t.TempDir()
	unitDir := filepath.Join(home, ".config", "systemd", "user")
	if err := os.MkdirAll(unitDir, 0o755); err != nil {
		t.Fatal(err)
	}
	unitPath := filepath.Join(unitDir, "ssh-agent.service")
	files := map[string]string{"ssh-agent.service": "[Unit]\n", "gcr-ssh-agent.socket": "mine",
		inst.AgentMaskRecord: "ssh-agent.socket\ngcr-ssh-agent.socket\nsshd.service\n"}
	for name, data := range files {
		if err := os.WriteFile(filepath.Join(unitDir, name), []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, unit := range []string{"ssh-agent.socket", "gpg-agent-ssh.socket", "sshd.service"} {
		if err := os.Symlink(os.DevNull, filepath.Join(unitDir, unit)); err != nil {
			t.Fatal(err)
		}
	}
	defer func(prev func(string, ...string) error) { userSystemctl = prev }(userSystemctl)
	var calls []string
	userSystemctl = func(user string, args ...string) error {
		calls = append(calls, strings.Join(args, " "))
		return nil
	}

	if err := removeSSHAgentUnit(userSSHAgentUnit{User: inst.User{Name: "alice", Home: home}, Path: unitPath}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(filepath.Join(unitDir, "ssh-agent.socket")); !os.IsNotExist(err) {
		t.Errorf("the recorded mask must go: %v", err)
	}
	for _, unit := range []string{"gpg-agent-ssh.socket", "sshd.service"} {
		if target, err := os.Readlink(filepath.Join(unitDir, unit)); err != nil || target != os.DevNull {
			t.Errorf("%s: the user's own mask was touched (%q, %v)", unit, target, err)
		}
	}
	if data, _ := os.ReadFile(filepath.Join(unitDir, "gcr-ssh-agent.socket")); string(data) != "mine" {
		t.Errorf("the user's gcr-ssh-agent.socket was touched: %q", data)
	}
	if _, err := os.Lstat(filepath.Join(unitDir, inst.AgentMaskRecord)); !os.IsNotExist(err) {
		t.Errorf("record left behind: %v", err)
	}
	want := []string{"stop ssh-agent.service", "daemon-reload", "start ssh-agent.socket"}
	if !slices.Equal(calls, want) {
		t.Errorf("systemctl calls = %q, want %q", calls, want)
	}
}

// A unit dir the user swapped for a symlink must not let root unmask the admin's units.
func TestRestoreCompetingAgentsRefusesSymlinkedUnitDir(t *testing.T) {
	home, admin := t.TempDir(), t.TempDir()
	if err := os.Symlink(os.DevNull, filepath.Join(admin, "ssh-agent.socket")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(admin, inst.AgentMaskRecord), []byte("ssh-agent.socket\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(home, ".config", "systemd"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(admin, filepath.Join(home, ".config", "systemd", "user")); err != nil {
		t.Fatal(err)
	}

	got := restoreCompetingAgents(inst.User{Name: "alice", Home: home}, filepath.Join(home, ".config", "systemd", "user"))
	if len(got) != 0 {
		t.Fatalf("restored %v through a symlinked unit dir", got)
	}
	if target, err := os.Readlink(filepath.Join(admin, "ssh-agent.socket")); err != nil || target != os.DevNull {
		t.Fatalf("the admin's mask was removed: %q, %v", target, err)
	}
}

func TestLoadVaults(t *testing.T) {
	dir := t.TempDir()
	conf := filepath.Join(dir, "daemon.conf")
	if cfg, err := loadVaults(conf); cfg != nil || err != nil {
		t.Errorf("no daemon.conf: %v, %v", cfg, err)
	}
	for text, ok := range map[string]bool{"[watch " + dir + "]\n/usr/bin/true\n": true, "[narrow " + dir + "]\n/usr/bin/true\n": false} {
		if err := os.WriteFile(conf, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		if cfg, err := loadVaults(conf); (err == nil) != ok || (cfg != nil) != ok {
			t.Errorf("%q: %v, %v", text, cfg, err)
		}
	}
}
