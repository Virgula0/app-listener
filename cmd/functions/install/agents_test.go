package install

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	inst "github.com/Virgula0/app-listener/internal/install"
	"github.com/Virgula0/app-listener/internal/wizard"
)

type confirmUI struct {
	wizard.UI
	answer bool
	asked  []string
}

func (u *confirmUI) Confirm(q wizard.Question) (bool, error) {
	u.asked = append(u.asked, q.Title)
	return u.answer, nil
}

// competingAgentsFixture: a distro dir enabling OpenSSH's and gcr's agent sockets, a user unit dir
// holding a unit file of the user's own for gcr's, and stubs for the host's dirs and systemctl.
func competingAgentsFixture(t *testing.T) (inst.User, string, *[]string) {
	t.Helper()
	home, distro := t.TempDir(), t.TempDir()
	for _, unit := range inst.CompetingAgentSockets {
		if err := os.WriteFile(filepath.Join(distro, unit), nil, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(distro, "sockets.target.wants"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(filepath.Join(distro, unit), filepath.Join(distro, "sockets.target.wants", unit)); err != nil {
			t.Fatal(err)
		}
	}
	userDir := filepath.Join(home, ".config", "systemd", "user")
	if err := os.MkdirAll(userDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(userDir, "gcr-ssh-agent.socket"), []byte("mine"), 0o644); err != nil {
		t.Fatal(err)
	}
	prevDirs, prevCtl := systemUserUnitDirs, userSystemctl
	t.Cleanup(func() { systemUserUnitDirs, userSystemctl = prevDirs, prevCtl })
	systemUserUnitDirs = []string{distro}
	calls := &[]string{}
	userSystemctl = func(user string, args ...string) error {
		*calls = append(*calls, user+" "+strings.Join(args, " "))
		return nil
	}
	u := inst.User{Name: "tester", UID: uint32(os.Getuid()), GID: uint32(os.Getgid()), Home: home}
	return u, userDir, calls
}

func openDir(t *testing.T, dir string) int {
	t.Helper()
	fd, err := unix.Open(dir, unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { unix.Close(fd) })
	return fd
}

func TestDisableCompetingAgentsMasksAndRecords(t *testing.T) {
	u, userDir, calls := competingAgentsFixture(t)
	ui := &confirmUI{answer: true}
	defer wizard.Use(ui)()

	if err := disableCompetingAgents(u, openDir(t, userDir)); err != nil {
		t.Fatal(err)
	}
	if len(ui.asked) != 1 || !strings.HasSuffix(ui.asked[0], ": ssh-agent.socket?") {
		t.Fatalf("asked %q, want only ssh-agent.socket", ui.asked)
	}
	if target, err := os.Readlink(filepath.Join(userDir, "ssh-agent.socket")); err != nil || target != os.DevNull {
		t.Errorf("ssh-agent.socket: not masked (%q, %v)", target, err)
	}
	if data, _ := os.ReadFile(filepath.Join(userDir, "gcr-ssh-agent.socket")); string(data) != "mine" {
		t.Errorf("the user's own gcr-ssh-agent.socket was replaced: %q", data)
	}
	record, err := os.ReadFile(filepath.Join(userDir, inst.AgentMaskRecord))
	if err != nil || !slices.Equal(inst.ParseAgentMaskRecord(record), []string{"ssh-agent.socket"}) {
		t.Errorf("record = %q (%v)", record, err)
	}
	want := []string{"tester daemon-reload", "tester stop ssh-agent.socket"}
	if !slices.Equal(*calls, want) {
		t.Errorf("systemctl calls = %q, want %q", *calls, want)
	}
}

func TestDisableCompetingAgentsDeclinedChangesNothing(t *testing.T) {
	u, userDir, calls := competingAgentsFixture(t)
	defer wizard.Use(&confirmUI{answer: false})()

	if err := disableCompetingAgents(u, openDir(t, userDir)); err != nil {
		t.Fatal(err)
	}
	entries, _ := os.ReadDir(userDir)
	if len(entries) != 1 || len(*calls) != 0 {
		t.Fatalf("declined, yet the unit dir holds %v and systemctl ran %q", entries, *calls)
	}
}
