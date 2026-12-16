package install

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestActiveCompetingAgents(t *testing.T) {
	home, admin, distro := t.TempDir(), t.TempDir(), t.TempDir()
	userDir := filepath.Join(home, ".config", "systemd", "user")
	link := func(target, path string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, path); err != nil {
			t.Fatal(err)
		}
	}
	for _, unit := range CompetingAgentSockets {
		if err := os.WriteFile(filepath.Join(distro, unit), []byte("[Socket]\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	// ssh-agent: enabled by the user. gcr: enabled by the admin, then masked by the user (their own
	// choice, as on the host this came from).
	link(filepath.Join(distro, "ssh-agent.socket"), filepath.Join(userDir, "sockets.target.wants", "ssh-agent.socket"))
	link(filepath.Join(distro, "gcr-ssh-agent.socket"), filepath.Join(admin, "sockets.target.wants", "gcr-ssh-agent.socket"))
	if got := ActiveCompetingAgents(home, []string{admin, distro}); !slices.Equal(got, []string{"ssh-agent.socket", "gcr-ssh-agent.socket"}) {
		t.Fatalf("before the user's mask: %v", got)
	}
	link(os.DevNull, filepath.Join(userDir, "gcr-ssh-agent.socket"))
	if got := ActiveCompetingAgents(home, []string{admin, distro}); !slices.Equal(got, []string{"ssh-agent.socket"}) {
		t.Fatalf("after the user's mask: %v, want only ssh-agent.socket", got)
	}
}

// The record sits in the user's home: a name outside CompetingAgentSockets never comes back.
func TestParseAgentMaskRecordIgnoresOtherUnits(t *testing.T) {
	got := ParseAgentMaskRecord([]byte("ssh-agent.socket\n../../../etc/systemd/user/x\nsshd.service\n" +
		"  gcr-ssh-agent.socket  \nssh-agent.socket\n"))
	if !slices.Equal(got, []string{"ssh-agent.socket", "gcr-ssh-agent.socket"}) {
		t.Fatalf("ParseAgentMaskRecord = %v", got)
	}
	if again := ParseAgentMaskRecord(FormatAgentMaskRecord(got)); !slices.Equal(again, got) {
		t.Fatalf("round trip = %v", again)
	}
}

func TestActiveCompetingAgentsNeedsEnabling(t *testing.T) {
	home, distro := t.TempDir(), t.TempDir()
	if err := os.WriteFile(filepath.Join(distro, "ssh-agent.socket"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if got := ActiveCompetingAgents(home, []string{distro}); len(got) != 0 {
		t.Fatalf("installed but enabled by nobody: %v", got)
	}
}

// Arch enables gnupg's ssh socket for everyone; masking it would cut hardware-key users off.
func TestCompetingAgentSocketsSkipGnupg(t *testing.T) {
	if slices.Contains(CompetingAgentSockets, "gpg-agent-ssh.socket") {
		t.Fatal("gpg-agent-ssh.socket must never be offered for masking")
	}
}
