package guard

import (
	"strings"
	"testing"
)

func TestUnixRoleByName(t *testing.T) {
	for path, want := range map[string]uint8{
		"/usr/bin/ssh-add": unixConfined, "/usr/bin/ssh-agent": unixAgent, "/usr/bin/gpg-agent": unixAgent,
		"/usr/lib/gcr-ssh-agent": unixAgent, "/opt/1Password/1password": unixAgent,
		"/usr/bin/ssh": unixAgentClient, "/usr/lib/systemd/systemd": 0, "/usr/bin/gpg-connect-agent": 0,
	} {
		if got := unixRole(path); got != want {
			t.Errorf("%s: role %d, want %d", path, got, want)
		}
	}
}

func TestAgentPathKey(t *testing.T) {
	const p = "/run/user/1000/ssh-agent/socket"
	k, err := agentPathKey(p)
	if err != nil {
		t.Fatal(err)
	}
	for i, c := range k.P {
		var want int8
		if i < len(p) {
			want = int8(p[i])
		}
		if c != want {
			t.Fatalf("byte %d is %d, want %d: the key must be the NUL-padded path", i, c, want)
		}
	}
	for _, bad := range []string{"", "rel/sock", "/a\x00b", "/" + strings.Repeat("s", 63)} {
		if _, err := agentPathKey(bad); err == nil {
			t.Errorf("%q must be refused", bad)
		}
	}
}
