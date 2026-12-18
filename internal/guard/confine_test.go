package guard

import (
	"os"
	"path/filepath"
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

// ReleaseUnixRolesWithin closes only the holds inside the root, keeps their restriction bits and
// drops an agent grant there; a later hold inside the root is refused, one outside isn't.
func TestReleaseUnixRolesWithin(t *testing.T) {
	saved, savedRoots := unixRoles, releasedRoots
	t.Cleanup(func() { unixRoles, releasedRoots = saved, savedRoots })
	dir := t.TempDir()
	vault := filepath.Join(dir, "discord")
	open := func(p string) *os.File {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, nil, 0o700); err != nil {
			t.Fatal(err)
		}
		f, err := os.Open(p)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { f.Close() })
		return f
	}
	helper := open(filepath.Join(vault, "app-1", "chrome_crashpad_handler"))
	agent := open(filepath.Join(vault, "ssh-agent"))
	outside := open(filepath.Join(dir, "discord-canary", "chrome_crashpad_handler"))
	inHelper, inAgent, out := GuardInodeKey{Ino: 1}, GuardInodeKey{Ino: 2}, GuardInodeKey{Ino: 3}
	unixRoles = map[GuardInodeKey]heldRole{
		inHelper: {f: helper, role: helperConfined},
		inAgent:  {f: agent, role: unixAgent | unixConfined},
		out:      {f: outside, role: helperConfined},
	}
	releasedRoots = nil

	ReleaseUnixRolesWithin(vault)

	if h := unixRoles[inHelper]; h.f != nil || h.role != helperConfined {
		t.Errorf("in-vault helper: held %v, role %d; want released, role %d kept", h.f != nil, h.role, helperConfined)
	}
	if h := unixRoles[inAgent]; h.f != nil || h.role != unixConfined {
		t.Errorf("in-vault agent: held %v, role %d; want released, only %d left", h.f != nil, h.role, unixConfined)
	}
	if h := unixRoles[out]; h.f != outside || h.role != helperConfined {
		t.Error("a hold outside the vault was released")
	}
	if r := releasedRootOf(open(filepath.Join(vault, "app-2", "chrome_crashpad_handler"))); r != vault {
		t.Errorf("a new binary in the released vault resolves to %q, want %q (refused)", r, vault)
	}
	if r := releasedRootOf(outside); r != "" {
		t.Errorf("a binary outside the vault resolves to released root %q", r)
	}
}
