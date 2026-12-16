package install

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// CompetingAgentSockets are the other ssh agents a user session may start: OpenSSH's (its
// ssh-agent.service is shadowed by the installer's unit, so its clients would hang) and gcr 4's
// (it sets the session's SSH_AUTH_SOCK). Not gnupg's gpg-agent-ssh.socket: distros enable it for
// everyone, it serves only a SSH_AUTH_SOCK pointed at it, and it is how hardware-key users log in.
var CompetingAgentSockets = []string{"ssh-agent.socket", "gcr-ssh-agent.socket"}

// SystemUserUnitDirs are the system-wide user-unit dirs: the admin's, then the distro's.
var SystemUserUnitDirs = []string{"/etc/systemd/user", "/usr/lib/systemd/user"}

// AgentMaskRecord, in a user's unit dir, lists the CompetingAgentSockets the installer masked there,
// so uninstall unmasks only those and never a mask the user made.
const AgentMaskRecord = ".app-listener-masked-agents"

// ActiveCompetingAgents lists the CompetingAgentSockets home's session starts: installed, enabled
// (by the user, the admin or the distro), masked by nobody, and not overridden by a unit file of the
// user's own (only a unit dir entry the user doesn't have can be masked for them).
func ActiveCompetingAgents(home string, systemDirs []string) []string {
	userDir := filepath.Join(home, ".config", "systemd", "user")
	dirs := append([]string{userDir}, systemDirs...)
	var out []string
	for _, unit := range CompetingAgentSockets {
		if _, err := os.Lstat(filepath.Join(userDir, unit)); err == nil {
			continue
		}
		installed, enabled, masked := false, false, false
		for _, d := range dirs {
			if target, err := os.Readlink(filepath.Join(d, unit)); err == nil && target == os.DevNull {
				masked = true
			} else if _, err := os.Lstat(filepath.Join(d, unit)); err == nil {
				installed = true
			}
			if _, err := os.Lstat(filepath.Join(d, "sockets.target.wants", unit)); err == nil {
				enabled = true
			}
		}
		if installed && enabled && !masked {
			out = append(out, unit)
		}
	}
	return out
}

// ParseAgentMaskRecord returns the CompetingAgentSockets an AgentMaskRecord names. Anything else is
// ignored: the file sits in the user's home and must never steer root to another unit.
func ParseAgentMaskRecord(data []byte) []string {
	var out []string
	for line := range strings.SplitSeq(string(data), "\n") {
		line = strings.TrimSpace(line)
		if slices.Contains(CompetingAgentSockets, line) && !slices.Contains(out, line) {
			out = append(out, line)
		}
	}
	return out
}

// FormatAgentMaskRecord is the AgentMaskRecord content naming units.
func FormatAgentMaskRecord(units []string) []byte {
	if len(units) == 0 {
		return nil
	}
	return []byte(strings.Join(units, "\n") + "\n")
}
