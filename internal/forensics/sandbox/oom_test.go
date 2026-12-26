package sandbox

import (
	"strings"
	"testing"
)

const inUnit = "0::/system.slice/app-listener-daemon.service\n"

// A unit whose policy is "stop" (systemd's default) ends the daemon with its OOM-killed worker, and
// the guards with it: no worker may start there. An unknown policy counts as "stop".
func TestSurvivesWorkerOOM(t *testing.T) {
	for name, c := range map[string]struct {
		cgroup, policy string
		ok             bool
	}{
		"continue":            {inUnit, "continue\n", true},
		"stop":                {inUnit, "stop\n", false},
		"kill":                {inUnit, "kill\n", false},
		"no answer":           {inUnit, "", false},
		"child cgroup":        {"0::/system.slice/app-listener-daemon.service/sub\n", "stop\n", false},
		"hybrid hierarchy":    {"1:name=systemd:/system.slice/app-listener-daemon.service\n0::/\n", "stop\n", false},
		"container":           {"0::/\n", "", true},
		"started by hand":     {"0::/user.slice/user-1000.slice/session-2.scope\n", "stop\n", true},
		"another unit's name": {"0::/system.slice/not-app-listener-daemon.service\n", "stop\n", true},
	} {
		asked := ""
		err := survivesWorkerOOM(c.cgroup, func(unit string) string { asked = unit; return c.policy })
		if (err == nil) != c.ok {
			t.Errorf("%s: err = %v", name, err)
		}
		if err != nil && !strings.Contains(err.Error(), "app-listener install binary") {
			t.Errorf("%s: %q doesn't say how to fix it", name, err)
		}
		if asked != "" && asked != "app-listener-daemon.service" {
			t.Errorf("%s: asked about %q", name, asked)
		}
	}
}
