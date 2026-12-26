package sandbox

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"slices"
	"strings"
)

// daemonUnit is the unit whose cgroup the workers share.
const daemonUnit = "app-listener-daemon.service"

// checkOOMPolicy refuses workers in a unit that would not survive losing one: with systemd's default
// OOMPolicy=stop, the kernel killing the worker makes systemd stop the daemon, so the guards detach.
// Asked at every start: a daemon-reload changes the policy of a running unit.
func checkOOMPolicy() error {
	cgroup, err := os.ReadFile("/proc/self/cgroup")
	if err != nil {
		return fmt.Errorf("reading this process's cgroup: %w", err)
	}
	return survivesWorkerOOM(string(cgroup), func(unit string) string {
		out, err := exec.CommandContext(context.Background(), "systemctl", "show", "-p", "OOMPolicy", "--value", unit).Output()
		if err != nil {
			return ""
		}
		return string(out)
	})
}

func survivesWorkerOOM(cgroup string, policyOf func(unit string) string) error {
	inUnit := slices.ContainsFunc(strings.Split(strings.TrimSpace(cgroup), "\n"), func(line string) bool {
		return slices.Contains(strings.Split(line, "/"), daemonUnit)
	})
	if !inUnit {
		return nil
	}
	if p := strings.TrimSpace(policyOf(daemonUnit)); p != "continue" {
		return fmt.Errorf("no worker may run: systemd would stop the daemon, and its guards, if a worker ran out "+
			"of memory (OOMPolicy is %.20q, want \"continue\"): `sudo app-listener install binary` sets it", p)
	}
	return nil
}
