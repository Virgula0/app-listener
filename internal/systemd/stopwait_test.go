package systemd

import (
	"slices"
	"strings"
	"testing"

	"github.com/Virgula0/app-listener/internal/protected"
)

// While the unit stops, each change in what blocks the lockdown is told once, naming the holders;
// the wait ends when the unit is inactive, whatever the status says.
func TestWaitDaemonStopped(t *testing.T) {
	discord := &protected.LockdownStatus{Vaults: []protected.BlockedVault{{Path: "/home/u/.config/discord",
		Holders: []protected.Holder{{PID: 100, Comm: "Discord", Exe: "/x/Discord"}}}}}
	states := []string{"deactivating", "deactivating", "deactivating", "deactivating", "inactive"}
	statuses := []*protected.LockdownStatus{nil, discord, discord, {Vaults: []protected.BlockedVault{{
		Path: "/home/u/.config/discord"}}}, nil}
	i := 0
	var told []string
	if err := waitDaemonStopped(func() string { return states[i] }, func() (*protected.LockdownStatus, error) {
		st := statuses[i]
		i++
		return st, nil
	}, func(msg string) { told = append(told, msg) }, func() {}); err != nil {
		t.Fatal(err)
	}
	if len(told) != 2 {
		t.Fatalf("told %d times, want each change once: %q", len(told), told)
	}
	if !strings.Contains(told[0], "Discord (pid 100, /x/Discord)") || !strings.Contains(told[0], "/home/u/.config/discord") {
		t.Errorf("first notice %q names neither the holder nor the vault", told[0])
	}
	if !strings.Contains(told[1], "/home/u/.config/discord") {
		t.Errorf("second notice %q does not name the vault", told[1])
	}
}

// A unit that fails while stopping still ends the wait: the caller verifies the vaults locked.
func TestWaitDaemonStoppedFailed(t *testing.T) {
	if err := waitDaemonStopped(func() string { return "failed" },
		func() (*protected.LockdownStatus, error) { return nil, nil }, func(string) {}, func() {}); err != nil {
		t.Fatal(err)
	}
}

// A state that can't be read is never a stopped daemon: a vault keyless but with files open reads
// as locked. A few misses between readable states are tolerated; stopUnknownMax in a row is an error.
func TestWaitDaemonStoppedUnknownState(t *testing.T) {
	noStatus := func() (*protected.LockdownStatus, error) { return nil, nil }
	polls := 0
	err := waitDaemonStopped(func() string { polls++; return "" }, noStatus, func(string) {}, func() {})
	if err == nil || polls != stopUnknownMax {
		t.Fatalf("unreadable state: err %v after %d polls, want an error after %d", err, polls, stopUnknownMax)
	}
	var states []string
	for range 3 {
		states = append(states, slices.Repeat([]string{""}, stopUnknownMax-1)...)
		states = append(states, "deactivating")
	}
	states = append(states, "inactive")
	i := 0
	if err := waitDaemonStopped(func() string { i++; return states[i-1] }, noStatus, func(string) {},
		func() {}); err != nil {
		t.Fatalf("misses between readable states: %v", err)
	}
}

// A vault the daemon holds itself is named as the daemon, not as an app to close.
func TestLockdownNoticeSelf(t *testing.T) {
	msg := lockdownNotice(&protected.LockdownStatus{Vaults: []protected.BlockedVault{{Path: "/home/u/.config/discord",
		Holders: []protected.Holder{{PID: 7, Comm: "app-listener", Exe: "/usr/local/sbin/app-listener", Self: true}}}}})
	if !strings.Contains(msg, "the app-listener daemon itself (pid 7") || !strings.Contains(msg, "please report it") {
		t.Errorf("notice %q does not name the daemon's own hold as a bug", msg)
	}
	if strings.Contains(lockdownNotice(&protected.LockdownStatus{Vaults: []protected.BlockedVault{{Path: "/v",
		Holders: []protected.Holder{{PID: 8, Comm: "Discord", Exe: "/x"}}}}}), "report it") {
		t.Error("an app's hold is reported as a bug")
	}
}
