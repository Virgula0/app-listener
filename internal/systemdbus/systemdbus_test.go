package systemdbus

import (
	"net"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/godbus/dbus/v5"

	"github.com/Virgula0/app-listener/internal/systemdbus/fakesystemd"
)

const unit = "app-listener-daemon"

func serve(t *testing.T, s *fakesystemd.Server) *fakesystemd.Server {
	t.Helper()
	oldPriv, oldBus := privateSocket, busSocket
	t.Cleanup(func() { privateSocket, busSocket = oldPriv, oldBus })
	dir := t.TempDir()
	privateSocket, busSocket = filepath.Join(dir, "private"), filepath.Join(dir, "bus")
	if s == nil {
		return nil
	}
	if s.Active == nil {
		s.Active = map[string]string{}
	}
	if s.Enabled == nil {
		s.Enabled = map[string]string{}
	}
	l, err := net.Listen("unix", privateSocket)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() { _ = s.Serve(l) }()
	return s
}

func TestStates(t *testing.T) {
	serve(t, &fakesystemd.Server{Active: map[string]string{unit + ".service": "active"},
		Enabled: map[string]string{unit + ".service": "enabled"}, OOMPolicy: "continue"})
	if active, sub, err := UnitState(unit); err != nil || active != "active" || sub != "running" {
		t.Errorf("UnitState = %q %q %v", active, sub, err)
	}
	if active, _, err := UnitState("absent.service"); err != nil || active != "inactive" {
		t.Errorf("an absent unit = %q %v, want inactive", active, err)
	}
	if st, err := UnitFileState(unit); err != nil || st != "enabled" {
		t.Errorf("UnitFileState = %q %v", st, err)
	}
	if st, err := UnitFileState("absent"); err != nil || st != "" {
		t.Errorf("an absent unit file = %q %v, want none", st, err)
	}
	if p, err := OOMPolicy(unit); err != nil || p != "continue" {
		t.Errorf("OOMPolicy = %q %v", p, err)
	}
}

// Unknown is never "stopped": what needs a stopped daemon must not go on.
func TestUnreachableIsAnError(t *testing.T) {
	serve(t, nil)
	if active, _, err := UnitState(unit); err == nil || active != "" {
		t.Errorf("no systemd: %q %v, want an error", active, err)
	}
	if st, err := UnitFileState(unit); err == nil {
		t.Errorf("no systemd: %q, want an error", st)
	}
	if err := Start(unit); err == nil {
		t.Error("Start without systemd must fail")
	}
}

// A request systemd reads along with BEGIN stays in its buffer, unanswered.
func TestNothingIsSentBeforeBeginIsRead(t *testing.T) {
	serve(t, nil)
	l, err := net.Listen("unix", privateSocket)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	got := make(chan string, 1)
	go func() {
		c, err := l.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		b := make([]byte, 4096)
		reply := ""
		for {
			n, err := c.Read(b)
			if err != nil {
				return
			}
			switch in := string(b[:n]); {
			case strings.Contains(in, "BEGIN"):
				got <- in
				return
			case strings.Contains(in, "NEGOTIATE_UNIX_FD"):
				reply = "ERROR\r\n"
			case strings.Contains(in, "AUTH EXTERNAL"):
				reply = "OK 0123456789abcdef0123456789abcdef\r\n"
			case strings.Contains(in, "AUTH"):
				reply = "REJECTED EXTERNAL\r\n"
			default:
				continue
			}
			_, _ = c.Write([]byte(reply))
			if !strings.HasPrefix(reply, "REJECTED") {
				time.Sleep(200 * time.Millisecond) // a busy systemd
			}
		}
	}()
	reloaded := make(chan error, 1)
	go func() { reloaded <- DaemonReload() }()
	defer func() {
		if err := <-reloaded; err == nil {
			t.Error("a reload never answered must not pass")
		}
	}()
	select {
	case in := <-got:
		if in != "BEGIN\r\n" {
			t.Errorf("BEGIN was read together with %d more bytes", len(in)-len("BEGIN\r\n"))
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no BEGIN")
	}
}

func TestDialGivesUpOnASilentSocket(t *testing.T) {
	serve(t, nil)
	l, err := net.Listen("unix", privateSocket)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	old := dialTimeout
	defer func() { dialTimeout = old }()
	dialTimeout = 200 * time.Millisecond
	done := make(chan error, 1)
	go func() {
		_, err := dial(t.Context())
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("a silent socket must not pass for systemd")
		}
	case <-time.After(dialTimeout + 5*time.Second):
		t.Fatal("dial hangs on a socket that never answers")
	}
}

func TestJobs(t *testing.T) {
	s := serve(t, &fakesystemd.Server{})
	for _, f := range []func(string) error{Start, Reload, Restart, StopNoWait, StartNoWait, Stop} {
		if err := f(unit); err != nil {
			t.Fatal(err)
		}
	}
	var jobs []string
	for _, c := range s.Calls() {
		if strings.HasSuffix(c, ".service") {
			jobs = append(jobs, strings.TrimSuffix(c, " "+unit+".service"))
		}
	}
	if want := []string{"StartUnit", "ReloadUnit", "RestartUnit", "StopUnit", "StartUnit", "StopUnit"}; !slices.Equal(jobs, want) {
		t.Errorf("jobs %v, want %v", jobs, want)
	}
	if active, _, _ := UnitState(unit); active != "inactive" {
		t.Errorf("after Stop: %q", active)
	}
}

func TestJobFailureAndLostConnection(t *testing.T) {
	serve(t, &fakesystemd.Server{Result: "failed"})
	if err := Start(unit); err == nil || !strings.Contains(err.Error(), "failed") {
		t.Errorf("a failed job: %v", err)
	}
	serve(t, &fakesystemd.Server{Drop: true})
	if err := Start(unit); err == nil || !strings.Contains(err.Error(), "lost the connection") {
		t.Errorf("a dropped connection: %v, want an error", err)
	}
}

func TestEnableDisableReload(t *testing.T) {
	s := serve(t, &fakesystemd.Server{})
	if err := Enable(unit); err != nil {
		t.Fatal(err)
	}
	if st, _ := UnitFileState(unit); st != "enabled" {
		t.Errorf("after Enable: %q", st)
	}
	if err := AddWants(unit, "x"); err != nil || !slices.Contains(s.Calls(), "AddDependencyUnitFiles x.service") {
		t.Errorf("AddWants: %v, calls %q", err, s.Calls())
	}
	if err := Disable(unit); err != nil {
		t.Fatal(err)
	}
	if err := DaemonReload(); err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, c := range s.Calls() {
		if c == "Reload" {
			n++
		}
	}
	if n != 3 {
		t.Errorf("%d manager reloads, want one each", n)
	}
}

func TestJobEndIgnoresOtherSenders(t *testing.T) {
	const job = dbus.ObjectPath("/org/freedesktop/systemd1/job/7")
	sig := &dbus.Signal{Sender: ":1.99", Name: managerIf + ".JobRemoved", Body: []any{uint32(7), job, "a.service", "done"}}
	if done, _ := jobEnd(sig, ":1.2", job); done {
		t.Error("another user's signal ended the job")
	}
	sig.Sender = ":1.2"
	if done, err := jobEnd(sig, ":1.2", job); !done || err != nil {
		t.Errorf("systemd's signal: done=%v err=%v", done, err)
	}
}
