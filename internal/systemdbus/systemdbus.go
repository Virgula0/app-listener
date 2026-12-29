// Package systemdbus asks the system's systemd over D-Bus what `systemctl` would: unit states, jobs,
// enablement and reloads.
package systemdbus

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/godbus/dbus/v5"
	"golang.org/x/sys/unix"
)

// The sockets are fixed: DBUS_SYSTEM_BUS_ADDRESS is the caller's to set, and an answer from another
// socket could pass a running daemon off as stopped.
var (
	// privateSocket is systemd's own (root only): it works without a message bus.
	privateSocket = "/run/systemd/private"
	busSocket     = "/run/dbus/system_bus_socket"

	dialTimeout = 10 * time.Second
)

const (
	busName   = "org.freedesktop.systemd1"
	managerIf = busName + ".Manager"
	unitIf    = busName + ".Unit"
	serviceIf = busName + ".Service"

	// callTimeout bounds what systemd answers at once; a job has no bound (its unit's timeouts are
	// systemd's to keep).
	callTimeout = 90 * time.Second
)

const managerPath = dbus.ObjectPath("/org/freedesktop/systemd1")

type client struct {
	conn *dbus.Conn
	bus  bool // through the message bus, which delivers only the signals matched
}

func dial(ctx context.Context) (*client, error) {
	ctx, cancel := context.WithTimeout(ctx, dialTimeout)
	defer cancel()
	uid := strconv.Itoa(os.Geteuid())
	private, privErr := dialSocket(ctx, privateSocket, uid)
	if privErr == nil {
		return &client{conn: private}, nil
	}
	conn, err := dialSocket(ctx, busSocket, uid)
	if err == nil {
		if err = helloWithin(ctx, conn); err == nil {
			return &client{conn: conn, bus: true}, nil
		}
		conn.Close()
	}
	return nil, fmt.Errorf("systemd cannot be reached: %w", errors.Join(privErr, err))
}

func helloWithin(ctx context.Context, conn *dbus.Conn) error {
	return closeOnDone(ctx, conn, conn.Hello)
}

func dialSocket(ctx context.Context, path, uid string) (*dbus.Conn, error) {
	sock, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return nil, fmt.Errorf("connecting to %s: %w", path, err)
	}
	conn, err := dbus.NewConn(sock)
	if err != nil {
		sock.Close()
		return nil, fmt.Errorf("connecting to %s: %w", path, err)
	}
	auth := func() error {
		if err := conn.Auth([]dbus.Auth{dbus.AuthExternal(uid)}); err != nil {
			return err
		}
		return awaitRead(ctx, sock)
	}
	if err := closeOnDone(ctx, conn, auth); err != nil {
		conn.Close()
		return nil, fmt.Errorf("authenticating to %s: %w", path, err)
	}
	return conn, nil
}

// awaitRead waits until the peer has read all that was sent. systemd leaves a request it reads along
// with the BEGIN that ends the login in its buffer, unanswered until more arrives.
func awaitRead(ctx context.Context, sock *net.UnixConn) error {
	raw, err := sock.SyscallConn()
	if err != nil {
		return err
	}
	for {
		var unread int
		var ioErr error
		if err := raw.Control(func(fd uintptr) { unread, ioErr = unix.IoctlGetInt(int(fd), unix.SIOCOUTQ) }); err != nil {
			return err
		}
		if ioErr != nil || unread == 0 {
			return ioErr
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Millisecond):
		}
	}
}

// closeOnDone runs f, which takes no context, and closes conn under it once ctx ends.
func closeOnDone(ctx context.Context, conn *dbus.Conn, f func() error) error {
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	if err := f(); err != nil {
		return errors.Join(err, ctx.Err())
	}
	return ctx.Err()
}

// with runs f on a connection of its own.
func with(f func(ctx context.Context, c *client) error) error {
	ctx := context.Background()
	c, err := dial(ctx)
	if err != nil {
		return err
	}
	defer c.conn.Close()
	return f(ctx, c)
}

func (c *client) call(ctx context.Context, path dbus.ObjectPath, method string, args []any, out ...any) error {
	ctx, cancel := context.WithTimeout(ctx, callTimeout)
	defer cancel()
	call := c.conn.Object(busName, path).CallWithContext(ctx, method, 0, args...)
	if call.Err != nil || len(out) == 0 {
		return call.Err
	}
	return call.Store(out...)
}

func (c *client) manager(ctx context.Context, method string, args []any, out ...any) error {
	return c.call(ctx, managerPath, managerIf+"."+method, args, out...)
}

// property reads a string property of unit, loading it as `systemctl show` does: one that doesn't
// exist reads as inactive.
func (c *client) property(ctx context.Context, unit, iface, name string) (string, error) {
	var path dbus.ObjectPath
	if err := c.manager(ctx, "LoadUnit", []any{unit}, &path); err != nil {
		return "", err
	}
	var v dbus.Variant
	if err := c.call(ctx, path, "org.freedesktop.DBus.Properties.Get", []any{iface, name}, &v); err != nil {
		return "", err
	}
	s, ok := v.Value().(string)
	if !ok {
		return "", fmt.Errorf("systemd returned %s as %s, not a string", name, v.Signature())
	}
	return s, nil
}

// unitName gives a bare name its .service suffix, as systemctl does.
func unitName(name string) string {
	if strings.Contains(name, ".") {
		return name
	}
	return name + ".service"
}

// UnitState is unit's ActiveState and SubState. An error means unknown, never stopped.
func UnitState(unit string) (active, sub string, err error) {
	err = with(func(ctx context.Context, c *client) error {
		if active, err = c.property(ctx, unitName(unit), unitIf, "ActiveState"); err != nil {
			return err
		}
		sub, err = c.property(ctx, unitName(unit), unitIf, "SubState")
		return err
	})
	if err != nil {
		return "", "", fmt.Errorf("reading the state of %s: %w", unit, err)
	}
	return active, sub, nil
}

// UnitFileState is what `systemctl is-enabled` prints for unit, "" when it isn't installed.
func UnitFileState(unit string) (state string, err error) {
	err = with(func(ctx context.Context, c *client) error {
		return c.manager(ctx, "GetUnitFileState", []any{unitName(unit)}, &state)
	})
	var refused dbus.Error
	if errors.As(err, &refused) && (refused.Name == "org.freedesktop.DBus.Error.FileNotFound" ||
		refused.Name == busName+".NoSuchUnit") {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("reading whether %s is enabled: %w", unit, err)
	}
	return state, nil
}

// OOMPolicy is the policy in effect for a loaded service.
func OOMPolicy(unit string) (policy string, err error) {
	err = with(func(ctx context.Context, c *client) error {
		policy, err = c.property(ctx, unitName(unit), serviceIf, "OOMPolicy")
		return err
	})
	if err != nil {
		return "", fmt.Errorf("reading the OOMPolicy of %s: %w", unit, err)
	}
	return policy, nil
}

// Start starts unit and waits for the job, as `systemctl start` does.
func Start(unit string) error { return job("StartUnit", "starting", unit, true) }

// StartNoWait queues unit's start and returns.
func StartNoWait(unit string) error { return job("StartUnit", "starting", unit, false) }

// Stop stops unit and waits for the job.
func Stop(unit string) error { return job("StopUnit", "stopping", unit, true) }

// StopNoWait queues unit's stop and returns.
func StopNoWait(unit string) error { return job("StopUnit", "stopping", unit, false) }

// Restart restarts unit and waits for the job.
func Restart(unit string) error { return job("RestartUnit", "restarting", unit, true) }

// Reload has unit reload its configuration and waits for the job.
func Reload(unit string) error { return job("ReloadUnit", "reloading", unit, true) }

func job(method, doing, unit string, wait bool) error {
	err := with(func(ctx context.Context, c *client) error {
		if !wait {
			var path dbus.ObjectPath
			return c.manager(ctx, method, []any{unitName(unit), "replace"}, &path)
		}
		return c.runJob(ctx, method, unitName(unit))
	})
	if err != nil {
		return fmt.Errorf("%s %s: %w", doing, unit, err)
	}
	return nil
}

func (c *client) runJob(ctx context.Context, method, unit string) error {
	// Listening before the call: a quick job ends before its reply is read.
	signals := make(chan *dbus.Signal, 64)
	c.conn.Signal(signals)
	var sender string // systemd's unique name; the private socket has systemd alone at its other end
	if c.bus {
		mctx, cancel := context.WithTimeout(ctx, callTimeout)
		defer cancel()
		if err := c.conn.AddMatchSignalContext(mctx, dbus.WithMatchSender(busName),
			dbus.WithMatchInterface(managerIf), dbus.WithMatchMember("JobRemoved")); err != nil {
			return err
		}
		if err := c.conn.BusObject().CallWithContext(mctx, "org.freedesktop.DBus.GetNameOwner", 0,
			busName).Store(&sender); err != nil {
			return err
		}
	}
	if err := c.manager(ctx, "Subscribe", nil); err != nil {
		return err
	}
	var path dbus.ObjectPath
	if err := c.manager(ctx, method, []any{unit, "replace"}, &path); err != nil {
		return err
	}
	for sig := range signals {
		if done, err := jobEnd(sig, sender, path); done {
			return err
		}
	}
	return errors.New("lost the connection to systemd before the job ended")
}

// jobEnd reports whether sig ends the job at path, and how. "skipped": nothing was to be done.
// On the bus any user can send this connection a signal, whatever it matches: only sender's count.
func jobEnd(sig *dbus.Signal, sender string, path dbus.ObjectPath) (bool, error) {
	if sig == nil || sig.Name != managerIf+".JobRemoved" || sender != "" && sig.Sender != sender {
		return false, nil
	}
	var id uint32
	var job dbus.ObjectPath
	var unit, result string
	parsed := dbus.Store(sig.Body, &id, &job, &unit, &result) == nil
	if !parsed || job != path {
		return false, nil
	}
	if result != "done" && result != "skipped" {
		return true, fmt.Errorf("the job ended as %q", result)
	}
	return true, nil
}

// Enable makes unit start at boot and reloads systemd, as `systemctl enable` does.
func Enable(unit string) error {
	err := with(func(ctx context.Context, c *client) error {
		if err := c.manager(ctx, "EnableUnitFiles", []any{[]string{unitName(unit)}, false, false}); err != nil {
			return err
		}
		return c.manager(ctx, "Reload", nil)
	})
	if err != nil {
		return fmt.Errorf("enabling %s: %w", unit, err)
	}
	return nil
}

// Disable undoes Enable; a unit that isn't installed is no error.
func Disable(unit string) error {
	err := with(func(ctx context.Context, c *client) error {
		if err := c.manager(ctx, "DisableUnitFiles", []any{[]string{unitName(unit)}, false}); err != nil {
			return err
		}
		return c.manager(ctx, "Reload", nil)
	})
	if err != nil {
		return fmt.Errorf("disabling %s: %w", unit, err)
	}
	return nil
}

// AddWants has unit start wanted with it from the next DaemonReload on, as `systemctl add-wants` does.
func AddWants(unit, wanted string) error {
	err := with(func(ctx context.Context, c *client) error {
		return c.manager(ctx, "AddDependencyUnitFiles",
			[]any{[]string{unitName(wanted)}, unitName(unit), "Wants", false, false})
	})
	if err != nil {
		return fmt.Errorf("having %s start %s: %w", unit, wanted, err)
	}
	return nil
}

// DaemonReload has systemd read its unit files again.
func DaemonReload() error {
	if err := with(func(ctx context.Context, c *client) error { return c.manager(ctx, "Reload", nil) }); err != nil {
		return fmt.Errorf("reloading systemd: %w", err)
	}
	return nil
}
