// Package fakesystemd answers systemdbus on a socket like systemd's private one. For tests.
package fakesystemd

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"

	"github.com/godbus/dbus/v5"
)

const (
	manager  = "org.freedesktop.systemd1.Manager"
	inactive = "inactive"
)

// Server holds each unit's state. Set its fields before Serve.
type Server struct {
	mu    sync.Mutex
	calls []string

	// Active and Enabled are units' ActiveState and unit file state; OOMPolicy answers for all.
	Active, Enabled map[string]string
	OOMPolicy       string
	// Result ends every job (default "done"); Drop hangs up instead.
	Result string
	Drop   bool
	// OnJob runs for each job before it ends, method being StartUnit and the like.
	OnJob func(method, unit string)
}

// Calls lists the manager's method calls so far, as "Method arg".
func (s *Server) Calls() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.calls...)
}

// Serve answers l's connections until it is closed.
func (s *Server) Serve(l net.Listener) error {
	for {
		c, err := l.Accept()
		if errors.Is(err, net.ErrClosed) {
			return nil
		}
		if err != nil {
			return err
		}
		go func() {
			defer c.Close()
			s.serve(c)
		}()
	}
}

func (s *Server) serve(c net.Conn) {
	r := bufio.NewReader(c)
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		switch strings.TrimLeft(strings.TrimSpace(line), "\x00") {
		case "AUTH EXTERNAL":
			fmt.Fprint(c, "DATA\r\n")
		case "DATA":
			fmt.Fprint(c, "OK 0123456789abcdef0123456789abcdef\r\n")
		case "AUTH":
			fmt.Fprint(c, "REJECTED EXTERNAL\r\n")
		case "BEGIN":
			s.messages(c, r)
			return
		default:
			fmt.Fprint(c, "ERROR\r\n")
		}
	}
}

func (s *Server) messages(c net.Conn, r *bufio.Reader) {
	for {
		m, err := dbus.DecodeMessage(r)
		if err != nil {
			return
		}
		replies, ok := s.answer(m)
		for _, reply := range replies {
			if reply.EncodeTo(c, binary.LittleEndian) != nil {
				return
			}
		}
		if !ok {
			return
		}
	}
}

// answer is what m gets back; ok false hangs up after it.
func (s *Server) answer(m *dbus.Message) (replies []*dbus.Message, ok bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	member, _ := m.Headers[dbus.FieldMember].Value().(string)
	iface, _ := m.Headers[dbus.FieldInterface].Value().(string)
	path, _ := m.Headers[dbus.FieldPath].Value().(dbus.ObjectPath)
	arg := ""
	if len(m.Body) > 0 {
		arg = strings.Trim(fmt.Sprint(m.Body[0]), "[]")
	}
	if iface == manager {
		s.calls = append(s.calls, strings.TrimSpace(member+" "+arg))
	}
	switch member {
	case "LoadUnit":
		return []*dbus.Message{reply(m, unitPath(arg))}, true
	case "Get":
		return []*dbus.Message{s.get(m, unitOf(path))}, true
	case "GetUnitFileState":
		if st := s.Enabled[arg]; st != "" {
			return []*dbus.Message{reply(m, st)}, true
		}
		return []*dbus.Message{failure(m, "org.freedesktop.DBus.Error.FileNotFound", "No such file or directory")}, true
	case "EnableUnitFiles":
		s.Enabled[arg] = "enabled"
		return []*dbus.Message{reply(m, true, [][]string{})}, true
	case "AddDependencyUnitFiles":
		return []*dbus.Message{reply(m, [][]string{})}, true
	case "DisableUnitFiles":
		s.Enabled[arg] = "disabled"
		return []*dbus.Message{reply(m, [][]string{})}, true
	case "StartUnit", "StopUnit", "RestartUnit", "ReloadUnit":
		return s.job(m, member, arg)
	case "Subscribe", "Reload":
		return []*dbus.Message{reply(m)}, true
	}
	return []*dbus.Message{failure(m, "org.freedesktop.DBus.Error.UnknownMethod", member)}, true
}

func (s *Server) get(m *dbus.Message, unit string) *dbus.Message {
	name, _ := m.Body[1].(string)
	active := s.Active[unit]
	if active == "" {
		active = inactive
	}
	switch name {
	case "ActiveState":
		return reply(m, dbus.MakeVariant(active))
	case "SubState":
		return reply(m, dbus.MakeVariant(map[string]string{"active": "running", inactive: "dead"}[active]))
	case "OOMPolicy":
		return reply(m, dbus.MakeVariant(s.OOMPolicy))
	}
	return failure(m, "org.freedesktop.DBus.Error.UnknownProperty", name)
}

// job ends before its own reply: the order a quick job can take on the real manager.
func (s *Server) job(m *dbus.Message, method, unit string) ([]*dbus.Message, bool) {
	if s.OnJob != nil {
		s.OnJob(method, unit)
	}
	const job = dbus.ObjectPath("/org/freedesktop/systemd1/job/7")
	if s.Drop {
		return []*dbus.Message{reply(m, job)}, false
	}
	result := s.Result
	if result == "" {
		result = "done"
		switch method {
		case "StartUnit", "RestartUnit":
			s.Active[unit] = "active"
		case "StopUnit":
			s.Active[unit] = inactive
		}
	}
	return []*dbus.Message{removed(6, "/org/freedesktop/systemd1/job/6", "failed"), removed(7, job, result), reply(m, job)}, true
}

func removed(id uint32, job dbus.ObjectPath, result string) *dbus.Message {
	return withBody(&dbus.Message{Type: dbus.TypeSignal, Headers: map[dbus.HeaderField]dbus.Variant{
		dbus.FieldPath:      dbus.MakeVariant(dbus.ObjectPath("/org/freedesktop/systemd1")),
		dbus.FieldInterface: dbus.MakeVariant(manager),
		dbus.FieldMember:    dbus.MakeVariant("JobRemoved"),
	}}, id, job, "x.service", result)
}

func reply(m *dbus.Message, body ...any) *dbus.Message {
	return withBody(&dbus.Message{Type: dbus.TypeMethodReply, Headers: map[dbus.HeaderField]dbus.Variant{
		dbus.FieldReplySerial: dbus.MakeVariant(m.Serial()),
	}}, body...)
}

func failure(m *dbus.Message, name, text string) *dbus.Message {
	return withBody(&dbus.Message{Type: dbus.TypeError, Headers: map[dbus.HeaderField]dbus.Variant{
		dbus.FieldReplySerial: dbus.MakeVariant(m.Serial()),
		dbus.FieldErrorName:   dbus.MakeVariant(name),
	}}, text)
}

func withBody(m *dbus.Message, body ...any) *dbus.Message {
	if len(body) > 0 {
		m.Body = body
		m.Headers[dbus.FieldSignature] = dbus.MakeVariant(dbus.SignatureOf(body...))
	}
	return m
}

const unitPrefix = "/org/freedesktop/systemd1/unit/"

// unitPath escapes unit as systemd does, for the characters unit names in tests hold.
func unitPath(unit string) dbus.ObjectPath {
	return dbus.ObjectPath(unitPrefix + strings.NewReplacer("-", "_2d", ".", "_2e", "@", "_40").Replace(unit))
}

func unitOf(path dbus.ObjectPath) string {
	return strings.NewReplacer("_2d", "-", "_2e", ".", "_40", "@").Replace(strings.TrimPrefix(string(path), unitPrefix))
}
