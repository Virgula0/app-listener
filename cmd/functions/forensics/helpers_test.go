package forensics

import (
	"bufio"
	"bytes"
	"errors"
	"net"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/spf13/cobra"

	"github.com/Virgula0/app-listener/cmd/functions/editprotected"
	"github.com/Virgula0/app-listener/internal/forensics/wire"
)

var testNow = time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)

// fakeDaemon serves the control protocol over net.Pipe with the real frame codec.
type fakeDaemon struct {
	t       *testing.T
	reply   func(*wire.Request) (*wire.Response, string)
	reqs    []*wire.Request
	ended   bool
	prompts int
	dials   int
	done    chan struct{}
}

// stubSystem swaps sys for a root caller, a running daemon with its socket, and the fake daemon.
func stubSystem(t *testing.T, reply func(*wire.Request) (*wire.Response, string)) *fakeDaemon {
	t.Helper()
	old := sys
	t.Cleanup(func() { sys = old })
	d := &fakeDaemon{t: t, reply: reply}
	sys = environment{
		geteuid:       func() int { return 0 },
		daemonRunning: func() bool { return true },
		socketPresent: func() bool { return true },
		password: func() (string, error) {
			d.prompts++
			return "pw", nil
		},
		dial: func(password string) (session, error) {
			d.dials++
			client, server := net.Pipe()
			d.done = make(chan struct{})
			go d.serve(server)
			return editprotected.NewForensicsSession(client, password)
		},
		now: func() time.Time { return testNow },
	}
	return d
}

func (d *fakeDaemon) serve(conn net.Conn) {
	defer close(d.done)
	defer conn.Close()
	r := bufio.NewReader(conn)
	auth, _ := r.ReadString('\n')
	pw, _ := r.ReadString('\n')
	if auth != "AUTH\n" || pw != "pw\n" {
		_ = wire.WriteError(conn, "authentication failed")
		return
	}
	_, _ = conn.Write([]byte("OK 1\n/home/alice/.ssh\n"))
	for {
		req, err := wire.ReadRequest(r)
		if err != nil {
			d.ended = errors.Is(err, wire.ErrEnd)
			return
		}
		d.reqs = append(d.reqs, req)
		resp, refusal := d.reply(req)
		if refusal != "" {
			_ = wire.WriteError(conn, refusal)
			continue
		}
		_ = wire.WriteResponse(conn, resp)
	}
}

// wait returns the requests the daemon received, once the session ended.
func (d *fakeDaemon) wait() []*wire.Request {
	d.t.Helper()
	if d.done == nil {
		return nil
	}
	select {
	case <-d.done:
	case <-time.After(5 * time.Second):
		d.t.Fatal("fake daemon never saw the session end")
	}
	return d.reqs
}

// newForensicsCmd is a fresh tree: cobra keeps flag values across runs of one command.
func newForensicsCmd() *cobra.Command {
	c := newShell()
	for _, sub := range subcommands {
		c.AddCommand(sub())
	}
	return c
}

func runCmd(args ...string) (stdout, stderr string, err error) {
	c := newForensicsCmd()
	var out, errOut bytes.Buffer
	c.SetOut(&out)
	c.SetErr(&errOut)
	c.SetArgs(args)
	c.SilenceErrors = true
	c.SilenceUsage = true
	err = c.Execute()
	return out.String(), errOut.String(), err
}

var columnGap = regexp.MustCompile(` {2,}`)

// columns renders a tabwriter table as "a|b|c" lines, so tests don't pin the padding.
func columns(s string) []string {
	var out []string
	for line := range strings.Lines(s) {
		out = append(out, columnGap.ReplaceAllString(strings.TrimRight(line, " \n"), "|"))
	}
	return out
}
