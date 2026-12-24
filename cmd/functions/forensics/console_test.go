package forensics

import (
	"errors"
	"fmt"
	"io"
	"os"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/Virgula0/app-listener/cmd/functions/editprotected"
	"github.com/Virgula0/app-listener/internal/forensics/view"
	"github.com/Virgula0/app-listener/internal/forensics/wire"
	"github.com/Virgula0/app-listener/internal/tui"
)

// typeLines answers the console's prompts with lines, then end.
func typeLines(t *testing.T, end error, lines ...string) {
	t.Helper()
	old := ui
	t.Cleanup(func() { ui = old })
	ui.line = func(string, []string, *view.Idle) (string, error) {
		if len(lines) == 0 {
			return "", end
		}
		l := lines[0]
		lines = lines[1:]
		return l, nil
	}
}

func emptyReply(*wire.Request) (*wire.Response, string) { return &wire.Response{}, "" }

func TestConsole_AsksThePasswordOnce(t *testing.T) {
	d := stubSystem(t, emptyReply)
	typeLines(t, io.EOF, "dataset ls", "", "sudo app-listener forensics findings ls --severity high", "findings ls")
	stdout, stderr, err := runCmd("console")
	require.NoError(t, err)
	require.Empty(t, stderr)
	require.Contains(t, stdout, "no findings")
	require.Equal(t, 1, d.prompts, "the password was asked again")
	require.Equal(t, 4, d.dials, "the password check, then a connection per command")
	reqs := d.wait()
	require.Len(t, reqs, 3)
	require.Equal(t, wire.OpDatasetLs, reqs[0].Op)
	require.EqualValues(t, "high", reqs[1].Severity)
	require.Empty(t, reqs[2].Severity, "a flag leaked into the next command")

	_, _, err = runCmd("dataset", "ls")
	require.NoError(t, err)
	require.Equal(t, 2, d.prompts, "the password outlived the console")
}

func TestConsole_ErrorsComeBackToThePrompt(t *testing.T) {
	d := stubSystem(t, func(req *wire.Request) (*wire.Response, string) {
		if req.Op == wire.OpDatasetRm {
			return nil, "no such\x1b dataset"
		}
		return &wire.Response{}, ""
	})
	typeLines(t, io.EOF, "dataset rm x", "nonsense", "console", "verdict 'a", "findings ls", "exit", "dataset ls")
	stdout, stderr, err := runCmd("console")
	require.NoError(t, err)
	require.Contains(t, stderr, "no such? dataset")
	require.Contains(t, stderr, `unknown command "nonsense"`)
	require.Contains(t, stderr, `unknown command "console"`)
	require.Contains(t, stderr, "unfinished quote")
	require.Contains(t, stdout, "no findings")
	require.Len(t, d.wait(), 2, "ran a line after exit")
}

func TestConsole_EndsWhenIdleOrRefused(t *testing.T) {
	stubSystem(t, emptyReply)
	typeLines(t, tui.ErrLineIdle)
	_, _, err := runCmd("console")
	require.ErrorIs(t, err, errIdle)

	// The password changed meanwhile: one refusal, no second try with the old one.
	d := stubSystem(t, emptyReply)
	accept := sys.dial
	sys.dial = func(pw string) (session, error) {
		if d.dials > 0 {
			d.dials++
			return nil, fmt.Errorf("%w: refused", editprotected.ErrForensicsAuth)
		}
		return accept(pw)
	}
	typeLines(t, io.EOF, "dataset ls", "dataset ls")
	_, _, err = runCmd("console")
	require.ErrorIs(t, err, editprotected.ErrForensicsAuth)
	require.Equal(t, 2, d.dials)

	// A wrong password at the start never gets to the prompt.
	stubSystem(t, emptyReply)
	sys.password = func() (string, error) { return "wrong", nil }
	typeLines(t, errors.New("prompted"))
	_, _, err = runCmd("console")
	require.ErrorIs(t, err, editprotected.ErrForensicsAuth)
}

func TestConsole_CtrlCStopsOnlyTheCommand(t *testing.T) {
	started, release := make(chan struct{}), make(chan struct{})
	stubSystem(t, func(req *wire.Request) (*wire.Response, string) {
		if req.Op == wire.OpDatasetLs {
			close(started)
			<-release
		}
		return &wire.Response{}, ""
	})
	typeLines(t, io.EOF, "dataset ls", "findings ls")
	go func() {
		<-started
		_ = syscall.Kill(os.Getpid(), syscall.SIGINT)
	}()
	defer close(release)
	type result struct {
		stdout, stderr string
		err            error
	}
	res := make(chan result, 1)
	go func() {
		stdout, stderr, err := runCmd("console")
		res <- result{stdout, stderr, err}
	}()
	select {
	case r := <-res:
		require.NoError(t, r.err)
		require.Contains(t, r.stderr, "error: interrupted")
		require.Contains(t, r.stdout, "no findings", "the console didn't go on")
	case <-time.After(10 * time.Second):
		t.Fatal("Ctrl-C didn't stop the command")
	}
}

func TestSplitLine(t *testing.T) {
	for in, want := range map[string][]string{
		"dataset ls":                {"dataset", "ls"},
		"  a \t b ":                 {"a", "b"},
		`dataset start "my laptop"`: {"dataset", "start", "my laptop"},
		`a 'b "c" \d' e\ f ""`:      {"a", `b "c" \d`, "e f", ""},
		`x"y"z $HOME *`:             {"xyz", "$HOME", "*"},
	} {
		got, err := splitLine(in)
		require.NoError(t, err)
		require.Equal(t, want, got, "%q", in)
	}
	for _, in := range []string{`a "b`, `a 'b`, `a \`} {
		_, err := splitLine(in)
		require.Error(t, err, "%q", in)
	}
}
