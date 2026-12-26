package forensics

import (
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/Virgula0/app-listener/cmd/functions/editprotected"
	"github.com/Virgula0/app-listener/internal/forensics/wire"
)

func everyVerb(t *testing.T) [][]string {
	out := filepath.Join(t.TempDir(), "r.html")
	return [][]string{
		{"dataset", "start", "base"}, {"dataset", "stop"}, {"dataset", "resume", "d1"}, {"dataset", "ls"},
		{"dataset", "rm", "d1"}, {"findings", "ls"}, {"verdict", "7", "benign"},
		{"report", "finding", "7", "--format", "html", "-o", out},
		{"report", "episode", "e", "--dataset", "d1", "--format", "html", "-o", out},
		{"report", "dataset", "d1", "--format", "html", "-o", out},
	}
}

func TestForensicsCmd_RefusedWhenDaemonDown(t *testing.T) {
	cases := []struct {
		name          string
		euid          int
		running, sock bool
		want          string
	}{
		{"not root", 1000, true, true, "must be run as root"},
		{"daemon stopped", 0, false, false, "the daemon is not running"},
		{"no control socket", 0, true, false, editprotected.ControlSocket},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d := stubSystem(t, func(*wire.Request) (*wire.Response, string) { return &wire.Response{}, "" })
			sys.geteuid = func() int { return tc.euid }
			sys.daemonRunning = func() bool { return tc.running }
			sys.socketPresent = func() bool { return tc.sock }
			for _, args := range everyVerb(t) {
				_, _, err := runCmd(args...)
				require.ErrorContains(t, err, tc.want, "%q", args)
			}
			require.Zero(t, d.prompts, "refused before asking for the password")
			require.Zero(t, d.dials)
		})
	}
}

func TestForensicsCmd_SocketWithoutSystemdUnitProceeds(t *testing.T) {
	d := stubSystem(t, func(*wire.Request) (*wire.Response, string) { return &wire.Response{}, "" })
	sys.daemonRunning = func() bool { return false }
	_, _, err := runCmd("dataset", "ls")
	require.NoError(t, err)
	require.Len(t, d.wait(), 1)
}

func TestForensicsCmd_BadFlagsRefusedBeforeDaemon(t *testing.T) {
	out := filepath.Join(t.TempDir(), "r")
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"dataset", "start", "base", "--retention", "soon"}, "--retention"},
		{[]string{"dataset", "start", "base", "--retention", "0d"}, "--retention"},
		{[]string{"dataset", "start", "base", "--retention", "-5h"}, "--retention"},
		{[]string{"dataset", "start", "base", "--retention", "500ms"}, "--retention"},
		{[]string{"findings", "ls", "--severity", "urgent"}, "severity"},
		{[]string{"findings", "ls", "--since", "yesterday"}, "--since"},
		{[]string{"report", "finding", "7", "--format", "pdf", "-o", out}, "report format"},
		{[]string{"report", "finding", "7", "--format", "html"}, "required flag"},
		{[]string{"report", "finding", "7", "-o", out}, "required flag"},
		{[]string{"report", "episode", "e", "--format", "html", "-o", out}, "required flag"},
	} {
		d := stubSystem(t, nil)
		_, _, err := runCmd(tc.args...)
		require.ErrorContains(t, err, tc.want, "%q", tc.args)
		require.Zero(t, d.prompts, "%q", tc.args)
		require.Zero(t, d.dials, "%q", tc.args)
	}
}

func TestForensicsCmd_RemoteErrorSurfaced(t *testing.T) {
	d := stubSystem(t, func(*wire.Request) (*wire.Response, string) { return nil, "no dataset nope" })
	stdout, _, err := runCmd("dataset", "resume", "nope")
	var remote *wire.RemoteError
	require.ErrorAs(t, err, &remote)
	require.Equal(t, "no dataset nope", remote.Reason)
	require.ErrorContains(t, err, "no dataset nope")
	require.Empty(t, stdout)
	require.Len(t, d.wait(), 1)
	require.True(t, d.ended, "END sent after the refusal")
}
