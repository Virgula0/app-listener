package forensics

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/Virgula0/app-listener/internal/forensics/wire"
	"github.com/Virgula0/app-listener/internal/safeio"
)

// reportBytes is not valid UTF-8 and carries a NUL: the file must hold exactly these bytes.
var reportBytes = []byte("<html>\x00\xff\xfe report \r\n</html>")

func TestForensicsCmd_ReportWritten(t *testing.T) {
	dir := t.TempDir()
	cases := []struct {
		args []string
		want wire.Request
	}{
		{
			[]string{"report", "finding", "12", "--format", "html"},
			wire.Request{Op: wire.OpReport, Finding: 12, Format: "html"},
		},
		{
			[]string{"report", "episode", "boot:41:7#3", "--dataset", "d1", "--format", "json"},
			wire.Request{Op: wire.OpReport, Episode: "boot:41:7#3", Dataset: "d1", Format: "json"},
		},
		{
			[]string{"report", "dataset", "d1", "--format", "csv"},
			wire.Request{Op: wire.OpReport, Dataset: "d1", Format: "csv", Progress: true},
		},
		{
			[]string{"report", "dataset", "d1", "--format", "yaml"},
			wire.Request{Op: wire.OpReport, Dataset: "d1", Format: "yaml", Progress: true},
		},
	}
	for i, tc := range cases {
		out := filepath.Join(dir, fmt.Sprintf("r%d", i))
		if i == 0 {
			require.NoError(t, os.WriteFile(out, []byte("an older, longer report body"), 0o644))
		}
		d := stubSystem(t, func(*wire.Request) (*wire.Response, string) {
			return &wire.Response{Report: reportBytes}, ""
		})
		stdout, _, err := runCmd(append(tc.args, "-o", out)...)
		require.NoError(t, err, "%q", tc.args)
		require.Equal(t, []*wire.Request{&tc.want}, d.wait())

		got, err := os.ReadFile(out)
		require.NoError(t, err)
		require.Equal(t, reportBytes, got, "byte-identical to Response.Report")
		st, err := os.Lstat(out)
		require.NoError(t, err)
		require.Equal(t, os.FileMode(0o600), st.Mode(), "regular, 0600, also over an existing 0644 file")
		require.Equal(t, fmt.Sprintf("wrote %s report to %s (%d bytes)\n", tc.want.Format, out, len(reportBytes)), stdout)
	}
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	require.Len(t, entries, len(cases), "no temp file left behind")
}

func TestForensicsCmd_ReportRefusesSymlink(t *testing.T) {
	dir := t.TempDir()
	victim := filepath.Join(dir, "victim")
	require.NoError(t, os.WriteFile(victim, []byte("keep"), 0o644))
	link := filepath.Join(dir, "link.html")
	require.NoError(t, os.Symlink(victim, link))
	realDir := filepath.Join(dir, "real")
	require.NoError(t, os.Mkdir(realDir, 0o755))
	linkDir := filepath.Join(dir, "linkdir")
	require.NoError(t, os.Symlink(realDir, linkDir))
	dangling := filepath.Join(dir, "dangling.html")
	require.NoError(t, os.Symlink(filepath.Join(dir, "absent"), dangling))

	for _, out := range []string{link, filepath.Join(linkDir, "r.html"), dangling} {
		stubSystem(t, func(*wire.Request) (*wire.Response, string) {
			return &wire.Response{Report: reportBytes}, ""
		})
		_, _, err := runCmd("report", "finding", "12", "--format", "html", "-o", out)
		require.ErrorIs(t, err, safeio.ErrSymlink, out)
	}
	got, err := os.ReadFile(victim)
	require.NoError(t, err)
	require.Equal(t, "keep", string(got))
	entries, err := os.ReadDir(realDir)
	require.NoError(t, err)
	require.Empty(t, entries)
	_, err = os.Lstat(filepath.Join(dir, "absent"))
	require.ErrorIs(t, err, os.ErrNotExist)
}

func TestForensicsCmd_ReportEmptyRefused(t *testing.T) {
	out := filepath.Join(t.TempDir(), "r.html")
	stubSystem(t, func(*wire.Request) (*wire.Response, string) { return &wire.Response{}, "" })
	_, _, err := runCmd("report", "finding", "12", "--format", "html", "-o", out)
	require.ErrorContains(t, err, "no report")
	_, err = os.Lstat(out)
	require.ErrorIs(t, err, os.ErrNotExist)
}
