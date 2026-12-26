package tui

import (
	"bytes"
	"strings"
	"testing"

	"github.com/charmbracelet/lipgloss"
	"github.com/charmbracelet/x/ansi"
	"github.com/muesli/termenv"
	"github.com/stretchr/testify/require"
)

func painted(t *testing.T, chunks ...string) string {
	t.Helper()
	var out bytes.Buffer
	p := NewPainter(&out)
	p.style.SetColorProfile(termenv.ANSI256)
	for _, c := range chunks {
		n, err := p.Write([]byte(c))
		require.NoError(t, err)
		require.Equal(t, len(c), n)
	}
	p.Flush()
	require.Equal(t, strings.Join(chunks, ""), ansi.Strip(out.String()), "the text changed")
	return out.String()
}

func colored(color, s string) string {
	r := lipgloss.NewRenderer(nil)
	r.SetColorProfile(termenv.ANSI256)
	return r.NewStyle().Foreground(lipgloss.Color(color)).Render(s)
}

func TestPainter_ColorsKnownValuesInTheirColumn(t *testing.T) {
	out := painted(t,
		"ID  SEVERITY  VERDICT    TITLE\n12  high      benign     critical é  high\n",
		"3   lo", "w       unmarked   x\n\n",
		"NAME  STATUS                   PHASE\né     collecting: sealing 40%  baseline\n")
	require.Contains(t, out, colored("208", "high"))
	require.Contains(t, out, colored("76", "benign"))
	require.Contains(t, out, colored("245", "low"), "a line written in two parts")
	require.Contains(t, out, colored("214", "unmarked"))
	require.Contains(t, out, colored("76", "collecting: sealing 40%"), "columns count runes")
	require.Contains(t, out, colored("45", "baseline"))
	require.NotContains(t, out, colored("196", "critical"), "a title was read as a severity")
}

func TestPainter_DiffAndPlain(t *testing.T) {
	out := painted(t, "-old\n+new\n same\nNAME  ID\n-     x\n", "no line break")
	require.Contains(t, out, colored("196", "-old"))
	require.Contains(t, out, colored("76", "+new"))
	require.NotContains(t, out, colored("196", "-     x"), "a table row was read as a diff")
	require.Contains(t, out, "\n same\n")
	require.True(t, strings.HasSuffix(out, "no line break"))
}

func TestBanner_FitsAndSanitizes(t *testing.T) {
	s := Banner(&bytes.Buffer{}, 30, "title", []BannerRow{{"a", "one"}, {"long", "x\x1b[2J" + strings.Repeat("y", 60)}})
	require.NotContains(t, s, "\x1b")
	require.Contains(t, s, "a     one")
	for l := range strings.Lines(s) {
		require.LessOrEqual(t, ansi.StringWidth(strings.TrimSuffix(l, "\n")), 30)
	}
}
