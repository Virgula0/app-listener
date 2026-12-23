package tui

import (
	"bytes"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/charmbracelet/lipgloss"
	"github.com/charmbracelet/x/ansi"

	"github.com/Virgula0/app-listener/internal/forensics"
)

func TestLoading_BarAndSpinner(t *testing.T) {
	st := newLoadingStyle(lipgloss.NewRenderer(io.Discard))
	bar := st.line("⠋", forensics.Progress{Stage: "sealing segment 3", Done: 600, Total: 1200}, 3200*time.Millisecond, 0)
	if want := "⠋ sealing segment 3  " + strings.Repeat("█", 12) + strings.Repeat("░", 12) + "  50%  600/1200  3s"; bar != want {
		t.Fatalf("bar  %q\nwant %q", bar, want)
	}
	spin := st.line("⠙", forensics.Progress{Stage: "stopping the\x1b[2J probes"}, 0, 0)
	if strings.Contains(spin, "\x1b") || !strings.HasPrefix(spin, "⠙ stopping the") || strings.ContainsAny(spin, "█░%") {
		t.Fatalf("spinner %q", spin)
	}
	over := st.line("⠋", forensics.Progress{Stage: "s", Done: 9, Total: 3}, 0, 0)
	if !strings.Contains(over, "100%") || !strings.Contains(over, "3/3") {
		t.Fatalf("past the total: %q", over)
	}
	if cut := st.line("⠋", forensics.Progress{Stage: strings.Repeat("x", 200), Done: 1, Total: 2}, 0, 40); ansi.StringWidth(cut) > 40 {
		t.Fatalf("%d columns, want at most 40", ansi.StringWidth(cut))
	}
}

func TestProgress_ASCIILine(t *testing.T) {
	if got := asciiLine(forensics.Progress{Stage: "sealing segment 3", Done: 600, Total: 1200}, 0, 3*time.Second); got !=
		"sealing segment 3  [############            ]  50%  600/1200  3s" {
		t.Fatalf("bar: %q", got)
	}
	if got := asciiLine(forensics.Progress{Stage: "stopping the probes"}, 1, 0); got != "/ stopping the probes  0s" {
		t.Fatalf("spinner: %q", got)
	}
}

func TestProgress_PlainLinesWithoutTerminal(t *testing.T) {
	var out bytes.Buffer
	now := time.Unix(0, 0)
	d := plainProgress(&out, func() time.Time { return now })
	d.Update(forensics.Progress{Stage: "reading"})
	d.Update(forensics.Progress{Stage: "fitting", Done: 1, Total: 4})
	d.Update(forensics.Progress{Stage: "fitting", Done: 2, Total: 4})
	now = now.Add(plainInterval)
	d.Update(forensics.Progress{Stage: "fitting", Done: 3, Total: 4})
	d.Finish()
	if want := "progress: reading\nprogress: fitting: 25% (1/4)\nprogress: fitting: 75% (3/4)\n"; out.String() != want {
		t.Fatalf("got  %q\nwant %q", out.String(), want)
	}
	(*ProgressDisplay)(nil).Update(forensics.Progress{})
	(*ProgressDisplay)(nil).Finish()
}

func TestForensicsModel_SpinnerOnlyWhileBusy(t *testing.T) {
	m := newTestForensics(t, stealerDaemon(), ForensicsOptions{}).(*forensicsModel)
	if m.pending != 0 || strings.Contains(viewOf(m), "loading") {
		t.Fatalf("still loading after the list arrived: pending %d\n%s", m.pending, viewOf(m))
	}
	_, cmd := m.Update(key("enter"))
	if m.pending != 1 || !strings.Contains(viewOf(m), "opening finding 4821") {
		t.Fatalf("no loading line while a finding loads: pending %d\n%s", m.pending, viewOf(m))
	}
	first := viewOf(m)
	_, next := m.Update(m.spin.Tick())
	if next == nil || viewOf(m) == first {
		t.Fatal("the spinner does not move while a request runs")
	}
	runCmds(t, m, cmd)
	if m.pending != 0 || strings.Contains(viewOf(m), "opening finding") {
		t.Fatalf("still loading after the finding arrived\n%s", viewOf(m))
	}
	if _, next := m.Update(m.spin.Tick()); next != nil {
		t.Fatal("the spinner keeps ticking with nothing to wait for")
	}
}
