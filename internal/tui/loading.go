package tui

import (
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/charmbracelet/bubbles/spinner"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/charmbracelet/x/ansi"
	"github.com/charmbracelet/x/term"

	"github.com/Virgula0/app-listener/internal/forensics"
)

const (
	loadingBarWidth = 24
	// plainInterval spaces the plain lines of one stage (stderr is a file or a pipe).
	plainInterval = 10 * time.Second
)

// loadingStyle colors a loading line for one output: stderr may be a terminal when stdout isn't.
type loadingStyle struct{ spin, done, rest, text, muted lipgloss.Style }

func newLoadingStyle(r *lipgloss.Renderer) loadingStyle {
	return loadingStyle{
		spin:  r.NewStyle().Foreground(lipgloss.Color("205")),
		done:  r.NewStyle().Foreground(lipgloss.Color("205")),
		rest:  r.NewStyle().Foreground(lipgloss.Color("240")),
		text:  r.NewStyle().Foreground(lipgloss.Color("252")),
		muted: r.NewStyle().Foreground(lipgloss.Color("245")),
	}
}

func newLoadingSpinner() spinner.Model { return spinner.New(spinner.WithSpinner(spinner.MiniDot)) }

// line is one loading line: the spinner's frame, the stage, a bar when the total is known, and the
// time so far. width 0: not cut.
func (st *loadingStyle) line(frame string, p forensics.Progress, elapsed time.Duration, width int) string {
	parts := []string{st.spin.Render(frame) + " " + st.text.Render(sanitizeTerminalText(p.Stage))}
	if p.Total > 0 {
		done := min(max(p.Done, 0), p.Total)
		filled := int(done * loadingBarWidth / p.Total)
		parts = append(parts,
			st.done.Render(strings.Repeat("█", filled))+st.rest.Render(strings.Repeat("░", loadingBarWidth-filled))+
				st.text.Render(fmt.Sprintf(" %3d%%", done*100/p.Total)),
			st.muted.Render(fmt.Sprintf("%d/%d", done, p.Total)))
	}
	parts = append(parts, st.muted.Render(elapsed.Truncate(time.Second).String()))
	s := strings.Join(parts, "  ")
	if width > 0 {
		s = ansi.Truncate(s, width, "…")
	}
	return s
}

// ProgressDisplay shows one long request's progress on w until Finish. All methods are nil-safe.
type ProgressDisplay struct {
	update func(forensics.Progress)
	finish func()
}

// NewProgressDisplay picks the display w can take: an inline bubbletea line on a terminal, a redrawn
// ASCII line on a dumb one, and one plain line per stage anywhere else.
func NewProgressDisplay(w io.Writer) *ProgressDisplay {
	f, ok := w.(*os.File)
	switch {
	case !ok || !term.IsTerminal(f.Fd()):
		return plainProgress(w, time.Now)
	case os.Getenv("TERM") == "" || os.Getenv("TERM") == "dumb":
		return asciiProgress(w)
	}
	return teaProgress(f)
}

// Update shows p.
func (d *ProgressDisplay) Update(p forensics.Progress) {
	if d != nil {
		d.update(p)
	}
}

// Finish ends the display and erases its line. Call it once.
func (d *ProgressDisplay) Finish() {
	if d != nil {
		d.finish()
	}
}

// waitingStage shows until the daemon reports its first stage.
const waitingStage = "waiting for the daemon"

type progressModel struct {
	style loadingStyle
	spin  spinner.Model
	last  forensics.Progress
	start time.Time
	width int
	done  bool
}

type progressDoneMsg struct{}

// Init shows the cursor again: Ctrl-C kills the process without a restore, which would leave it hidden.
func (m *progressModel) Init() tea.Cmd { return tea.Batch(tea.ShowCursor, m.spin.Tick) }

func (m *progressModel) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.width = msg.Width
	case forensics.Progress:
		m.last = msg
	case progressDoneMsg:
		m.done = true
		return m, tea.Quit
	case spinner.TickMsg:
		var cmd tea.Cmd
		m.spin, cmd = m.spin.Update(msg)
		return m, cmd
	}
	return m, nil
}

func (m *progressModel) View() string {
	if m.done {
		return ""
	}
	return m.style.line(m.spin.View(), m.last, time.Since(m.start), m.width)
}

// teaProgress takes no input and handles no signal: the terminal stays in its normal mode, so Ctrl-C
// ends the command as it does without a display.
func teaProgress(f *os.File) *ProgressDisplay {
	m := &progressModel{style: newLoadingStyle(lipgloss.NewRenderer(f)), spin: newLoadingSpinner(),
		last: forensics.Progress{Stage: waitingStage}, start: time.Now()}
	p := tea.NewProgram(m, tea.WithOutput(f), tea.WithInput(nil), tea.WithoutSignalHandler(), tea.WithoutBracketedPaste())
	ended := make(chan struct{})
	go func() {
		defer close(ended)
		_, _ = p.Run() // a display that fails must not fail the command
	}()
	return &ProgressDisplay{
		update: func(pr forensics.Progress) { p.Send(pr) },
		finish: func() { p.Send(progressDoneMsg{}); <-ended },
	}
}

// asciiLine is one progress line in plain ASCII, without terminal controls.
func asciiLine(p forensics.Progress, spin int, elapsed time.Duration) string {
	stage := sanitizeTerminalText(p.Stage)
	elapsed = elapsed.Truncate(time.Second)
	if p.Total <= 0 {
		return fmt.Sprintf("%c %s  %s", `|/-\`[spin%4], stage, elapsed)
	}
	done := min(max(p.Done, 0), p.Total)
	filled := int(done * loadingBarWidth / p.Total)
	return fmt.Sprintf("%s  [%s%s] %3d%%  %d/%d  %s", stage, strings.Repeat("#", filled),
		strings.Repeat(" ", loadingBarWidth-filled), done*100/p.Total, done, p.Total, elapsed)
}

func asciiProgress(w io.Writer) *ProgressDisplay {
	updates, stop, ended := make(chan forensics.Progress), make(chan struct{}), make(chan struct{})
	go func() {
		defer close(ended)
		start, last, spin := time.Now(), forensics.Progress{Stage: waitingStage}, 0
		t := time.NewTicker(200 * time.Millisecond)
		defer t.Stop()
		width := 0
		for {
			select {
			case <-stop:
				// A dumb terminal may not know the erase sequence: blank the line.
				fmt.Fprint(w, "\r"+strings.Repeat(" ", width)+"\r")
				return
			case last = <-updates:
			case <-t.C:
				spin++
			}
			line := asciiLine(last, spin, time.Since(start))
			fmt.Fprint(w, "\r"+line+strings.Repeat(" ", max(0, width-len(line))))
			width = len(line)
		}
	}()
	return &ProgressDisplay{
		update: func(p forensics.Progress) { updates <- p },
		finish: func() { close(stop); <-ended },
	}
}

// plainProgress prints a line when the stage changes, and every plainInterval within one.
func plainProgress(w io.Writer, now func() time.Time) *ProgressDisplay {
	var stage string
	var at time.Time
	return &ProgressDisplay{
		update: func(p forensics.Progress) {
			if p.Stage == stage && now().Sub(at) < plainInterval {
				return
			}
			stage, at = p.Stage, now()
			line := sanitizeTerminalText(p.Stage)
			if p.Total > 0 {
				done := min(max(p.Done, 0), p.Total)
				line += fmt.Sprintf(": %d%% (%d/%d)", done*100/p.Total, done, p.Total)
			}
			fmt.Fprintln(w, "progress: "+line)
		},
		finish: func() {},
	}
}
