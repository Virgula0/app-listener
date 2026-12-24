package tui

import (
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/charmbracelet/bubbles/cursor"
	"github.com/charmbracelet/bubbles/textinput"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/charmbracelet/x/ansi"

	"github.com/Virgula0/app-listener/internal/forensics/view"
)

// ErrLineIdle: the prompt got no key until its idle limit.
var ErrLineIdle = errors.New("no input")

const (
	// lineIdleCheck is how often a waiting prompt checks its idle limit.
	lineIdleCheck = 5 * time.Second
	// lineIdleWarn is how long before the limit the prompt says it is about to close.
	lineIdleWarn = time.Minute
	lineMenuRows = 8
	lineKeys     = "tab complete · ↑↓ history · ctrl-l clear · ctrl-d leave"
)

var (
	linePromptStyle = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("205"))
	lineChoiceStyle = lipgloss.NewStyle().Foreground(lipgloss.Color("141"))
	lineMutedStyle  = lipgloss.NewStyle().Foreground(lipgloss.Color("245"))
	lineGhostStyle  = lipgloss.NewStyle().Foreground(lipgloss.Color("240"))
	lineWarnStyle   = lipgloss.NewStyle().Foreground(lipgloss.Color("214"))
)

// Choice is one completion: Text goes into the line as it is, Help beside it in the menu.
type Choice struct{ Text, Help string }

// Completion is what can follow a line: Choices replace it from byte From on, Hint says what is
// expected there.
type Completion struct {
	From    int
	Choices []Choice
	Hint    string
}

// LineOptions configures ReadLine.
type LineOptions struct {
	Prompt string
	// History is oldest first.
	History []string
	Idle    *view.Idle
	// Complete gets the line up to the cursor; nil: no completion.
	Complete func(before string) Completion
}

type lineIdleMsg struct{}

type lineModel struct {
	LineOptions
	in   textinput.Model
	past []string // History, newest first
	// at is the history entry shown, len(History) for the line being typed (draft).
	at    int
	draft string

	comp   Completion
	before string // what comp completes
	tail   string // the line after the cursor
	sel    int    // the choice put into the line; -1: none
	hidden bool   // Esc closed the menu, until the line changes

	width, height int
	done          bool
	err           error
}

// ReadLine asks for one line, with up/down going through the history and Tab completing. Ctrl-D or
// Ctrl-C on an empty line returns io.EOF, and Idle running out ErrLineIdle; every key touches Idle.
func ReadLine(o *LineOptions) (string, error) {
	m := newLineModel(o)
	if _, err := tea.NewProgram(m).Run(); err != nil {
		return "", err
	}
	return m.in.Value(), m.err
}

func newLineModel(o *LineOptions) *lineModel {
	in := textinput.New()
	in.Prompt, in.PromptStyle = o.Prompt, linePromptStyle
	in.CharLimit = 4096
	in.Cursor.SetMode(cursor.CursorStatic)
	in.CompletionStyle = lineGhostStyle
	in.ShowSuggestions = true
	in.KeyMap.AcceptSuggestion.SetEnabled(false) // Tab completes; see key for the right arrow
	in.KeyMap.Paste.SetEnabled(false)            // it runs a clipboard program, as root
	in.Focus()
	m := &lineModel{LineOptions: *o, in: in, past: slices.Clone(o.History), at: len(o.History)}
	slices.Reverse(m.past)
	m.set("")
	return m
}

func waitLineIdle() tea.Cmd {
	return tea.Tick(lineIdleCheck, func(time.Time) tea.Msg { return lineIdleMsg{} })
}

func (m *lineModel) Init() tea.Cmd { return waitLineIdle() }

func (m *lineModel) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.width, m.height = msg.Width, msg.Height
		m.in.Width = max(msg.Width-lipgloss.Width(m.in.Prompt)-1, 1)
		return m, nil
	case lineIdleMsg:
		if m.Idle.Left() <= 0 {
			cmd := m.end(ErrLineIdle)
			return m, cmd
		}
		return m, waitLineIdle()
	case tea.KeyMsg:
		m.Idle.Touch()
		cmd := m.key(msg)
		return m, cmd
	}
	return m, nil
}

func (m *lineModel) key(msg tea.KeyMsg) tea.Cmd {
	switch msg.Type {
	case tea.KeyEnter:
		return m.end(nil)
	case tea.KeyCtrlC, tea.KeyCtrlD:
		if m.in.Value() == "" {
			return m.end(io.EOF)
		}
		if msg.Type == tea.KeyCtrlC {
			m.at, m.draft = len(m.History), ""
			m.set("")
			return nil
		}
	case tea.KeyCtrlL:
		return tea.ClearScreen
	case tea.KeyUp:
		m.recall(m.at - 1)
		return nil
	case tea.KeyDown:
		m.recall(m.at + 1)
		return nil
	case tea.KeyTab:
		m.tab()
		return nil
	case tea.KeyShiftTab:
		m.pick(-1)
		return nil
	case tea.KeyEsc:
		if m.sel >= 0 {
			m.put(m.before, m.tail)
		}
		m.sel, m.hidden = -1, true
		return nil
	}
	return m.edit(msg)
}

// edit hands msg to the input. The right arrow at the end of the line takes the history entry shown
// after it.
func (m *lineModel) edit(msg tea.KeyMsg) tea.Cmd {
	old, pos := m.in.Value(), m.in.Position()
	if ghost := m.in.CurrentSuggestion(); msg.Type == tea.KeyRight && ghost != "" && pos == len([]rune(old)) {
		m.set(ghost)
		return nil
	}
	var cmd tea.Cmd
	m.in, cmd = m.in.Update(msg)
	if m.in.Value() != old || m.in.Position() != pos {
		m.complete()
	}
	return cmd
}

// set replaces the line, the cursor at its end.
func (m *lineModel) set(line string) {
	m.put(line, "")
	m.complete()
}

// put shows before and tail with the cursor between them.
func (m *lineModel) put(before, tail string) {
	m.in.SetValue(before + tail)
	m.in.SetCursor(len([]rune(before)))
	m.in.SetSuggestions(m.past) // SetValue doesn't match them again
}

func (m *lineModel) complete() {
	line, pos := []rune(m.in.Value()), m.in.Position()
	m.before, m.tail = string(line[:pos]), string(line[pos:])
	m.sel, m.hidden, m.comp = -1, false, Completion{}
	if m.Complete != nil {
		m.comp = m.Complete(m.before)
	}
}

// tab completes as far as the choices agree, then goes through them.
func (m *lineModel) tab() {
	choices := m.comp.Choices
	if len(choices) == 0 {
		return
	}
	if m.sel < 0 && !m.hidden {
		if len(choices) == 1 {
			m.finish(choices[0].Text)
			return
		}
		common := choices[0].Text
		for _, c := range choices[1:] {
			common = commonPrefix(common, c.Text)
		}
		if len(common) > len(m.before)-m.comp.From {
			tail := m.tail
			m.put(m.before[:m.comp.From]+common, tail)
			m.complete()
			return
		}
	}
	m.pick(1)
}

// finish puts the only choice into the line and goes on to the next word.
func (m *lineModel) finish(text string) {
	if !strings.HasPrefix(m.tail, " ") {
		text += " "
	}
	m.put(m.before[:m.comp.From]+text, m.tail)
	m.complete()
}

// pick puts the next (by 1) or previous (by -1) choice into the line, the menu staying as it is.
func (m *lineModel) pick(by int) {
	n := len(m.comp.Choices)
	if n == 0 {
		return
	}
	m.hidden = false
	if m.sel < 0 && by < 0 {
		m.sel = 0
	}
	m.sel = (m.sel + by + n) % n
	m.put(m.before[:m.comp.From]+m.comp.Choices[m.sel].Text, m.tail)
}

func commonPrefix(a, b string) string {
	ra, rb := []rune(a), []rune(b)
	n := 0
	for n < len(ra) && n < len(rb) && ra[n] == rb[n] {
		n++
	}
	return string(ra[:n])
}

func (m *lineModel) recall(i int) {
	if i < 0 || i > len(m.History) {
		return
	}
	if m.at == len(m.History) {
		m.draft = m.in.Value()
	}
	m.at = i
	if i == len(m.History) {
		m.set(m.draft)
	} else {
		m.set(m.History[i])
	}
}

func (m *lineModel) end(err error) tea.Cmd {
	m.done, m.err = true, err
	return tea.Quit
}

func (m *lineModel) View() string {
	if m.done {
		// Bubble Tea erases the last line on exit: the empty one, so the typed line stays.
		return linePromptStyle.Render(m.in.Prompt) + m.in.Value() + "\n"
	}
	lines := append([]string{m.in.View()}, m.menu()...)
	lines = append(lines, m.footer())
	if m.width > 0 {
		for i := 1; i < len(lines); i++ {
			lines[i] = ansi.Truncate(lines[i], m.width, "…")
		}
	}
	return strings.Join(lines, "\n")
}

// menu is the choices, a window of them around the selected one. An empty line shows none until Tab.
func (m *lineModel) menu() []string {
	choices := m.comp.Choices
	if m.hidden || (m.in.Value() == "" && m.sel < 0) {
		return nil
	}
	if len(choices) == 1 && m.sel < 0 && choices[0].Text == m.before[m.comp.From:] {
		return nil
	}
	rows := lineMenuRows
	if m.height > 0 {
		rows = min(rows, max(m.height-4, 1))
	}
	first := min(max(m.sel-rows+1, 0), max(len(choices)-rows, 0))
	shown := choices[first:min(first+rows, len(choices))]
	wide := 0
	for _, c := range shown {
		wide = max(wide, lipgloss.Width(c.Text))
	}
	out := make([]string, 0, len(shown)+1)
	for i, c := range shown {
		text := sanitizeTerminalText(c.Text) + strings.Repeat(" ", wide-lipgloss.Width(c.Text))
		mark, style := "  ", lineChoiceStyle
		if first+i == m.sel {
			mark, style = "› ", fileTreeCursor
		}
		out = append(out, mark+style.Render(text)+"  "+lineMutedStyle.Render(sanitizeTerminalText(c.Help)))
	}
	if more := len(choices) - len(shown); more > 0 {
		out = append(out, lineMutedStyle.Render(fmt.Sprintf("  … %d more", more)))
	}
	return out
}

func (m *lineModel) footer() string {
	if left := m.Idle.Left(); left < lineIdleWarn {
		return lineWarnStyle.Render(fmt.Sprintf("closes in %ds without a key", max(int(left.Seconds()), 0)))
	}
	if m.comp.Hint != "" && m.in.Value() != "" {
		return lineMutedStyle.Render(sanitizeTerminalText(m.comp.Hint))
	}
	return lineMutedStyle.Render(lineKeys)
}
