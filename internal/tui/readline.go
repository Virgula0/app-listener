package tui

import (
	"errors"
	"io"
	"time"

	"github.com/charmbracelet/bubbles/cursor"
	"github.com/charmbracelet/bubbles/textinput"
	tea "github.com/charmbracelet/bubbletea"

	"github.com/Virgula0/app-listener/internal/forensics/view"
)

// ErrLineIdle: the prompt got no key until its idle limit.
var ErrLineIdle = errors.New("no input")

// lineIdleCheck is how often a waiting prompt checks its idle limit.
const lineIdleCheck = 5 * time.Second

type lineIdleMsg struct{}

type lineModel struct {
	in   textinput.Model
	idle *view.Idle
	// history is oldest first; at is the entry shown, len(history) for the line being typed (draft).
	history []string
	at      int
	draft   string
	done    bool
	err     error
}

// ReadLine asks for one line under prompt, with up/down going through history. Ctrl-D or Ctrl-C on
// an empty line returns io.EOF, and idle running out ErrLineIdle; every key touches idle.
func ReadLine(prompt string, history []string, idle *view.Idle) (string, error) {
	m := newLineModel(prompt, history, idle)
	if _, err := tea.NewProgram(m).Run(); err != nil {
		return "", err
	}
	return m.in.Value(), m.err
}

func newLineModel(prompt string, history []string, idle *view.Idle) *lineModel {
	in := textinput.New()
	in.Prompt = prompt
	in.CharLimit = 4096
	in.Cursor.SetMode(cursor.CursorStatic)
	in.Focus()
	return &lineModel{in: in, idle: idle, history: history, at: len(history)}
}

func waitLineIdle() tea.Cmd {
	return tea.Tick(lineIdleCheck, func(time.Time) tea.Msg { return lineIdleMsg{} })
}

func (m *lineModel) Init() tea.Cmd { return waitLineIdle() }

func (m *lineModel) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.in.Width = max(msg.Width-len(m.in.Prompt)-1, 1)
		return m, nil
	case lineIdleMsg:
		if m.idle.Left() <= 0 {
			cmd := m.end(ErrLineIdle)
			return m, cmd
		}
		return m, waitLineIdle()
	case tea.KeyMsg:
		m.idle.Touch()
		cmd := m.key(msg)
		return m, cmd
	}
	return m, nil
}

func (m *lineModel) key(msg tea.KeyMsg) tea.Cmd {
	switch msg.Type {
	case tea.KeyEnter:
		return m.end(nil)
	case tea.KeyCtrlC:
		if m.in.Value() == "" {
			return m.end(io.EOF)
		}
		m.in.SetValue("")
		m.at, m.draft = len(m.history), ""
		return nil
	case tea.KeyCtrlD:
		if m.in.Value() == "" {
			return m.end(io.EOF)
		}
	case tea.KeyUp:
		m.recall(m.at - 1)
		return nil
	case tea.KeyDown:
		m.recall(m.at + 1)
		return nil
	}
	var cmd tea.Cmd
	m.in, cmd = m.in.Update(msg)
	return cmd
}

func (m *lineModel) recall(i int) {
	if i < 0 || i > len(m.history) {
		return
	}
	if m.at == len(m.history) {
		m.draft = m.in.Value()
	}
	m.at = i
	if i == len(m.history) {
		m.in.SetValue(m.draft)
	} else {
		m.in.SetValue(m.history[i])
	}
	m.in.CursorEnd()
}

func (m *lineModel) end(err error) tea.Cmd {
	m.done, m.err = true, err
	return tea.Quit
}

func (m *lineModel) View() string {
	if m.done {
		// Bubble Tea erases the last line on exit: the empty one, so the typed line stays.
		return m.in.Prompt + m.in.Value() + "\n"
	}
	return m.in.View()
}
