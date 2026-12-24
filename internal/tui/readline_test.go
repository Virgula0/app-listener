package tui

import (
	"io"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/stretchr/testify/require"

	"github.com/Virgula0/app-listener/internal/forensics/view"
)

func pressLine(m *lineModel, msgs ...tea.Msg) (quit bool) {
	for _, k := range msgs {
		if _, cmd := m.Update(k); cmd != nil {
			_, quit = cmd().(tea.QuitMsg)
		}
	}
	return quit
}

func TestReadLine_HistoryKeepsTheDraft(t *testing.T) {
	m := newLineModel("> ", []string{"one", "two"}, view.NewIdle(time.Now))
	up, down := tea.KeyMsg{Type: tea.KeyUp}, tea.KeyMsg{Type: tea.KeyDown}
	pressLine(m, typed("dra")...)
	pressLine(m, up)
	require.Equal(t, "two", m.in.Value())
	pressLine(m, up, up)
	require.Equal(t, "one", m.in.Value())
	pressLine(m, down, down, down)
	require.Equal(t, "dra", m.in.Value())
	require.True(t, pressLine(m, key("enter")))
	require.NoError(t, m.err)
	require.Equal(t, "> dra\n", m.View())
}

func TestReadLine_Leaving(t *testing.T) {
	for _, k := range []tea.KeyType{tea.KeyCtrlC, tea.KeyCtrlD} {
		m := newLineModel("> ", nil, view.NewIdle(time.Now))
		require.True(t, pressLine(m, tea.KeyMsg{Type: k}))
		require.ErrorIs(t, m.err, io.EOF)
	}
	m := newLineModel("> ", nil, view.NewIdle(time.Now))
	pressLine(m, typed("abc")...)
	require.False(t, pressLine(m, tea.KeyMsg{Type: tea.KeyCtrlC}), "Ctrl-C left with a line typed")
	require.Empty(t, m.in.Value())
}

func TestReadLine_IdleEndsIt(t *testing.T) {
	now := time.Now()
	m := newLineModel("> ", nil, view.NewIdle(func() time.Time { return now }))
	now = now.Add(view.IdleLimit - time.Second)
	pressLine(m, typed("a")...)
	now = now.Add(view.IdleLimit - time.Second)
	m.Update(lineIdleMsg{})
	require.False(t, m.done, "expired although a key came")
	now = now.Add(time.Second)
	m.Update(lineIdleMsg{})
	require.True(t, m.done)
	require.ErrorIs(t, m.err, ErrLineIdle)
}

func TestForensicsModel_EveryKeyCountsAsUse(t *testing.T) {
	keys := 0
	m := NewForensicsModel(view.NewSession(nil, true), ForensicsOptions{Mirror: true, OnKey: func() { keys++ }})
	m.Update(tea.KeyMsg{Type: tea.KeyDown})
	m.Update(key("q"))
	m.Update(tea.WindowSizeMsg{Width: 80, Height: 24})
	require.Equal(t, 2, keys)
}
