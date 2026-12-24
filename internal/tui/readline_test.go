package tui

import (
	"fmt"
	"io"
	"strings"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/x/ansi"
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
	m := newLineModel(&LineOptions{Prompt: "> ", History: []string{"one", "two"}, Idle: view.NewIdle(time.Now)})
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
		m := newLineModel(&LineOptions{Prompt: "> ", Idle: view.NewIdle(time.Now)})
		require.True(t, pressLine(m, tea.KeyMsg{Type: k}))
		require.ErrorIs(t, m.err, io.EOF)
	}
	m := newLineModel(&LineOptions{Prompt: "> ", Idle: view.NewIdle(time.Now)})
	pressLine(m, typed("abc")...)
	require.False(t, pressLine(m, tea.KeyMsg{Type: tea.KeyCtrlC}), "Ctrl-C left with a line typed")
	require.Empty(t, m.in.Value())
}

func TestReadLine_IdleEndsIt(t *testing.T) {
	now := time.Now()
	m := newLineModel(&LineOptions{Prompt: "> ", Idle: view.NewIdle(func() time.Time { return now })})
	now = now.Add(view.IdleLimit - time.Second)
	pressLine(m, typed("a")...)
	require.NotContains(t, m.View(), "closes in")
	now = now.Add(view.IdleLimit - time.Second)
	m.Update(lineIdleMsg{})
	require.False(t, m.done, "expired although a key came")
	require.Contains(t, m.View(), "closes in 1s")
	now = now.Add(time.Second)
	m.Update(lineIdleMsg{})
	require.True(t, m.done)
	require.ErrorIs(t, m.err, ErrLineIdle)
}

// completeWords completes the last word of a line from words.
func completeWords(words ...string) func(string) Completion {
	return func(before string) Completion {
		c := Completion{From: strings.LastIndex(before, " ") + 1, Hint: "a hint"}
		for _, w := range words {
			if strings.HasPrefix(w, before[c.From:]) {
				c.Choices = append(c.Choices, Choice{Text: w, Help: "help " + w})
			}
		}
		return c
	}
}

func completing(words ...string) *lineModel {
	return newLineModel(&LineOptions{Prompt: "> ", Idle: view.NewIdle(time.Now), Complete: completeWords(words...)})
}

func TestReadLine_TabCompletes(t *testing.T) {
	tab, back := tea.KeyMsg{Type: tea.KeyTab}, tea.KeyMsg{Type: tea.KeyShiftTab}
	m := completing("dataset", "data-é1", "data-é2", "model")
	pressLine(m, typed("m")...)
	pressLine(m, tab)
	require.Equal(t, "model ", m.in.Value(), "the only choice")

	pressLine(m, typed("d")...)
	pressLine(m, tab)
	require.Equal(t, "model data", m.in.Value(), "as far as they agree")
	pressLine(m, typed("-")...)
	pressLine(m, tab)
	require.Equal(t, "model data-é", m.in.Value())
	pressLine(m, tab)
	require.Equal(t, "model data-é1", m.in.Value())
	pressLine(m, tab)
	require.Equal(t, "model data-é2", m.in.Value())
	pressLine(m, tab)
	require.Equal(t, "model data-é1", m.in.Value(), "goes round")
	pressLine(m, back)
	require.Equal(t, "model data-é2", m.in.Value())
	require.Contains(t, m.View(), "help data-é1", "the menu stays while going through it")
	pressLine(m, tea.KeyMsg{Type: tea.KeyEsc})
	require.Equal(t, "model data-é", m.in.Value(), "Esc takes the choice back")
	require.NotContains(t, m.View(), "help data-é1")

	m = completing()
	pressLine(m, typed("x")...)
	pressLine(m, tab, back)
	require.Equal(t, "x", m.in.Value())
}

func TestReadLine_TabInsideTheLine(t *testing.T) {
	m := completing("model")
	pressLine(m, typed("mo ls")...)
	left := tea.KeyMsg{Type: tea.KeyLeft}
	pressLine(m, left, left, left)
	pressLine(m, tea.KeyMsg{Type: tea.KeyTab})
	require.Equal(t, "model ls", m.in.Value())
	pressLine(m, typed("s")...)
	require.Equal(t, "models ls", m.in.Value(), "the cursor left the word")
}

func TestReadLine_MenuFitsTheTerminal(t *testing.T) {
	var many []string
	for i := range 30 {
		many = append(many, fmt.Sprintf("word%02d", i))
	}
	m := completing(many...)
	m.Update(tea.WindowSizeMsg{Width: 12, Height: 8})
	require.NotContains(t, m.View(), "word", "a menu before anything was typed")
	pressLine(m, typed("w")...)
	require.Contains(t, m.View(), "… 26 more")
	for range 7 { // the first completes "word"
		pressLine(m, tea.KeyMsg{Type: tea.KeyTab})
	}
	require.Contains(t, m.View(), "› word05", "the selected choice is out of the window")
	lines := strings.Split(m.View(), "\n")
	require.LessOrEqual(t, len(lines), 8)
	for _, l := range lines[1:] {
		require.LessOrEqual(t, ansi.StringWidth(l), 12)
	}
}

func TestReadLine_RightArrowTakesTheHistoryEntry(t *testing.T) {
	right := tea.KeyMsg{Type: tea.KeyRight}
	m := newLineModel(&LineOptions{Prompt: "> ", History: []string{"findings ls", "findings ls --all"}, Idle: view.NewIdle(time.Now)})
	pressLine(m, right)
	require.Empty(t, m.in.Value())
	pressLine(m, typed("fi")...)
	require.Contains(t, m.View(), "ndings ls --all", "not the newest entry")
	pressLine(m, tea.KeyMsg{Type: tea.KeyLeft}, right)
	require.Equal(t, "fi", m.in.Value(), "taken from inside the line")
	pressLine(m, right)
	require.Equal(t, "findings ls --all", m.in.Value())
}

func TestForensicsModel_EveryKeyCountsAsUse(t *testing.T) {
	keys := 0
	m := NewForensicsModel(view.NewSession(nil, true), ForensicsOptions{Mirror: true, OnKey: func() { keys++ }})
	m.Update(tea.KeyMsg{Type: tea.KeyDown})
	m.Update(key("q"))
	m.Update(tea.WindowSizeMsg{Width: 80, Height: 24})
	require.Equal(t, 2, keys)
}
