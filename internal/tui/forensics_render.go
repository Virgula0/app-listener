package tui

import (
	"fmt"
	"strings"
	"time"

	"github.com/charmbracelet/lipgloss"

	"github.com/Virgula0/app-listener/internal/forensics"
	"github.com/Virgula0/app-listener/internal/forensics/view"
)

var (
	fTitleStyle   = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("205"))
	fBannerStyle  = lipgloss.NewStyle().Foreground(lipgloss.Color("45"))
	fTabStyle     = lipgloss.NewStyle().Foreground(lipgloss.Color("245"))
	fTabOnStyle   = lipgloss.NewStyle().Bold(true).Underline(true).Foreground(lipgloss.Color("230"))
	fCursorStyle  = lipgloss.NewStyle().Reverse(true)
	fErrStyle     = lipgloss.NewStyle().Foreground(lipgloss.Color("196")).Bold(true)
	fStatusStyle  = lipgloss.NewStyle().Foreground(lipgloss.Color("250"))
	fBlockStyle   = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("214"))
	fOutcomeStyle = map[forensics.Outcome]lipgloss.Style{
		forensics.OutcomeAllowed: lipgloss.NewStyle().Foreground(lipgloss.Color("76")),
		forensics.OutcomeDenied:  lipgloss.NewStyle().Foreground(lipgloss.Color("196")).Bold(true),
		forensics.OutcomeFailed:  lipgloss.NewStyle().Foreground(lipgloss.Color("214")),
	}
)

const (
	fDefaultWidth  = 100
	fDefaultHeight = 30
	// fChrome: title, banner or blank, tabs, blank above the body; job or blank, status, help below.
	fChrome = 7
)

func (m *forensicsModel) size() (w, h int) {
	w, h = m.width, m.height
	if w <= 0 {
		w = fDefaultWidth
	}
	if h <= 0 {
		h = fDefaultHeight
	}
	return w, h
}

func (m *forensicsModel) bodyHeight() int {
	_, h := m.size()
	return max(h-fChrome, 3)
}

func (m *forensicsModel) View() string {
	w, _ := m.size()
	var b strings.Builder
	b.WriteString(fTitleStyle.Render(m.titleText()) + "\n")
	if m.opts.Banner != "" {
		b.WriteString(fBannerStyle.Render(sanitizeTerminalText(m.opts.Banner)))
	}
	b.WriteString("\n" + m.tabsText() + "\n\n")
	m.renderBody(&b)
	b.WriteString(m.jobText() + "\n" + m.statusText() + "\n")
	b.WriteString(fTabStyle.Render(m.helpText()))
	return lipgloss.NewStyle().MaxWidth(w).Render(b.String())
}

func (m *forensicsModel) titleText() string {
	title := "forensics analyze"
	if m.s.ReadOnly() {
		title += " (read-only mirror)"
	}
	p := m.page()
	if p == nil {
		title += ": findings"
		if g := m.list.Group(); g != nil {
			title += " like " + view.FindingTitle(g.Newest)
		}
		if m.filterText != "" {
			title += " [" + m.filterText + "]"
		}
		return sanitizeTerminalText(title)
	}
	title += ": " + p.title
	if f := p.finding; f != nil {
		r := view.ListRowOf(f)
		title += fmt.Sprintf("  %s  score %s  %s  %s  %s", r.Severity, r.Score, r.Sources, r.Verdict, r.Title)
	}
	return sanitizeTerminalText(title)
}

func (m *forensicsModel) tabsText() string {
	p := m.page()
	if p == nil {
		return m.listTabs()
	}
	parts := make([]string, len(p.panes))
	for i, k := range p.panes {
		if i == p.pane {
			parts[i] = fTabOnStyle.Render(k.String())
		} else {
			parts[i] = fTabStyle.Render(k.String())
		}
	}
	return strings.Join(parts, "  ")
}

func (m *forensicsModel) listTabs() string {
	name, order := "findings", "newest first"
	switch {
	case m.list.ShowsGroups():
		name, order = "groups", "most severe first"
	case m.list.Sort() == view.SortScore:
		order = "highest score first"
	}
	return fTabOnStyle.Render(name) + fTabStyle.Render("  "+order+"  "+m.list.Summary())
}

func (m *forensicsModel) renderBody(b *strings.Builder) {
	lines, cur := m.paneLines()
	h := m.bodyHeight()
	if len(lines) == 0 {
		if m.pending == 0 { // else the status line says what is loading
			b.WriteString(fStatusStyle.Render("  (nothing to show)"))
		}
		b.WriteString("\n")
		for range h - 1 {
			b.WriteString("\n")
		}
		return
	}
	start := max(0, min(cur-h/2, len(lines)-h))
	end := min(len(lines), start+h)
	for i := start; i < end; i++ {
		b.WriteString(m.styleLine(i, lines[i], i == cur) + "\n")
	}
	for range h - (end - start) {
		b.WriteString("\n")
	}
}

func (m *forensicsModel) styleLine(i int, text string, selected bool) string {
	style := lipgloss.NewStyle()
	if p := m.page(); p != nil {
		if p.panes[p.pane] == paneExplain && i < len(p.explain) && p.explain[i].line == nil {
			style = fBlockStyle
		} else if s, ok := fOutcomeStyle[p.lineOutcome(i)]; ok {
			style = s
		}
	}
	if selected {
		return fCursorStyle.Render("> " + text)
	}
	return style.Render("  " + text)
}

func (m *forensicsModel) statusText() string {
	if m.prompt != promptNone {
		return m.input.View()
	}
	if m.pending > 0 {
		return m.loadingText()
	}
	text := sanitizeTerminalText(m.status)
	if m.isErr {
		return fErrStyle.Render(text)
	}
	return fStatusStyle.Render(text)
}

var fLoadingStyle = newLoadingStyle(lipgloss.DefaultRenderer())

func (m *forensicsModel) loadingText() string {
	w, _ := m.size()
	return fLoadingStyle.line(m.spin.View(), forensics.Progress{Stage: m.loading}, time.Since(m.since), w)
}

func (m *forensicsModel) helpText() string {
	quit := "  q quit"
	if m.opts.Mirror {
		quit = ""
	}
	actions := "  v verdict  e export"
	if m.s.ReadOnly() {
		actions = ""
	}
	p := m.page()
	if f := m.findingOf(p); f != nil && len(f.RuleEdits) > 0 && m.opts.Rule != nil {
		actions += "  a review rule"
	}
	switch {
	case p.onModels():
		return m.modelHelp(p) + quit
	case p != nil && p.apply != nil:
		return "y apply and reload the daemon  esc back" + quit
	case p == nil:
		export := "  e export dataset"
		if m.s.ReadOnly() {
			export = ""
		}
		group := "g group repeats"
		switch {
		case m.list.Group() != nil:
			group = "esc all groups  g ungroup"
		case m.list.Grouped():
			group = "g ungroup"
		}
		return "up/down move  enter open  s sort  " + group + "  / filter  r reload  m models" + export + quit
	case p.panes[p.pane] == paneTree:
		return "enter toggle/drill  space toggle  +/- expand/collapse all  p pivot  tab pane  esc back" + actions + quit
	case p.panes[p.pane] == paneExplain:
		return "enter evidence  tab pane  esc back" + actions + quit
	}
	return "up/down move  tab pane  esc back" + actions + quit
}
