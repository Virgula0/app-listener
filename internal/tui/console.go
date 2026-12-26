package tui

import (
	"bytes"
	"io"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/charmbracelet/lipgloss"
)

// ClearTerminal erases the screen and the scrollback, like clear(1).
const ClearTerminal = "\x1b[H\x1b[2J\x1b[3J"

// BannerRow is one line of a banner: a label and its value.
type BannerRow struct{ Label, Value string }

// Banner is a titled box for w, its rows cut to width (0: not cut).
func Banner(w io.Writer, width int, title string, rows []BannerRow) string {
	r := lipgloss.NewRenderer(w)
	label := r.NewStyle().Foreground(lipgloss.Color("141"))
	wide := 0
	for _, row := range rows {
		wide = max(wide, lipgloss.Width(row.Label))
	}
	lines := make([]string, 0, 1+len(rows))
	lines = append(lines, r.NewStyle().Bold(true).Foreground(lipgloss.Color("205")).Render(title))
	for _, row := range rows {
		lines = append(lines, label.Render(row.Label+strings.Repeat(" ", wide-lipgloss.Width(row.Label)))+"  "+
			sanitizeTerminalText(row.Value))
	}
	if width > 0 {
		cut := r.NewStyle().MaxWidth(max(width-4, 1)) // the border and its padding
		for i := range lines {
			lines[i] = cut.Render(lines[i])
		}
	}
	return r.NewStyle().Border(lipgloss.RoundedBorder()).BorderForeground(lipgloss.Color("240")).
		Padding(0, 1).Render(strings.Join(lines, "\n"))
}

// ErrorText is s in the color of an error on w.
func ErrorText(w io.Writer, s string) string {
	return lipgloss.NewRenderer(w).NewStyle().Bold(true).Foreground(lipgloss.Color("196")).Render(s)
}

// valueColors are the table cells worth a color, by column, then by the cell's first word.
var valueColors = map[string]map[string]lipgloss.Color{
	"SEVERITY": {"low": "245", "medium": "214", "high": "208", "critical": "196"},
	"VERDICT":  {"benign": "76", "malicious": "196", "ignore-exe": "245", verdictUnmarked: "214"},
	"STATUS": {"collecting": "76", "scoring": "76", "interrupted": "214", "starting": "214", "stopping": "214",
		"not scoring": "196", "unusable": "196", "stopped": "245", "idle": "245", "not loaded": "245"},
	"PHASE": {"baseline": "45", "detection": "76"},
}

// tableCells finds a table row's cells: two spaces or more separate them.
var tableCells = regexp.MustCompile(`\S+(?: \S+)*`)

type paintColumn struct {
	start  int // in runes, as tabwriter pads
	values map[string]lipgloss.Color
}

// Painter colors a command's plain output line by line: table headers and known values under them,
// headings and diffs. Taking the colors out gives back what was written.
type Painter struct {
	w       io.Writer
	style   *lipgloss.Renderer
	partial []byte
	table   bool
	columns []paintColumn
}

func NewPainter(w io.Writer) *Painter { return &Painter{w: w, style: lipgloss.NewRenderer(w)} }

func (p *Painter) Write(b []byte) (int, error) {
	p.partial = append(p.partial, b...)
	for {
		line, rest, ok := bytes.Cut(p.partial, []byte("\n"))
		if !ok {
			return len(b), nil
		}
		_, err := io.WriteString(p.w, p.line(string(line))+"\n")
		p.partial = rest
		if err != nil {
			return 0, err
		}
	}
}

// Flush writes a last line that had no line break.
func (p *Painter) Flush() {
	_, _ = io.WriteString(p.w, p.line(string(p.partial)))
	p.partial = nil
}

func (p *Painter) line(s string) string {
	fg := func(c lipgloss.Color, s string) string { return p.style.NewStyle().Foreground(c).Render(s) }
	switch {
	case s == "":
		p.table = false
	case p.header(s):
		return p.style.NewStyle().Bold(true).Foreground(lipgloss.Color("39")).Render(s)
	case p.table:
		return p.row(s, fg)
	case strings.HasSuffix(s, ":") && !strings.HasPrefix(s, " "):
		return p.style.NewStyle().Bold(true).Render(s)
	case strings.HasPrefix(s, "+"):
		return fg("76", s)
	case strings.HasPrefix(s, "-"):
		return fg("196", s)
	case strings.HasPrefix(s, "@@"):
		return fg("45", s)
	}
	return s
}

// header reports whether s starts a table, and notes the columns whose values get a color.
func (p *Painter) header(s string) bool {
	cells := tableCells.FindAllStringIndex(s, -1)
	if len(cells) < 2 || cells[0][0] != 0 || !unicode.IsUpper(rune(s[0])) || strings.ToUpper(s) != s {
		return false
	}
	p.table, p.columns = true, nil
	for _, c := range cells {
		if values := valueColors[s[c[0]:c[1]]]; values != nil {
			p.columns = append(p.columns, paintColumn{utf8.RuneCountInString(s[:c[0]]), values})
		}
	}
	return true
}

func (p *Painter) row(s string, fg func(lipgloss.Color, string) string) string {
	var b strings.Builder
	runes, at := []rune(s), 0
	for _, c := range p.columns {
		if c.start < at || c.start >= len(runes) {
			continue
		}
		cell := tableCells.FindString(string(runes[c.start:]))
		word, _, _ := strings.Cut(cell, ":") // "collecting: sealing 40%"
		color, ok := c.values[word]
		if !ok {
			continue
		}
		end := c.start + utf8.RuneCountInString(cell)
		b.WriteString(string(runes[at:c.start]) + fg(color, cell))
		at = end
	}
	return b.String() + string(runes[at:])
}
