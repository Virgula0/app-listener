package tui

import (
	"cmp"
	"fmt"
	"slices"
	"strings"

	"github.com/Virgula0/app-listener/internal/forensics"
	"github.com/Virgula0/app-listener/internal/forensics/doc"
	"github.com/Virgula0/app-listener/internal/forensics/graph"
	"github.com/Virgula0/app-listener/internal/forensics/view"
	"github.com/Virgula0/app-listener/internal/forensics/wire"
)

type paneKind int

const (
	paneTree paneKind = iota
	paneTimeline
	paneExplain
	paneRecords
	paneRule
	// The models pages' panes come last: see onModels.
	paneModels
	paneDatasets
	paneReview
	paneModelText
)

func (k paneKind) String() string {
	return [...]string{"lineage", "timeline", "explain", "events", "daemon.conf changes", "models", "datasets", "review", "model"}[k]
}

// fpage is one screen above the findings list: a finding, a pivot, or a list of raw events.
type fpage struct {
	title   string
	dataset string
	// finding is set on a finding page: verdict, export and explain act on it.
	finding *doc.Finding
	tree    *view.Tree
	events  []view.EventRow
	explain []explainItem
	// The models pages: the stored models, the datasets to train on, a review, a model's details (with
	// the hash its load key takes).
	models    []wire.ModelRow
	choices   []view.DatasetChoice
	review    *modelReview
	text      []string
	modelHash string
	// apply sends the rule edits whose diff the page shows, for finding ruleOf.
	apply  func() error
	ruleOf int64

	panes  []paneKind
	pane   int
	cursor map[paneKind]int
}

// explainItem is a block title (no line) or one explain line.
type explainItem struct {
	title string
	line  *view.Line
}

func findingPage(f *doc.Finding) *fpage {
	return &fpage{title: fmt.Sprintf("finding %d", f.ID), dataset: f.Dataset, finding: f,
		tree: view.NewTree(&f.Graph, f.Episode.Root), events: view.Timeline(f),
		explain: explainItems(f), panes: []paneKind{paneTree, paneTimeline, paneExplain}, cursor: map[paneKind]int{}}
}

func explainItems(f *doc.Finding) []explainItem {
	var out []explainItem
	for _, b := range view.Explain(f) {
		out = append(out, explainItem{title: b.Title})
		for i := range b.Lines {
			out = append(out, explainItem{line: &b.Lines[i]})
		}
	}
	return out
}

func rulePage(id int64, diff string, apply func() error) *fpage {
	lines := strings.Split(strings.TrimRight(diff, "\n"), "\n")
	for i := range lines {
		lines[i] = sanitizeTerminalText(lines[i])
	}
	return &fpage{title: fmt.Sprintf("rule for finding %d", id), ruleOf: id, apply: apply, text: lines,
		panes: []paneKind{paneRule}, cursor: map[paneKind]int{}}
}

func pivotPage(dataset string, res *view.PivotResult) *fpage {
	return &fpage{title: "pivot on " + string(res.Node), dataset: dataset,
		tree: view.NewTree(res.Graph, forensics.ProcKey{}), events: eventRows(res.Records),
		panes: []paneKind{paneTree, paneRecords}, cursor: map[paneKind]int{}}
}

func recordsPage(title, dataset string, recs []forensics.Record) *fpage {
	return &fpage{title: title, dataset: dataset, events: eventRows(recs),
		panes: []paneKind{paneRecords}, cursor: map[paneKind]int{}}
}

func eventRows(recs []forensics.Record) []view.EventRow {
	out := make([]view.EventRow, len(recs))
	for i := range recs {
		out[i] = view.EventRowOf(&recs[i])
	}
	slices.SortFunc(out, func(a, b view.EventRow) int { return cmp.Or(cmp.Compare(a.Wall, b.Wall), cmp.Compare(a.ID, b.ID)) })
	return out
}

func (p *fpage) treeRows() []view.Row {
	if p.tree == nil {
		return nil
	}
	return p.tree.Rows()
}

// treeRow is the selected lineage row, when the lineage pane is showing.
func (p *fpage) treeRow() (view.Row, bool) {
	if p.panes[p.pane] != paneTree {
		return view.Row{}, false
	}
	rows := p.treeRows()
	i := p.cursor[paneTree]
	if i >= len(rows) {
		return view.Row{}, false
	}
	return rows[i], true
}

func (p *fpage) explainLine() (*view.Line, bool) {
	i := p.cursor[paneExplain]
	if p.panes[p.pane] != paneExplain || i >= len(p.explain) || p.explain[i].line == nil {
		return nil, false
	}
	return p.explain[i].line, true
}

func (p *fpage) clampCursor() {
	k := p.panes[p.pane]
	p.cursor[k] = clampIndex(p.cursor[k], len(p.lines()))
}

// lines is the current pane as plain display text, one entry per selectable line.
func (p *fpage) lines() []string {
	if p.onModels() {
		return p.modelLines()
	}
	switch p.panes[p.pane] {
	case paneTree:
		rows := p.treeRows()
		out := make([]string, len(rows))
		for i := range rows {
			out[i] = treeLine(&rows[i])
		}
		return out
	case paneExplain:
		out := make([]string, len(p.explain))
		for i, it := range p.explain {
			out[i] = explainText(it)
		}
		return out
	case paneRule:
		return p.text
	}
	out := make([]string, len(p.events))
	for i := range p.events {
		out[i] = recordLine(&p.events[i])
	}
	return out
}

func treeLine(r *view.Row) string {
	fold := "  "
	if r.Expandable {
		fold = "▸ "
		if r.Expanded {
			fold = "▾ "
		}
	}
	tag := "[" + r.Outcome.Label() + "]"
	switch {
	case r.Edge != nil && r.Edge.Type == graph.EdgeDenied:
		tag = "" // the edge text already says DENIED
	case r.Kind == view.RowProc:
		tag = ""
		if r.Outcome == forensics.OutcomeDenied || r.Outcome == forensics.OutcomeFailed {
			tag = "[has " + r.Outcome.Label() + "]"
		}
	}
	return sanitizeTerminalText(strings.Repeat("  ", r.Depth) + fold + strings.TrimSpace(tag+" "+r.Text))
}

func explainText(it explainItem) string {
	if it.line == nil {
		return sanitizeTerminalText(it.title)
	}
	text := "  " + it.line.Text
	if n := len(it.line.Evidence); n > 0 {
		text += fmt.Sprintf("  [%d evidence]", n)
	}
	return sanitizeTerminalText(text)
}

func recordLine(e *view.EventRow) string {
	cols := []string{e.Time, e.OutcomeText, e.Kind, e.Op, e.Proc, e.Object, e.Bytes}
	if e.Detail != "" {
		cols = append(cols, e.Detail)
	}
	return sanitizeTerminalText(strings.Join(cols, "  "))
}

func listLine(r view.ListRow) string { //nolint:gocritic // a row, formatted once
	return sanitizeTerminalText(fmt.Sprintf("#%-6d %-19s %-8s %-6s %-10s %-9s %s",
		r.ID, cmp.Or(r.Time, "-"), r.Severity, r.Score, r.Sources, r.Verdict, r.Title))
}

// paneLines is what the cursor moves over and where it is (the list when no page is open).
func (m *forensicsModel) paneLines() (lines []string, cursor int) {
	if p := m.page(); p != nil {
		return p.lines(), p.cursor[p.panes[p.pane]]
	}
	out := make([]string, 0, m.list.Len())
	for i := range m.list.Groups() {
		out = append(out, listLine(view.GroupRowOf(&m.list.Groups()[i])))
	}
	for _, f := range m.list.Items() {
		out = append(out, listLine(view.ListRowOf(f)))
	}
	return out, m.listCursor
}

// lineOutcome colors a pane line by what happened.
func (p *fpage) lineOutcome(i int) forensics.Outcome {
	switch p.panes[p.pane] {
	case paneTree:
		if rows := p.treeRows(); i < len(rows) {
			return rows[i].Outcome
		}
	case paneExplain:
		if i < len(p.explain) && p.explain[i].line != nil {
			return p.explain[i].line.Outcome
		}
	default:
		if i < len(p.events) {
			return p.events[i].Outcome
		}
	}
	return forensics.OutcomeUnknown
}
