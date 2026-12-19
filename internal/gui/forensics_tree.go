//go:build gui

package gui

import (
	"cmp"
	"image/color"
	"slices"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/canvas"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"

	"github.com/Virgula0/app-listener/internal/forensics"
	"github.com/Virgula0/app-listener/internal/forensics/graph"
	"github.com/Virgula0/app-listener/internal/forensics/view"
	"github.com/Virgula0/app-listener/internal/logging"
)

// lineageList renders a view.Tree: a caret toggles a process, selecting an edge row drills into
// it, selecting a process row picks it for a pivot.
type lineageList struct {
	tree   *view.Tree
	rows   []view.Row
	list   *widget.List
	onEdge func(*graph.Edge)
	onProc func(graph.NodeID)
}

func newLineageList(onEdge func(*graph.Edge), onProc func(graph.NodeID)) *lineageList {
	l := &lineageList{onEdge: onEdge, onProc: onProc}
	l.list = widget.NewList(func() int { return len(l.rows) }, l.newRow, l.updateRow)
	l.list.OnSelected = func(i widget.ListItemID) {
		if i < 0 || i >= len(l.rows) {
			return
		}
		if r := l.rows[i]; r.Kind == view.RowEdge {
			l.onEdge(r.Edge)
		} else {
			l.onProc(r.Node)
		}
	}
	return l
}

func (l *lineageList) set(t *view.Tree) {
	l.tree = t
	l.refresh()
	l.list.UnselectAll()
	l.list.ScrollToTop()
}

func (l *lineageList) refresh() {
	l.rows = nil
	if l.tree != nil {
		l.rows = l.tree.Rows()
	}
	l.list.Refresh()
}

// toggle expands or collapses row i (a process row with children or activity).
func (l *lineageList) toggle(i int) {
	if i < 0 || i >= len(l.rows) || !l.rows[i].Expandable {
		return
	}
	l.tree.Toggle(l.rows[i].Node)
	l.refresh()
}

func (l *lineageList) newRow() fyne.CanvasObject {
	indent := canvas.NewRectangle(color.Transparent)
	caret := newButton("", theme.MenuDropDownIcon(), nil)
	caret.Importance = widget.LowImportance
	dot := canvas.NewCircle(color.Transparent)
	label := widget.NewLabel("")
	label.Truncation = fyne.TextTruncateEllipsis
	return container.NewBorder(nil, nil, container.NewHBox(indent, caret, container.NewCenter(
		container.NewGridWrap(fyne.NewSquareSize(10), dot))), nil, label)
}

func (l *lineageList) updateRow(i widget.ListItemID, o fyne.CanvasObject) {
	if i >= len(l.rows) {
		return
	}
	r := l.rows[i]
	box := o.(*fyne.Container)
	label := box.Objects[0].(*widget.Label)
	lead := box.Objects[1].(*fyne.Container)
	indent := lead.Objects[0].(*canvas.Rectangle)
	caret := lead.Objects[1].(*handButton)
	dot := lead.Objects[2].(*fyne.Container).Objects[0].(*fyne.Container).Objects[0].(*canvas.Circle)

	indent.SetMinSize(fyne.NewSize(float32(r.Depth*gIndent), 1))
	switch {
	case r.Kind == view.RowEdge:
		caret.Hide()
	case r.Expanded:
		caret.SetIcon(theme.MenuDropDownIcon())
		caret.Show()
	default:
		caret.SetIcon(theme.MenuExpandIcon())
		caret.Show()
	}
	if r.Expandable {
		caret.Enable()
	} else {
		caret.Disable()
	}
	caret.OnTapped = func() { l.toggle(i) }
	dot.FillColor = themeColor(outcomeColor(r.Outcome))
	dot.Refresh()
	label.Importance, label.TextStyle = outcomeImportance(r.Outcome), fyne.TextStyle{Bold: r.Kind == view.RowProc}
	label.SetText(logging.SanitizeText(r.Text))
	box.Refresh() // the indent changed the lead's width: lay the row out again
}

func outcomeImportance(o forensics.Outcome) widget.Importance {
	switch o {
	case forensics.OutcomeDenied:
		return widget.DangerImportance
	case forensics.OutcomeFailed:
		return widget.WarningImportance
	}
	return widget.MediumImportance
}

// Tab icons shared by the finding and the pivot views.
const (
	iconGraph = "plugs-connected"
	iconTree  = "list-bullets"
)

var eventColumns = []column{
	{labelTime, 110}, {labelProcess, 170}, {"Kind", 70}, {"Op", 100}, {"Object", 360}, {"Bytes", 80},
	{"Outcome", 90}, {"Detail", 260},
}

// newEventTable shows *rows (timeline, drill-down, pivot records); a denial is red and bold.
func newEventTable(rows *[]view.EventRow) *dataTable {
	return newDataTable(eventColumns, func() int { return len(*rows) }, func(row, col int) cell {
		e := &(*rows)[row]
		c := cell{}
		switch col {
		case 0:
			c.text = e.Time
		case 1:
			c.text = e.Proc
		case 2:
			c.text = e.Kind
		case 3:
			c.text = e.Op
		case 4:
			c.text = e.Object
		case 5:
			c.text = e.Bytes
		case 6:
			c.text = e.OutcomeText
		default:
			c.text = e.Detail
		}
		c.text = logging.SanitizeText(c.text)
		if e.Outcome == forensics.OutcomeDenied {
			c.importance, c.bold = widget.DangerImportance, true
		}
		return c
	}, nil)
}

// eventRows formats records for an event table, in time order.
func eventRows(recs []forensics.Record) []view.EventRow {
	out := make([]view.EventRow, len(recs))
	for i := range recs {
		out[i] = view.EventRowOf(&recs[i])
	}
	sortEventRows(out)
	return out
}

func sortEventRows(rows []view.EventRow) {
	slices.SortFunc(rows, func(a, b view.EventRow) int { return cmp.Or(cmp.Compare(a.Wall, b.Wall), cmp.Compare(a.ID, b.ID)) })
}
