//go:build gui

package gui

import (
	"strconv"
	"strings"
	"time"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"

	"github.com/Virgula0/app-listener/internal/forensics"
	"github.com/Virgula0/app-listener/internal/forensics/graph"
	"github.com/Virgula0/app-listener/internal/forensics/view"
	"github.com/Virgula0/app-listener/internal/logging"
)

// inspected is what the side panel shows: an item of the graph, an event, or a line's evidence.
type inspected struct {
	title, info string
	outcome     forensics.Outcome
	// node is what Pivot acts on, edge what Show in graph goes to; either may be empty.
	node graph.NodeID
	edge *graph.Edge
	// events are the record ids to list; objects adds what each one touched.
	events  []int64
	objects bool
}

// inspector is the side panel: the selected item in full, what can be done with it, and its events.
type inspector struct {
	root  fyne.CanvasObject
	hint  *widget.Label
	body  *fyne.Container
	split *sideSplit

	title, info *widget.Label
	pivot, show *handButton
	copyBtn     *handButton
	note        *widget.Label
	list        *widget.List
	pane        *loadingPane
	rows        []view.EventRow
	objects     bool
	cur         inspected
}

func newInspector(split *sideSplit, onPivot func(graph.NodeID), onShow func(*graph.Edge), onCopy func(string), onClose func()) *inspector {
	v := &inspector{split: split, title: widget.NewLabel(""), info: mutedText(""), note: mutedText("")}
	v.title.Wrapping, v.title.TextStyle = fyne.TextWrapWord, fyne.TextStyle{Bold: true}
	v.hint = mutedText("Select an item to see its details and events here.")
	v.pivot = newButton("Pivot", icon("magnifying-glass"), func() { onPivot(v.cur.node) })
	v.show = newButton("Show in graph", icon(iconGraph), func() { onShow(v.cur.edge) })
	v.copyBtn = newButton("Copy", icon("copy"), func() { onCopy(v.cur.title) })
	closeBtn := newButton("", icon("x"), onClose)
	closeBtn.Importance = widget.LowImportance
	v.list = widget.NewList(func() int { return len(v.rows) }, newEventLines, v.updateLines)
	v.pane = newLoadingPane(v.list)
	details := newFadeVScroll(container.NewVBox(v.title, v.info, newWrapRow(v.pivot, v.show, v.copyBtn)))
	head := container.NewBorder(nil, nil, sectionTitle("SELECTED"), closeBtn)
	v.body = container.NewBorder(head, nil, nil, nil,
		container.New(&inspectorLayout{}, details, container.NewBorder(v.note, nil, nil, nil, v.pane.root)))
	p := newPanel(container.NewStack(v.hint, v.body))
	p.inset = 8
	v.root = p
	v.clear()
	return v
}

func (v *inspector) clear() {
	v.pane.cancel()
	v.cur, v.rows, v.split.empty = inspected{}, nil, true
	v.body.Hide()
	v.hint.Show()
}

// set shows in; its events follow with setEvents.
func (v *inspector) set(in *inspected) {
	v.pane.cancel()
	v.cur, v.objects, v.split.empty = *in, in.objects, false
	v.title.Importance = outcomeImportance(in.outcome)
	v.title.SetText(logging.SanitizeText(in.title))
	v.info.SetText(sanitizeLines(in.info))
	v.pivot.Hidden, v.show.Hidden = !view.Pivotable(in.node), in.edge == nil
	v.setEvents(nil, "")
	v.hint.Hide()
	v.body.Show()
	v.body.Refresh()
}

// setEvents lists rows under a note.
func (v *inspector) setEvents(rows []view.EventRow, note string) {
	v.rows = rows
	v.note.SetText(note)
	v.list.UnselectAll()
	v.list.Refresh()
	v.list.ScrollToTop()
}

// sanitizeLines sanitizes s but keeps its own line breaks.
func sanitizeLines(s string) string {
	lines := strings.Split(s, "\n")
	for i := range lines {
		lines[i] = logging.SanitizeText(lines[i])
	}
	return strings.Join(lines, "\n")
}

// newEventLines is one event as two lines: when, what and how much, then its object or detail.
func newEventLines() fyne.CanvasObject {
	top, sub := widget.NewLabel(""), widget.NewLabel("")
	for _, l := range []*widget.Label{top, sub} {
		l.Truncation, l.SizeName = fyne.TextTruncateEllipsis, theme.SizeNameCaptionText
	}
	sub.Importance = widget.LowImportance
	return container.New(tightVBox{}, top, sub)
}

func (v *inspector) updateLines(i widget.ListItemID, o fyne.CanvasObject) {
	if i >= len(v.rows) {
		return
	}
	e, box := &v.rows[i], o.(*fyne.Container)
	top, sub := box.Objects[0].(*widget.Label), box.Objects[1].(*widget.Label)
	text := e.Time + "  " + e.Op
	if e.Bytes != "-" {
		text += "  " + e.Bytes
	}
	if e.Outcome != forensics.OutcomeAllowed {
		text += "  " + e.OutcomeText
	}
	top.Importance, top.TextStyle = outcomeImportance(e.Outcome), fyne.TextStyle{Bold: e.Outcome == forensics.OutcomeDenied}
	top.SetText(logging.SanitizeText(text))
	detail := e.Detail
	if v.objects {
		detail = e.Proc + "  " + e.Object
	}
	sub.SetText(fitTail(logging.SanitizeText(detail), sub.Size().Width-2*theme.InnerPadding(), theme.CaptionTextSize(), sub.TextStyle))
}

// tightVBox stacks labels without the gap their inner padding makes.
type tightVBox struct{}

const tightOverlap = 12

func (tightVBox) Layout(objs []fyne.CanvasObject, size fyne.Size) {
	y := float32(0)
	for _, o := range objs {
		h := o.MinSize().Height
		o.Move(fyne.NewPos(0, y))
		o.Resize(fyne.NewSize(size.Width, h))
		y += h - tightOverlap
	}
}

func (tightVBox) MinSize(objs []fyne.CanvasObject) fyne.Size {
	s := fyne.NewSize(0, tightOverlap)
	for _, o := range objs {
		m := o.MinSize()
		s = fyne.NewSize(max(s.Width, m.Width), s.Height+m.Height-tightOverlap)
	}
	return s
}

// inspectorLayout puts the details over the events, or beside them when the panel is wide and low.
type inspectorLayout struct{}

const inspectorWide = 480

func (inspectorLayout) Layout(objs []fyne.CanvasObject, size fyne.Size) {
	details, events := objs[0], objs[1]
	details.Move(fyne.Position{})
	if size.Width >= inspectorWide {
		w := size.Width / 2
		details.Resize(fyne.NewSize(w, size.Height))
		events.Move(fyne.NewPos(w, 0))
		events.Resize(fyne.NewSize(size.Width-w, size.Height))
		return
	}
	// A wrapped label knows its height only at its width.
	details.Resize(fyne.NewSize(size.Width, size.Height))
	h := min(details.(*fadeScroll).content.MinSize().Height, size.Height*0.55)
	details.Resize(fyne.NewSize(size.Width, h))
	events.Move(fyne.NewPos(0, h))
	events.Resize(fyne.NewSize(size.Width, max(0, size.Height-h)))
}

func (inspectorLayout) MinSize([]fyne.CanvasObject) fyne.Size { return fyne.NewSize(120, 44) }

// inspectBox describes a box of the graph; owner is the process it hangs under, nil for a process.
func inspectBox(n, owner *view.FlowNode, t *graph.Node) *inspected {
	in := &inspected{title: n.Label, node: n.Node, outcome: n.Outcome}
	if n.Kind == view.RowProc {
		in.info = "process, " + n.Detail
		if n.Outcome == forensics.OutcomeDenied {
			in.info += "\nsomething under it was denied"
		}
		if t != nil {
			in.info += "\nuid " + t.Attrs["uid"] + ", executable " + t.Attrs["exe"] + "\n" + span(t.FirstSeen, t.LastSeen)
		}
		return in
	}
	in.events = n.Events()
	kind := "item"
	if t != nil {
		kind = t.Kind.String()
		if c := t.Attrs["class"]; c != "" {
			kind += " (" + c + ")"
		}
	}
	in.info = kind + "\n" + n.Detail
	if n.Outcome != forensics.OutcomeDenied { // a denied edge's own text says so
		in.info += ", " + n.Outcome.Label()
	}
	if owner != nil {
		in.info += "\nby " + owner.Label + " " + owner.Detail
	}
	first, last := n.Edges[0].FirstTS, n.Edges[0].LastTS
	for _, e := range n.Edges {
		last = max(last, e.LastTS)
	}
	in.info += "\n" + span(first, last)
	if n.Cited {
		in.info += "\nthe finding rests on it"
	}
	return in
}

// inspectEvent describes one record; e is the graph edge that holds it, when there is one.
func inspectEvent(r *forensics.Record, e *graph.Edge) *inspected {
	row := view.EventRowOf(r)
	in := &inspected{title: row.Object, outcome: r.Outcome, edge: e}
	if in.title == "" {
		in.title = r.ExePath
	}
	lines := []string{row.Op + ", " + row.OutcomeText}
	if row.Bytes != "-" {
		lines[0] += ", " + row.Bytes
	}
	lines = append(lines, "by "+row.Proc+" "+r.ExePath, "at "+wallTime(r.Wall)+", record "+strconv.FormatInt(r.ID, 10)+" ("+row.Kind+")")
	if row.Detail != "" {
		lines = append(lines, row.Detail)
	}
	if e != nil {
		in.node = e.Dst
	}
	in.info = strings.Join(lines, "\n")
	return in
}

func span(from, to int64) string {
	if from == to {
		return "at " + wallTime(from)
	}
	return "from " + wallTime(from) + " to " + wallTime(to)
}

func wallTime(ns int64) string { return time.Unix(0, ns).Local().Format(view.TimeLayout) }
