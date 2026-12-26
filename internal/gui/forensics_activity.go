//go:build gui

package gui

import (
	"cmp"
	"slices"
	"strings"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/widget"

	"github.com/Virgula0/app-listener/internal/forensics"
	"github.com/Virgula0/app-listener/internal/forensics/graph"
	"github.com/Virgula0/app-listener/internal/forensics/view"
	"github.com/Virgula0/app-listener/internal/logging"
)

const iconGraph = "plugs-connected"

// outcomeFilters are the timeline's outcome choices, by label.
var outcomeFilters = map[string]forensics.Outcome{labelDenied: forensics.OutcomeDenied,
	labelAllowed: forensics.OutcomeAllowed, "Failed": forensics.OutcomeFailed}

const labelAllOutcomes = "All outcomes"

// activityView shows one set of records, a finding's or a pivot's: the graph and the timeline, with
// the side panel beside them.
type activityView struct {
	p     *forensicsPage
	root  *fyne.Container
	tabs  *tabBar
	graph *graphPane
	insp  *inspector
	split *sideSplit
	// graphTab is the Graph tab's index; the tabs before it (the overview) hide an empty side panel.
	graphTab int

	dataset string
	g       *graph.Graph
	recs    []forensics.Record
	byID    map[int64]int

	table   *dataTable
	events  []view.EventRow
	search  *widget.Entry
	outcome *handSelect
	count   *widget.Label
}

func newActivityView(p *forensicsPage, lead ...tabItem) *activityView {
	a := &activityView{p: p, split: &sideSplit{empty: true}, graphTab: len(lead)}
	a.insp = newInspector(a.split, func(n graph.NodeID) { p.pivotOn(a.dataset, n) }, a.showInGraph,
		func(s string) { p.s.app.Clipboard().SetContent(s) }, a.deselect)
	a.graph = newGraphPane(a.inspectNode)
	a.tabs = newTabBar(append(slices.Clone(lead), tabItem{"Graph", iconGraph, a.graph.root},
		tabItem{"Timeline", "pulse", a.timeline()})...)
	a.root = container.New(a.split, a.tabs.root, a.insp.root)
	a.graph.flow.onUse = p.used
	a.tabs.onSelect = func(i int) {
		p.used()
		a.split.keepEmpty = i >= a.graphTab
		a.root.Refresh()
	}
	return a
}

func (a *activityView) timeline() fyne.CanvasObject {
	p := a.p
	a.table = newDataTable([]column{{labelTime, 105}, {labelProcess, 150}, {"Operation", 90}, {"Object", 0}, {"Size", 90}},
		func() int { return len(a.events) }, a.eventCell, func(i int) { p.used(); a.inspectEvent(a.events[i].ID) })
	a.search = newSearchEntry("Search events", func(string) { p.used(); a.filter() })
	a.outcome = newSelect([]string{labelAllOutcomes, labelDenied, "Failed", labelAllowed}, nil)
	a.outcome.Selected = labelAllOutcomes
	a.outcome.OnChanged = func(string) { p.used(); a.filter() }
	a.count = widget.NewLabel("")
	a.count.Importance = widget.LowImportance
	return container.NewBorder(newWrapRow(container.NewGridWrap(fyne.NewSize(240, a.search.MinSize().Height), a.search),
		a.outcome, a.count), nil, nil, nil, a.table)
}

func (a *activityView) eventCell(row, col int) cell {
	e := &a.events[row]
	c := cell{}
	switch col {
	case 0:
		c.text = e.Time
	case 1:
		c.text = e.Proc
	case 2:
		c.text = e.Op
	case 3:
		c.text, c.tail = e.Object, true
	default:
		c.text = e.Bytes
	}
	c.text = logging.SanitizeText(c.text)
	if c.importance = outcomeImportance(e.Outcome); e.Outcome == forensics.OutcomeDenied {
		c.bold = true
	}
	return c
}

// set shows recs and their graph; root is the episode's root and cited what a finding rests on.
func (a *activityView) set(dataset string, g *graph.Graph, root forensics.ProcKey, cited map[int64]bool, recs []forensics.Record) {
	a.dataset, a.g, a.recs = dataset, g, slices.Clone(recs)
	slices.SortFunc(a.recs, func(x, y forensics.Record) int { return cmp.Or(cmp.Compare(x.Wall, y.Wall), cmp.Compare(x.ID, y.ID)) })
	a.byID = make(map[int64]int, len(a.recs))
	for i := range a.recs {
		a.byID[a.recs[i].ID] = i
	}
	a.insp.clear()
	a.graph.set(view.NewFlow(g, root, cited))
	a.search.SetText("")
	a.outcome.SetSelected(labelAllOutcomes)
	a.filter()
	a.tabs.SelectIndex(0)
}

// filter shows the events matching the timeline's search and outcome.
func (a *activityView) filter() {
	text := strings.ToLower(strings.TrimSpace(a.search.Text))
	want, one := outcomeFilters[a.outcome.Selected]
	a.events = nil
	for i := range a.recs {
		if one && a.recs[i].Outcome != want {
			continue
		}
		e := view.EventRowOf(&a.recs[i])
		if text == "" || strings.Contains(strings.ToLower(strings.Join([]string{e.Proc, e.Op, e.Object, e.Detail}, "\n")), text) {
			a.events = append(a.events, e)
		}
	}
	a.count.SetText(plural(len(a.events), "event"))
	a.table.reset()
	a.table.ScrollToTop()
}

// deselect empties the side panel.
func (a *activityView) deselect() {
	a.insp.clear()
	a.graph.flow.clearSelection()
	a.table.reset()
	a.root.Refresh()
}

func (a *activityView) inspect(in *inspected) {
	a.insp.set(in)
	a.root.Refresh()
	a.loadEvents(in.events)
}

func (a *activityView) inspectNode(n *view.FlowNode) {
	flow := a.graph.flow.flow
	var owner *view.FlowNode
	if n.Parent >= 0 {
		owner = &flow.Nodes()[n.Parent]
	}
	a.inspect(inspectBox(n, owner, flow.Target(n)))
	if i := a.graph.flow.selected; !a.graph.flow.visible(a.graph.flow.rect(i)) {
		a.graph.flow.reveal(i) // the side panel took the place it was in
	}
}

func (a *activityView) inspectEvent(id int64) {
	if i, ok := a.byID[id]; ok {
		a.inspect(inspectEvent(&a.recs[i], view.EdgeWith(a.g, id)))
	}
}

// showEvidence lists the records an overview line rests on.
func (a *activityView) showEvidence(text string, ids []int64) {
	in := &inspected{title: text, info: "what this line rests on", events: ids, objects: true}
	for _, id := range ids {
		if in.edge = view.EdgeWith(a.g, id); in.edge != nil {
			break
		}
	}
	a.inspect(in)
}

func (a *activityView) showInGraph(e *graph.Edge) {
	flow := a.graph.flow
	i := flow.flow.Locate(e)
	if i < 0 {
		return
	}
	flow.measure()
	a.tabs.SelectIndex(a.graphTab)
	flow.selectBox(i)
	flow.reveal(i)
}

// loadEvents lists the records with ids: those on hand at once, the rest from the dataset.
func (a *activityView) loadEvents(ids []int64) {
	if len(ids) == 0 {
		return
	}
	var rows []view.EventRow
	var missing []int64
	for _, id := range ids {
		if i, ok := a.byID[id]; ok {
			rows = append(rows, view.EventRowOf(&a.recs[i]))
		} else {
			missing = append(missing, id)
		}
	}
	sortEventRows(rows)
	a.insp.setEvents(rows, plural(len(ids), "event"))
	if len(missing) == 0 || a.p.sess == nil {
		return
	}
	dataset, sess := a.dataset, a.p.sess
	var recs []forensics.Record
	var notes []string
	var err error
	a.p.run(a.insp.pane, "loading events", func() { recs, notes, err = sess.Records(dataset, missing) }, func() {
		if err != nil {
			a.insp.setEvents(rows, logging.SanitizeText(err.Error()))
			return
		}
		for i := range recs {
			rows = append(rows, view.EventRowOf(&recs[i]))
		}
		sortEventRows(rows)
		a.insp.setEvents(rows, listSummary(len(rows), "event", notes))
	})
}

func sortEventRows(rows []view.EventRow) {
	slices.SortFunc(rows, func(a, b view.EventRow) int { return cmp.Or(cmp.Compare(a.Wall, b.Wall), cmp.Compare(a.ID, b.ID)) })
}
