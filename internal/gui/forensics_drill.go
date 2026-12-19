//go:build gui

package gui

import (
	"slices"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/layout"
	"fyne.io/fyne/v2/widget"

	"github.com/Virgula0/app-listener/internal/forensics"
	"github.com/Virgula0/app-listener/internal/forensics/graph"
	"github.com/Virgula0/app-listener/internal/forensics/view"
	"github.com/Virgula0/app-listener/internal/logging"
)

// drillView lists the raw events behind the selected edge or explain line.
type drillView struct {
	drillBox   fyne.CanvasObject
	drillTitle *widget.Label
	drillNote  *widget.Label
	drillRows  []view.EventRow
	drillT     *dataTable
}

func (p *forensicsPage) buildDrill() {
	p.drillTitle = boldLabel("")
	p.drillTitle.Truncation = fyne.TextTruncateEllipsis
	p.drillNote = mutedText("")
	p.drillT = newEventTable(&p.drillRows)
	p.drillBox = newPanel(container.NewBorder(p.drillTitle, p.drillNote, nil, nil, p.drillT))
	p.clearDrill()
}

func (p *forensicsPage) clearDrill() {
	p.drillRows = nil
	p.drillT.reset()
	p.drillTitle.SetText("Events: select an edge in the graph or lineage, or an explain line's Evidence.")
	p.drillNote.SetText("")
}

// drillEdge lists e's raw events.
func (p *forensicsPage) drillEdge(e *graph.Edge) {
	dst := ""
	if g := p.shownGraph(); g != nil && g.Nodes[e.Dst] != nil {
		dst = g.Nodes[e.Dst].Label
	}
	p.loadEvents(view.EdgeText(e, &graph.Node{Label: dst}), e.Events)
}

// showEvidence lists the records an explain line rests on.
func (p *forensicsPage) showEvidence(text string, ids []int64) {
	p.loadEvents("the evidence for: "+text, ids)
}

func (p *forensicsPage) shownGraph() *graph.Graph {
	switch {
	case p.pivot != nil:
		return p.pivot.Graph
	case p.cur != nil:
		return &p.cur.Graph
	}
	return nil
}

// loadEvents shows the records with ids already on hand (the finding's timeline, or the pivot's
// records) at once, and fetches the rest.
func (p *forensicsPage) loadEvents(title string, ids []int64) {
	if p.cur == nil {
		return
	}
	found, missing := p.localRecords(ids)
	p.drillTitle.SetText("Events of " + logging.SanitizeText(title))
	p.drillRows = eventRows(found)
	p.drillT.reset()
	p.drillNote.SetText(plural(len(ids), "event"))
	if len(missing) == 0 || p.sess == nil {
		return
	}
	dataset, sess := p.cur.Dataset, p.sess
	var recs []forensics.Record
	var notes []string
	var err error
	p.s.background(func() { recs, notes, err = sess.Records(dataset, missing) }, func() {
		if err != nil {
			p.drillNote.SetText(logging.SanitizeText(err.Error()))
			return
		}
		p.drillRows = append(p.drillRows, eventRows(recs)...)
		sortEventRows(p.drillRows)
		p.drillT.reset()
		p.drillNote.SetText(listSummary(len(p.drillRows), "event", notes))
	})
}

func (p *forensicsPage) localRecords(ids []int64) (found []forensics.Record, missing []int64) {
	if p.pivot == nil {
		return view.Evidence(p.cur, ids)
	}
	for _, id := range ids {
		i := slices.IndexFunc(p.pivot.Records, func(r forensics.Record) bool { return r.ID == id })
		if i < 0 {
			missing = append(missing, id)
		} else {
			found = append(found, p.pivot.Records[i])
		}
	}
	return found, missing
}

// pivotView is every record of one node across the dataset: its graph, lineage and events.
type pivotView struct {
	pivot        *view.PivotResult
	pivotRoot    fyne.CanvasObject
	pivotTitle   *widget.Label
	pivotNote    *widget.Label
	pivotRows    []view.EventRow
	pivotT       *dataTable
	pivotGraph   *graphCanvas
	pivotLineage *lineageList
	pivotTabs    *tabBar
}

func (p *forensicsPage) buildPivot() {
	p.pivotTitle = widget.NewLabelWithStyle("", fyne.TextAlignLeading, fyne.TextStyle{Bold: true})
	p.pivotTitle.Wrapping = fyne.TextWrapWord
	p.pivotNote = mutedText("")
	p.pivotT = newEventTable(&p.pivotRows)
	p.pivotGraph = newGraphCanvas(p.drillEdge, p.pivotOn)
	p.pivotLineage = newLineageList(p.drillEdge, func(graph.NodeID) {})
	p.pivotTabs = newTabBar(
		tabItem{"Graph", iconGraph, newFadeScroll(p.pivotGraph)},
		tabItem{"Lineage", iconTree, p.pivotLineage.list},
		tabItem{"Events", "pulse", p.pivotT},
	)
	back := newTextButton("Back to finding", p.closePivot)
	p.pivotRoot = container.NewBorder(container.NewVBox(
		container.NewBorder(nil, nil, nil, back, p.pivotTitle), p.pivotNote, layout.NewSpacer()),
		nil, nil, nil, p.pivotTabs.root)
}

func (p *forensicsPage) showPivot(res *view.PivotResult) {
	p.pivot = res
	label := string(res.Node)
	if res.Graph != nil && res.Graph.Nodes[res.Node] != nil && res.Graph.Nodes[res.Node].Label != "" {
		label = res.Graph.Nodes[res.Node].Label
	}
	p.pivotTitle.SetText("All activity of " + logging.SanitizeText(label) + " in dataset " +
		logging.SanitizeText(p.cur.Dataset))
	p.pivotNote.SetText(listSummary(len(res.Records), "record", res.Notes))
	p.pivotRows = eventRows(res.Records)
	p.pivotT.reset()
	p.pivotGraph.set(res.Graph, forensics.ProcKey{})
	p.pivotLineage.set(view.NewTree(res.Graph, forensics.ProcKey{}))
	p.pivotTabs.SelectIndex(0)
	p.clearDrill()
	p.showDetail(p.pivotRoot)
}

func (p *forensicsPage) closePivot() {
	p.pivot = nil
	p.clearDrill()
	if p.cur != nil {
		p.showDetail(p.findingRoot)
	}
}
