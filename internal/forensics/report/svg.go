package report

import (
	"cmp"
	"fmt"
	"slices"
	"strconv"

	"github.com/Virgula0/app-listener/internal/forensics"
	"github.com/Virgula0/app-listener/internal/forensics/doc"
	"github.com/Virgula0/app-listener/internal/forensics/graph"
)

// Graph layout: one column per node kind, nodes sorted by ID, so the same graph always draws the
// same picture (golden files).
const (
	nodeW, nodeH   = 210, 34
	colGap, rowGap = 300, 56
	graphPad       = 30
	labelRunes     = 28
)

// graphColumn orders kinds left to right: what ran, then what it touched.
var graphColumn = map[graph.NodeKind]int{
	graph.NodeExe: 0, graph.NodeProc: 1, graph.NodeFile: 2, graph.NodeResource: 3,
	graph.NodeUnixPeer: 4, graph.NodeEndpoint: 4, graph.NodeDomain: 5,
}

type graphView struct {
	W, H, NodeW, NodeH int
	Nodes              []nodeView
	Edges              []edgePathView
}

type nodeView struct {
	X, Y        int
	Kind, Label string
	Title       string
}

type edgePathView struct {
	D            string
	LX, LY       int
	Label, Title string
	Class        string
}

type point struct{ x, y int }

func layoutGraph(g graph.Graph) graphView {
	ids := make([]graph.NodeID, 0, len(g.Nodes))
	for id := range g.Nodes {
		ids = append(ids, id)
	}
	slices.SortFunc(ids, func(a, b graph.NodeID) int {
		ka, kb := g.Nodes[a].Kind, g.Nodes[b].Kind
		return cmp.Or(cmp.Compare(graphColumn[ka], graphColumn[kb]), cmp.Compare(ka, kb), cmp.Compare(a, b))
	})
	cols := compactColumns(g, ids)
	rows := map[int]int{}
	pos := map[graph.NodeID]point{}
	v := graphView{NodeW: nodeW, NodeH: nodeH}
	for _, id := range ids {
		n := g.Nodes[id]
		c := cols[graphColumn[n.Kind]]
		p := point{graphPad + c*colGap, graphPad + rows[c]*rowGap}
		rows[c]++
		pos[id] = p
		v.Nodes = append(v.Nodes, nodeView{X: p.x, Y: p.y, Kind: n.Kind.String(),
			Label: shownShort(n.Label, labelRunes), Title: shown(n.Label) + "\n" + shown(string(id))})
		v.W = max(v.W, p.x+nodeW+graphPad+90)
		v.H = max(v.H, p.y+nodeH+graphPad)
	}
	pairs := map[[2]graph.NodeID]int{}
	for _, e := range g.Edges {
		s, okS := pos[e.Src]
		d, okD := pos[e.Dst]
		if !okS || !okD {
			continue // listed in the edges table; nothing to draw it between
		}
		k := pairs[[2]graph.NodeID{e.Src, e.Dst}]
		pairs[[2]graph.NodeID{e.Src, e.Dst}]++
		v.Edges = append(v.Edges, edgePath(e, s, d, k))
	}
	return v
}

// compactColumns maps each used column to consecutive slots so empty kinds leave no gap.
func compactColumns(g graph.Graph, ids []graph.NodeID) map[int]int {
	out := map[int]int{}
	for _, id := range ids {
		c := graphColumn[g.Nodes[id].Kind]
		if _, ok := out[c]; !ok {
			out[c] = len(out)
		}
	}
	return out
}

// edgePath draws a cubic from src to dst; the k-th edge of the same pair bows further out so
// parallel edges (an allowed READ and its DENIED siblings) stay apart.
func edgePath(e *graph.Edge, s, d point, k int) edgePathView {
	off := k * 16
	var x1, x2, c1, c2 int
	y1, y2 := s.y+nodeH/2, d.y+nodeH/2
	switch {
	case d.x > s.x:
		x1, x2 = s.x+nodeW, d.x
		mid := (x2 - x1) / 2
		c1, c2 = x1+mid, x2-mid
	case d.x < s.x:
		x1, x2 = s.x, d.x+nodeW
		mid := (x1 - x2) / 2
		c1, c2 = x1-mid, x2+mid
	default:
		x1, x2 = s.x+nodeW, d.x+nodeW
		c1, c2 = x1+60+off, x2+60+off
	}
	cy1, cy2 := y1-off, y2-off
	label := string(e.Type)
	if e.Hook != "" || e.Reason != "" {
		label += " " + e.Hook + "/" + e.Reason
	}
	label += " x" + strconv.FormatUint(e.Count, 10)
	switch {
	case e.BytesKnown:
		label += " " + strconv.FormatInt(e.Bytes, 10) + " B"
	case e.Bytes > 0:
		label += " >=" + strconv.FormatInt(e.Bytes, 10) + " B"
	}
	lx := (x1+x2)/2 + (c1+c2-x1-x2)/4
	return edgePathView{
		D:     fmt.Sprintf("M%d %d C%d %d %d %d %d %d", x1, y1, c1, cy1, c2, cy2, x2, y2),
		LX:    lx,
		LY:    (y1+y2)/2 - 4 - off,
		Label: shownShort(label, 44),
		Title: shown(label) + " " + outcomeText(e.Outcome) + ", " + wallUTC(e.FirstTS) + " to " +
			wallUTC(e.LastTS) + " UTC",
		Class: outcomeClass(e.Outcome),
	}
}

// Timeline: one lane per record kind, x proportional to wall time.
const (
	tlW, tlLane, tlLeft, tlRight = 960, 34, 90, 30
)

var tlLanes = []forensics.Kind{forensics.KindLineage, forensics.KindFile, forensics.KindGuard, forensics.KindNet}

type timelineView struct {
	W, H, Left  int
	Lanes       []laneView
	Points      []pointView
	From, To    string
	AxisY, EndX int
}

type laneView struct {
	Y    int
	Name string
}

type pointView struct {
	X, Y         int
	Class, Title string
	ID           int64
}

func layoutTimeline(tl []doc.TimelineEntry) timelineView {
	v := timelineView{W: tlW, Left: tlLeft, H: graphPad*2 + tlLane*len(tlLanes), EndX: tlW - tlRight}
	v.AxisY = v.H - graphPad + 4
	lane := map[forensics.Kind]int{}
	for i, k := range tlLanes {
		lane[k] = i
		v.Lanes = append(v.Lanes, laneView{Y: graphPad + i*tlLane + tlLane/2, Name: k.String()})
	}
	if len(tl) == 0 {
		return v
	}
	lo, hi := tl[0].Record.Wall, tl[0].Record.Wall
	for i := range tl {
		lo, hi = min(lo, tl[i].Record.Wall), max(hi, tl[i].Record.Wall)
	}
	v.From, v.To = wallUTC(lo), wallUTC(hi)
	span := tlW - tlLeft - tlRight
	for i := range tl {
		r := &tl[i].Record
		x := tlLeft + span/2
		if hi > lo {
			x = tlLeft + int(float64(r.Wall-lo)/float64(hi-lo)*float64(span))
		}
		l, ok := lane[r.Kind]
		if !ok {
			continue // still listed in the events table
		}
		v.Points = append(v.Points, pointView{X: x, Y: graphPad + l*tlLane + tlLane/2,
			Class: outcomeClass(r.Outcome), ID: r.ID,
			Title: "#" + strconv.FormatInt(r.ID, 10) + " " + shown(r.Op) + " " + outcomeText(r.Outcome) +
				" " + wallUTC(r.Wall) + " UTC " + shown(r.Path+r.Endpoint)})
	}
	return v
}
