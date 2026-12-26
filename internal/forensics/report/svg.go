package report

import (
	"cmp"
	"fmt"
	"math"
	"slices"
	"strconv"
	"unicode/utf8"

	"github.com/Virgula0/app-listener/internal/forensics"
	"github.com/Virgula0/app-listener/internal/forensics/doc"
	"github.com/Virgula0/app-listener/internal/forensics/graph"
)

// Graph layout: one column per used node kind, nodes sorted deterministically, with adaptive
// channel gaps, bypass arches across intermediate columns, and tangent-aligned collision-free
// edge labels.
const (
	nodeW, nodeH   = 220, 38
	baseChannelGap = 240
	maxChannelGap  = 460
	rowGap         = 64
	graphPad       = 36
	labelRunes     = 28
	edgeLabelRunes = 40
	parallelStep   = 42.0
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
	ID          string
	X, Y        int
	Kind, Label string
	Title       string
}

type edgePathView struct {
	Src, Dst       string
	D              string
	LX, LY         int
	Angle          float64
	LabelTransform string
	PillX, PillY   int
	PillW, PillH   int
	Label, Title   string
	Outcome, Class string
	FirstEvent     int64
}

type fpoint struct{ x, y float64 }

type box2d struct{ x, y, w, h float64 }

type obb struct {
	cx, cy, hw, hh float64
	cos, sin       float64
}

type builtEdge struct {
	edge           *graph.Edge
	srcID, dstID   graph.NodeID
	p0, p1, p2, p3 fpoint
	parallelCount  int
	sameCol        bool
	verticalSpan   float64
	label          string
	title          string
	labelX, labelY float64
	angle          float64
	pillW, pillH   float64
}

func layoutGraph(g graph.Graph) graphView {
	ids := sortedNodeIDs(g)
	cols := compactColumns(g, ids)
	colEdges, colLabelW := measureAdjacentChannels(g, cols)
	colX := computeColumnX(len(cols), colEdges, colLabelW)

	nodes, pos, colTop, colBot := layoutNodes(g, ids, cols, colX)
	built := routeAllEdges(g, cols, pos, colTop, colBot)
	placeEdgeLabels(built, pos)

	v := graphView{NodeW: nodeW, NodeH: nodeH, Nodes: nodes}
	minX, minY, maxX, maxY := computeBounds(pos, built)
	if math.IsInf(minX, 1) {
		return v
	}
	dx, dy := graphPad-minX, graphPad-minY
	for i := range v.Nodes {
		v.Nodes[i].X += int(math.Round(dx))
		v.Nodes[i].Y += int(math.Round(dy))
	}
	v.Edges = buildEdgeViews(built, dx, dy)
	v.W = int(math.Ceil(maxX + dx + graphPad))
	v.H = int(math.Ceil(maxY + dy + graphPad))
	return v
}

func layoutNodes(g graph.Graph, ids []graph.NodeID, cols map[int]int, colX []float64) (
	nodes []nodeView, pos map[graph.NodeID]box2d, colTop, colBot []float64,
) {
	numCols := len(cols)
	rows := map[int]int{}
	pos = map[graph.NodeID]box2d{}
	colTop, colBot = make([]float64, numCols), make([]float64, numCols)
	for i := range colTop {
		colTop[i], colBot[i] = math.Inf(1), math.Inf(-1)
	}
	for _, id := range ids {
		n := g.Nodes[id]
		c := cols[graphColumn[n.Kind]]
		x := colX[c]
		y := float64(graphPad + rows[c]*rowGap)
		rows[c]++
		pos[id] = box2d{x: x, y: y, w: nodeW, h: nodeH}
		colTop[c] = min(colTop[c], y)
		colBot[c] = max(colBot[c], y+nodeH)
		nodes = append(nodes, nodeView{
			ID:    shown(string(id)),
			X:     int(math.Round(x)),
			Y:     int(math.Round(y)),
			Kind:  n.Kind.String(),
			Label: shownShort(n.Label, labelRunes),
			Title: shown(n.Label) + "\n" + shown(string(id)),
		})
	}
	return nodes, pos, colTop, colBot
}

func buildEdgeViews(built []builtEdge, dx, dy float64) []edgePathView {
	out := make([]edgePathView, 0, len(built))
	for i := range built {
		be := &built[i]
		p0 := fpoint{be.p0.x + dx, be.p0.y + dy}
		p1 := fpoint{be.p1.x + dx, be.p1.y + dy}
		p2 := fpoint{be.p2.x + dx, be.p2.y + dy}
		p3 := fpoint{be.p3.x + dx, be.p3.y + dy}
		lx := int(math.Round(be.labelX + dx))
		ly := int(math.Round(be.labelY + dy))
		pw, ph := int(math.Ceil(be.pillW)), int(math.Ceil(be.pillH))
		transform := fmt.Sprintf("translate(%d,%d)", lx, ly)
		if be.angle != 0 {
			transform = fmt.Sprintf("translate(%d,%d) rotate(%.1f)", lx, ly, be.angle)
		}
		var firstEv int64
		if len(be.edge.Events) > 0 {
			firstEv = be.edge.Events[0]
		}
		out = append(out, edgePathView{
			Src:            shown(string(be.srcID)),
			Dst:            shown(string(be.dstID)),
			D:              fmt.Sprintf("M%.1f %.1f C%.1f %.1f %.1f %.1f %.1f %.1f", p0.x, p0.y, p1.x, p1.y, p2.x, p2.y, p3.x, p3.y),
			LX:             lx,
			LY:             ly,
			Angle:          be.angle,
			LabelTransform: transform,
			PillX:          -pw / 2,
			PillY:          -ph / 2,
			PillW:          pw,
			PillH:          ph,
			Label:          be.label,
			Title:          be.title,
			Outcome:        be.edge.Outcome.Label(),
			Class:          outcomeClass(be.edge.Outcome),
			FirstEvent:     firstEv,
		})
	}
	return out
}

func sortedNodeIDs(g graph.Graph) []graph.NodeID {
	ids := make([]graph.NodeID, 0, len(g.Nodes))
	for id := range g.Nodes {
		ids = append(ids, id)
	}
	slices.SortFunc(ids, func(a, b graph.NodeID) int {
		ka, kb := g.Nodes[a].Kind, g.Nodes[b].Kind
		return cmp.Or(cmp.Compare(graphColumn[ka], graphColumn[kb]), cmp.Compare(ka, kb), cmp.Compare(a, b))
	})
	return ids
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

func measureAdjacentChannels(g graph.Graph, cols map[int]int) (counts map[int]int, maxLabelW map[int]float64) {
	counts = map[int]int{}
	maxLabelW = map[int]float64{}
	for _, e := range g.Edges {
		ns, okS := g.Nodes[e.Src]
		nd, okD := g.Nodes[e.Dst]
		if !okS || !okD {
			continue
		}
		cs, cd := cols[graphColumn[ns.Kind]], cols[graphColumn[nd.Kind]]
		if cs-cd == 1 || cd-cs == 1 {
			ch := min(cs, cd)
			counts[ch]++
			w := float64(utf8.RuneCountInString(shownShort(edgeRawLabel(e), edgeLabelRunes)))*6.7 + 12.0
			maxLabelW[ch] = max(maxLabelW[ch], w)
		}
	}
	return counts, maxLabelW
}

func computeColumnX(numCols int, colEdges map[int]int, colLabelW map[int]float64) []float64 {
	colX := make([]float64, numCols)
	if numCols == 0 {
		return colX
	}
	colX[0] = graphPad
	for c := 1; c < numCols; c++ {
		gap := baseChannelGap + (colEdges[c-1]/10)*24
		if lw := int(math.Ceil(colLabelW[c-1])) + 44; lw > gap {
			gap = lw
		}
		gap = min(gap, maxChannelGap)
		colX[c] = colX[c-1] + nodeW + float64(gap)
	}
	return colX
}

func edgePairKey(a, b graph.NodeID) [2]graph.NodeID {
	if a <= b {
		return [2]graph.NodeID{a, b}
	}
	return [2]graph.NodeID{b, a}
}

func routeAllEdges(g graph.Graph, cols map[int]int, pos map[graph.NodeID]box2d, colTop, colBot []float64) []builtEdge {
	pairTotal := map[[2]graph.NodeID]int{}
	for _, e := range g.Edges {
		if _, okS := pos[e.Src]; !okS {
			continue
		}
		if _, okD := pos[e.Dst]; !okD {
			continue
		}
		pairTotal[edgePairKey(e.Src, e.Dst)]++
	}

	pairSeen := map[[2]graph.NodeID]int{}
	skipTopCount, skipBotCount := 0, 0
	out := make([]builtEdge, 0, len(g.Edges))
	for _, e := range g.Edges {
		s, okS := pos[e.Src]
		d, okD := pos[e.Dst]
		if !okS || !okD {
			continue // listed in the edges table; nothing to draw it between
		}
		pk := edgePairKey(e.Src, e.Dst)
		k := pairSeen[pk]
		pairSeen[pk]++
		n := pairTotal[pk]

		cs := cols[graphColumn[g.Nodes[e.Src].Kind]]
		cd := cols[graphColumn[g.Nodes[e.Dst].Kind]]
		be := routeEdge(e, cs, cd, s, d, k, n, pos, colTop, colBot, &skipTopCount, &skipBotCount)
		rawLabel := edgeRawLabel(e)
		be.label = shownShort(rawLabel, edgeLabelRunes)
		be.title = shown(rawLabel) + " " + e.Outcome.Label() + ", " + wallUTC(e.FirstTS) + " to " +
			wallUTC(e.LastTS) + " UTC"
		be.pillW = float64(utf8.RuneCountInString(be.label))*6.7 + 12.0
		be.pillH = 17.0
		out = append(out, be)
	}
	return out
}

func edgeRawLabel(e *graph.Edge) string {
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
	return label
}

func routeEdge(
	e *graph.Edge, cs, cd int, s, d box2d, k, n int,
	pos map[graph.NodeID]box2d, colTop, colBot []float64,
	skipTopCount, skipBotCount *int,
) builtEdge {
	sy, dy := s.y+s.h/2, d.y+d.h/2
	off := (float64(k) - float64(n-1)/2.0) * parallelStep
	be := builtEdge{
		edge:          e,
		srcID:         e.Src,
		dstID:         e.Dst,
		parallelCount: n,
		sameCol:       cs == cd,
		verticalSpan:  math.Abs(dy - sy),
	}

	switch {
	case e.Src == e.Dst:
		bow := 85.0 + float64(k)*30.0
		be.p0 = fpoint{s.x + s.w, sy - 6}
		be.p3 = fpoint{s.x + s.w, sy + 6}
		be.p1 = fpoint{be.p0.x + bow, sy - 48 - float64(k)*14}
		be.p2 = fpoint{be.p3.x + bow, sy + 48 + float64(k)*14}
		return be

	case cs == cd:
		bow := 75.0 + math.Abs(dy-sy)*0.15 + float64(k)*28.0
		be.p0 = fpoint{s.x + s.w, sy}
		be.p3 = fpoint{d.x + d.w, dy}
		be.p1 = fpoint{be.p0.x + bow, sy}
		be.p2 = fpoint{be.p3.x + bow, dy}
		return be
	}

	var x1, x2 float64
	if cd > cs {
		x1, x2 = s.x+s.w, d.x-1
	} else {
		x1, x2 = s.x, d.x+d.w+1
	}
	gap := x2 - x1
	be.p0 = fpoint{x1, sy}
	be.p3 = fpoint{x2, dy}
	be.p1 = fpoint{x1 + gap*0.48, sy + off}
	be.p2 = fpoint{x2 - gap*0.48, dy + off}

	if cd-cs > 1 || cs-cd > 1 {
		if archY, ok := skipArchY(cs, cd, sy, dy, colTop, colBot, &be, pos, skipTopCount, skipBotCount); ok {
			be.p1 = fpoint{x1 + gap*0.22, archY}
			be.p2 = fpoint{x2 - gap*0.22, archY}
		}
	}
	return be
}

func skipArchY(
	cs, cd int, sy, dy float64, colTop, colBot []float64,
	be *builtEdge, pos map[graph.NodeID]box2d,
	skipTopCount, skipBotCount *int,
) (float64, bool) {
	lo, hi := min(cs, cd), max(cs, cd)
	minTop, maxBot := math.Inf(1), math.Inf(-1)
	for c := lo + 1; c < hi; c++ {
		minTop = min(minTop, colTop[c])
		maxBot = max(maxBot, colBot[c])
	}
	if math.IsInf(minTop, 1) {
		return 0, false
	}
	if !curveHitsNodes(be.p0, be.p1, be.p2, be.p3, be.srcID, be.dstID, pos) {
		return 0, false
	}
	midY := (sy + dy) / 2
	if math.Abs(midY-minTop) <= math.Abs(maxBot-midY) {
		target := minTop - 30.0 - float64(*skipTopCount)*26.0
		*skipTopCount++
		cy := min(target, (target-0.125*(sy+dy))/0.75)
		return cy, true
	}
	target := maxBot + 30.0 + float64(*skipBotCount)*26.0
	*skipBotCount++
	cy := max(target, (target-0.125*(sy+dy))/0.75)
	return cy, true
}

func curveHitsNodes(p0, p1, p2, p3 fpoint, srcID, dstID graph.NodeID, pos map[graph.NodeID]box2d) bool {
	const pad = 10.0
	for t := 0.08; t <= 0.92; t += 0.07 {
		pt, _ := evalBezier(p0, p1, p2, p3, t)
		for id, r := range pos {
			if id == srcID || id == dstID {
				continue
			}
			if pt.x >= r.x-pad && pt.x <= r.x+r.w+pad && pt.y >= r.y-pad && pt.y <= r.y+r.h+pad {
				return true
			}
		}
	}
	return false
}

func evalBezier(p0, p1, p2, p3 fpoint, t float64) (pt, tan fpoint) {
	u := 1 - t
	u2, t2 := u*u, t*t
	pt.x = u*u2*p0.x + 3*u2*t*p1.x + 3*u*t2*p2.x + t*t2*p3.x
	pt.y = u*u2*p0.y + 3*u2*t*p1.y + 3*u*t2*p2.y + t*t2*p3.y
	tan.x = 3*u2*(p1.x-p0.x) + 6*u*t*(p2.x-p1.x) + 3*t2*(p3.x-p2.x)
	tan.y = 3*u2*(p1.y-p0.y) + 6*u*t*(p2.y-p1.y) + 3*t2*(p3.y-p2.y)
	return pt, tan
}

func placeEdgeLabels(edges []builtEdge, pos map[graph.NodeID]box2d) {
	nodeOBBs := make([]obb, 0, len(pos))
	for _, r := range pos {
		nodeOBBs = append(nodeOBBs, makeOBB(r.x+r.w/2, r.y+r.h/2, r.w+8, r.h+8, 0))
	}
	placed := make([]obb, 0, len(edges))
	for i := range edges {
		placed = append(placed, placeSingleLabel(&edges[i], nodeOBBs, placed))
	}
}

func placeSingleLabel(be *builtEdge, nodeOBBs, placed []obb) obb {
	ts := candidateTs(be)
	shifts := []float64{0, 18, -18, 34, -34, 50, -50}

	bestScore := math.Inf(1)
	bestX, bestY, bestAng := 0.0, 0.0, 0.0
	for _, shift := range shifts {
		for _, t := range ts {
			pt, tan := evalBezier(be.p0, be.p1, be.p2, be.p3, t)
			ang := labelAngle(tan, be.sameCol)
			rad := ang * math.Pi / 180.0
			lx := pt.x - math.Sin(rad)*shift
			ly := pt.y + math.Cos(rad)*shift
			cand := makeOBB(lx, ly, be.pillW+4, be.pillH+4, ang)

			score := collisionScore(cand, nodeOBBs, placed)
			if score == 0 {
				be.labelX, be.labelY, be.angle = lx, ly, ang
				return makeOBB(lx, ly, be.pillW+2, be.pillH+2, ang)
			}
			if score < bestScore {
				bestScore = score
				bestX, bestY, bestAng = lx, ly, ang
			}
		}
	}
	be.labelX, be.labelY, be.angle = bestX, bestY, bestAng
	return makeOBB(bestX, bestY, be.pillW+2, be.pillH+2, bestAng)
}

func candidateTs(be *builtEdge) []float64 {
	if be.sameCol {
		return []float64{0.50, 0.35, 0.65}
	}
	if be.parallelCount == 1 && be.verticalSpan > 150 {
		// Fan-out edges diverge toward the destination column, leaving more room past midpoint.
		return []float64{0.70, 0.78, 0.56, 0.84, 0.42, 0.28}
	}
	return []float64{0.50, 0.62, 0.38, 0.72, 0.28, 0.80, 0.20}
}

func labelAngle(tan fpoint, sameCol bool) float64 {
	if sameCol && math.Abs(tan.x) < math.Abs(tan.y)*0.25 {
		return 0
	}
	if tan.x < 0 {
		tan.x, tan.y = -tan.x, -tan.y
	}
	deg := math.Atan2(tan.y, tan.x) * 180.0 / math.Pi
	if math.Abs(deg) < 1.5 {
		return 0
	}
	if deg > 52 {
		return 52
	}
	if deg < -52 {
		return -52
	}
	return deg
}

func makeOBB(cx, cy, w, h, deg float64) obb {
	rad := deg * math.Pi / 180.0
	return obb{cx: cx, cy: cy, hw: w / 2, hh: h / 2, cos: math.Cos(rad), sin: math.Sin(rad)}
}

func obbCorners(b obb) [4]fpoint {
	ux, uy := b.cos*b.hw, b.sin*b.hw
	vx, vy := -b.sin*b.hh, b.cos*b.hh
	return [4]fpoint{
		{b.cx - ux - vx, b.cy - uy - vy},
		{b.cx + ux - vx, b.cy + uy - vy},
		{b.cx + ux + vx, b.cy + uy + vy},
		{b.cx - ux + vx, b.cy - uy + vy},
	}
}

func obbOverlapDepth(a, b obb) float64 {
	ca, cb := obbCorners(a), obbCorners(b)
	axes := [4]fpoint{
		{a.cos, a.sin}, {-a.sin, a.cos},
		{b.cos, b.sin}, {-b.sin, b.cos},
	}
	minDepth := math.Inf(1)
	for _, ax := range axes {
		minA, maxA := projectOBB(ca, ax)
		minB, maxB := projectOBB(cb, ax)
		overlap := min(maxA, maxB) - max(minA, minB)
		if overlap <= 0 {
			return 0
		}
		minDepth = min(minDepth, overlap)
	}
	return minDepth
}

func projectOBB(c [4]fpoint, ax fpoint) (lo, hi float64) {
	lo = c[0].x*ax.x + c[0].y*ax.y
	hi = lo
	for i := 1; i < 4; i++ {
		p := c[i].x*ax.x + c[i].y*ax.y
		lo = min(lo, p)
		hi = max(hi, p)
	}
	return lo, hi
}

func collisionScore(cand obb, nodes, labels []obb) float64 {
	var total float64
	for _, n := range nodes {
		if d := obbOverlapDepth(cand, n); d > 0 {
			total += 1000 + d*d
		}
	}
	for _, l := range labels {
		if d := obbOverlapDepth(cand, l); d > 0 {
			total += d * d
		}
	}
	return total
}

func computeBounds(pos map[graph.NodeID]box2d, edges []builtEdge) (minX, minY, maxX, maxY float64) {
	minX, minY = math.Inf(1), math.Inf(1)
	maxX, maxY = math.Inf(-1), math.Inf(-1)
	include := func(x, y float64) {
		minX, minY = min(minX, x), min(minY, y)
		maxX, maxY = max(maxX, x), max(maxY, y)
	}
	for _, r := range pos {
		include(r.x, r.y)
		include(r.x+r.w, r.y+r.h)
	}
	for i := range edges {
		be := &edges[i]
		for t := 0.0; t <= 1.001; t += 0.05 {
			pt, _ := evalBezier(be.p0, be.p1, be.p2, be.p3, min(t, 1.0))
			include(pt.x, pt.y)
		}
		for _, c := range obbCorners(makeOBB(be.labelX, be.labelY, be.pillW, be.pillH, be.angle)) {
			include(c.x, c.y)
		}
	}
	return minX, minY, maxX, maxY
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
			Title: "#" + strconv.FormatInt(r.ID, 10) + " " + shown(r.Op) + " " + r.Outcome.Label() +
				" " + wallUTC(r.Wall) + " UTC " + shown(r.Path+r.Endpoint)})
	}
	return v
}
