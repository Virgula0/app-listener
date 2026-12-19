//go:build gui

package gui

import (
	"cmp"
	"image/color"
	"math"
	"slices"
	"strconv"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/canvas"
	"fyne.io/fyne/v2/driver/desktop"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"

	"github.com/Virgula0/app-listener/internal/forensics"
	"github.com/Virgula0/app-listener/internal/forensics/graph"
	"github.com/Virgula0/app-listener/internal/forensics/view"
	"github.com/Virgula0/app-listener/internal/logging"
)

// Graph geometry, fyne units.
const (
	gBoxW, gBoxH     = 210, 30
	gRowGap          = 10
	gIndent          = 18
	gGap             = 250 // between the process column and the target column: edge chips live here
	gMargin          = 10
	gChipH           = 20
	gHeadH           = 22
	gTextSize        = 12
	gMaxGraphTargets = 300
)

type gRect struct{ x, y, w, h float32 }

func (r gRect) contains(p fyne.Position) bool {
	return p.X >= r.x && p.X <= r.x+r.w && p.Y >= r.y && p.Y <= r.y+r.h
}

func (r gRect) overlaps(o gRect) bool {
	return r.x < o.x+o.w && o.x < r.x+r.w && r.y < o.y+o.h && o.y < r.y+r.h
}

type graphBox struct {
	id   graph.NodeID
	node *graph.Node
	text string
	rect gRect
}

// graphChip is one edge: its line and the chip carrying its label.
type graphChip struct {
	edge     *graph.Edge
	text     string
	rect     gRect
	from, to fyne.Position
}

// segments route the edge through its own chip, which may sit below the straight line (moved off
// other chips): a chip never reads as the label of a line that only passes under it.
func (ch *graphChip) segments() [2][2]fyne.Position {
	mid := ch.rect.y + ch.rect.h/2
	return [2][2]fyne.Position{
		{ch.from, fyne.NewPos(ch.rect.x, mid)},
		{fyne.NewPos(ch.rect.x+ch.rect.w, mid), ch.to},
	}
}

// graphCanvas is the GUI's node graph: processes on the left nested by FORK, every other node on the
// right grouped by kind, one line per edge colored by outcome with its view.EdgeText on a chip.
// Tapping a chip or a line drills into that edge, tapping a node pivots on it. Labels are drawn as
// canvas.Text: attacker-named paths and comms are never parsed as markup.
type graphCanvas struct {
	widget.BaseWidget
	g       *graph.Graph
	boxes   []*graphBox
	byNode  map[graph.NodeID]*graphBox
	chips   []*graphChip
	forks   [][2]fyne.Position
	heads   []graphHead
	size    fyne.Size
	selEdge *graph.Edge
	selNode graph.NodeID
	// hidden counts nodes left out past gMaxGraphTargets.
	hidden int
	onEdge func(*graph.Edge)
	onNode func(graph.NodeID)
}

type graphHead struct {
	text string
	pos  fyne.Position
}

func newGraphCanvas(onEdge func(*graph.Edge), onNode func(graph.NodeID)) *graphCanvas {
	c := &graphCanvas{onEdge: onEdge, onNode: onNode, byNode: map[graph.NodeID]*graphBox{}}
	c.ExtendBaseWidget(c)
	return c
}

// set lays out g; root (the episode root) comes first among the processes.
func (c *graphCanvas) set(g *graph.Graph, root forensics.ProcKey) {
	c.g, c.selEdge, c.selNode, c.hidden = g, nil, "", 0
	c.boxes, c.chips, c.forks, c.heads = nil, nil, nil, nil
	c.byNode = map[graph.NodeID]*graphBox{}
	if g != nil {
		c.layout(root)
	}
	c.Refresh()
}

func (c *graphCanvas) layout(root forensics.ProcKey) {
	maxDepth, y := 0, float32(gMargin+gHeadH)
	c.heads = append(c.heads, graphHead{"PROCESSES", fyne.NewPos(gMargin, gMargin)})
	for _, r := range view.NewTree(c.g, root).Rows() {
		if r.Kind != view.RowProc || c.byNode[r.Node] != nil {
			continue
		}
		maxDepth = max(maxDepth, r.Depth)
		c.place(r.Node, r.Text, gRect{gMargin + float32(r.Depth*gIndent), y, gBoxW, gBoxH})
		y += gBoxH + gRowGap
	}
	tx := float32(gMargin + maxDepth*gIndent + gBoxW + gGap)
	ty := c.layoutTargets(tx)
	c.size = fyne.NewSize(tx+gBoxW+gMargin, max(y, ty)+gMargin)
	c.layoutEdges()
}

// layoutTargets stacks the non-process nodes by kind, first seen first; returns the column's bottom.
func (c *graphCanvas) layoutTargets(x float32) float32 {
	var targets []*graph.Node
	for _, n := range c.g.Nodes {
		if n.Kind != graph.NodeProc {
			targets = append(targets, n)
		}
	}
	slices.SortFunc(targets, func(a, b *graph.Node) int {
		return cmp.Or(cmp.Compare(kindOrder(a.Kind), kindOrder(b.Kind)), cmp.Compare(a.FirstSeen, b.FirstSeen),
			cmp.Compare(a.ID, b.ID))
	})
	if len(targets) > gMaxGraphTargets {
		c.hidden = len(targets) - gMaxGraphTargets
		targets = targets[:gMaxGraphTargets]
	}
	y := float32(gMargin)
	var last graph.NodeKind
	for _, n := range targets {
		if n.Kind != last {
			if last != 0 {
				y += gRowGap
			}
			c.heads = append(c.heads, graphHead{kindHeading(n.Kind), fyne.NewPos(x, y)})
			y += gHeadH
			last = n.Kind
		}
		c.place(n.ID, n.Label, gRect{x, y, gBoxW, gBoxH})
		y += gBoxH + gRowGap
	}
	return y
}

func (c *graphCanvas) place(id graph.NodeID, text string, r gRect) {
	if text == "" {
		text = string(id)
	}
	b := &graphBox{id: id, node: c.g.Nodes[id], text: logging.SanitizeText(text), rect: r}
	c.boxes = append(c.boxes, b)
	c.byNode[id] = b
}

// layoutEdges draws FORK as tree elbows on the left and every other edge as a line through a chip
// placed at its middle, moved down until it overlaps no other chip.
func (c *graphCanvas) layoutEdges() {
	for _, e := range c.g.Edges {
		src, dst := c.byNode[e.Src], c.byNode[e.Dst]
		if src == nil || dst == nil {
			continue
		}
		if e.Type == graph.EdgeFork {
			c.forks = append(c.forks, [2]fyne.Position{
				fyne.NewPos(src.rect.x+gIndent/2, src.rect.y+src.rect.h), fyne.NewPos(dst.rect.x, dst.rect.y+dst.rect.h/2)})
			continue
		}
		from := fyne.NewPos(src.rect.x+src.rect.w, src.rect.y+src.rect.h/2)
		to := fyne.NewPos(dst.rect.x, dst.rect.y+dst.rect.h/2)
		text := fitText(logging.SanitizeText(view.EdgeText(e, nil)), gGap-60)
		w := fyne.MeasureText(text, gTextSize, fyne.TextStyle{}).Width + 14
		r := gRect{(from.X+to.X)/2 - w/2, (from.Y+to.Y)/2 - gChipH/2, w, gChipH}
		for c.chipCollides(r) {
			r.y += gChipH + 2
		}
		c.chips = append(c.chips, &graphChip{edge: e, text: text, rect: r, from: from, to: to})
		c.size.Height = max(c.size.Height, r.y+r.h+gMargin)
	}
}

func (c *graphCanvas) chipCollides(r gRect) bool {
	return slices.ContainsFunc(c.chips, func(o *graphChip) bool { return o.rect.overlaps(r) })
}

func kindOrder(k graph.NodeKind) int {
	switch k {
	case graph.NodeExe:
		return 0
	case graph.NodeResource:
		return 1
	case graph.NodeFile:
		return 2
	case graph.NodeDomain:
		return 3
	case graph.NodeEndpoint:
		return 4
	}
	return 5
}

func kindHeading(k graph.NodeKind) string {
	switch k {
	case graph.NodeExe:
		return "EXECUTABLES"
	case graph.NodeResource:
		return "RESOURCES"
	case graph.NodeFile:
		return "FILES"
	case graph.NodeDomain:
		return "DOMAINS"
	case graph.NodeEndpoint:
		return "ENDPOINTS"
	case graph.NodeUnixPeer:
		return "UNIX SOCKETS"
	}
	return "OTHER"
}

func kindColor(k graph.NodeKind) fyne.ThemeColorName {
	switch k {
	case graph.NodeProc:
		return theme.ColorNamePrimary
	case graph.NodeExe:
		return colorInfo
	case graph.NodeFile, graph.NodeResource:
		return theme.ColorNameWarning
	case graph.NodeEndpoint, graph.NodeDomain:
		return theme.ColorNameSuccess
	}
	return colorMuted
}

// outcomeColor: denied red, failed amber, allowed green.
func outcomeColor(o forensics.Outcome) fyne.ThemeColorName {
	switch o {
	case forensics.OutcomeDenied:
		return theme.ColorNameError
	case forensics.OutcomeFailed:
		return theme.ColorNameWarning
	case forensics.OutcomeAllowed:
		return theme.ColorNameSuccess
	}
	return colorMuted
}

// fitText cuts s (plain text) to width at gTextSize, with an ellipsis.
func fitText(s string, width float32) string {
	if fyne.MeasureText(s, gTextSize, fyne.TextStyle{}).Width <= width {
		return s
	}
	r := []rune(s)
	lo, hi := 0, len(r)
	for lo < hi {
		mid := (lo + hi + 1) / 2
		if fyne.MeasureText(string(r[:mid])+"…", gTextSize, fyne.TextStyle{}).Width <= width {
			lo = mid
		} else {
			hi = mid - 1
		}
	}
	return string(r[:lo]) + "…"
}

// Tapped: a chip, then a node, then the nearest line within a few units.
func (c *graphCanvas) Tapped(ev *fyne.PointEvent) {
	p := ev.Position
	for _, ch := range c.chips {
		if ch.rect.contains(p) {
			c.selectEdge(ch.edge)
			return
		}
	}
	for _, b := range c.boxes {
		if b.rect.contains(p) {
			c.selNode, c.selEdge = b.id, nil
			c.Refresh()
			if c.onNode != nil {
				c.onNode(b.id)
			}
			return
		}
	}
	for _, ch := range c.chips {
		for _, seg := range ch.segments() {
			if segDist(p, seg[0], seg[1]) <= 4 {
				c.selectEdge(ch.edge)
				return
			}
		}
	}
}

func (c *graphCanvas) selectEdge(e *graph.Edge) {
	c.selEdge, c.selNode = e, ""
	c.Refresh()
	if c.onEdge != nil {
		c.onEdge(e)
	}
}

func segDist(p, a, b fyne.Position) float32 {
	dx, dy := b.X-a.X, b.Y-a.Y
	l2 := dx*dx + dy*dy
	t := float32(0)
	if l2 > 0 {
		t = max(0, min(1, ((p.X-a.X)*dx+(p.Y-a.Y)*dy)/l2))
	}
	x, y := a.X+t*dx-p.X, a.Y+t*dy-p.Y
	return float32(math.Sqrt(float64(x*x + y*y)))
}

func (c *graphCanvas) Cursor() desktop.Cursor { return desktop.PointerCursor }

func (c *graphCanvas) MinSize() fyne.Size { return c.size }

func (c *graphCanvas) CreateRenderer() fyne.WidgetRenderer {
	r := &graphRenderer{c: c}
	r.Refresh()
	return r
}

type graphRenderer struct {
	c    *graphCanvas
	objs []fyne.CanvasObject
}

func (r *graphRenderer) Layout(fyne.Size)             {}
func (r *graphRenderer) MinSize() fyne.Size           { return r.c.size }
func (r *graphRenderer) Objects() []fyne.CanvasObject { return r.objs }
func (r *graphRenderer) Destroy()                     {}

// Refresh rebuilds every object: positions are absolute, and a theme change recolors them all.
func (r *graphRenderer) Refresh() {
	c := r.c
	r.objs = r.objs[:0]
	muted := themeColor(colorMuted)
	for _, f := range c.forks {
		r.line(f[0], fyne.NewPos(f[0].X, f[1].Y), muted, 1.5)
		r.line(fyne.NewPos(f[0].X, f[1].Y), f[1], muted, 1.5)
	}
	for _, ch := range c.chips {
		w := float32(1.5)
		if ch.edge == c.selEdge {
			w = 3.5
		}
		for _, seg := range ch.segments() {
			r.line(seg[0], seg[1], tint(themeColor(outcomeColor(ch.edge.Outcome)), 0xB0), w)
		}
	}
	for _, h := range c.heads {
		t := canvas.NewText(h.text, muted)
		t.TextSize, t.TextStyle = gTextSize-1, fyne.TextStyle{Bold: true}
		t.Move(h.pos)
		r.objs = append(r.objs, t)
	}
	for _, b := range c.boxes {
		r.box(b)
	}
	for _, ch := range c.chips {
		r.chip(ch)
	}
	if c.hidden > 0 {
		t := canvas.NewText(strconv.Itoa(c.hidden)+" more nodes not drawn: pivot or use the lineage tab", muted)
		t.TextSize = gTextSize
		t.Move(fyne.NewPos(gMargin, c.size.Height-gMargin-gTextSize))
		r.objs = append(r.objs, t)
	}
	canvas.Refresh(c)
}

func (r *graphRenderer) line(a, b fyne.Position, col color.Color, w float32) {
	l := canvas.NewLine(col)
	l.StrokeWidth = w
	l.Position1, l.Position2 = a, b
	r.objs = append(r.objs, l)
}

func (r *graphRenderer) box(b *graphBox) {
	kc := themeColor(kindColor(b.node.Kind))
	bg := canvas.NewRectangle(tint(kc, 0x22))
	bg.StrokeColor, bg.StrokeWidth, bg.CornerRadius = kc, 1, 6
	if b.id == r.c.selNode {
		bg.StrokeWidth, bg.FillColor = 3, tint(kc, 0x55)
	}
	bg.Move(fyne.NewPos(b.rect.x, b.rect.y))
	bg.Resize(fyne.NewSize(b.rect.w, b.rect.h))
	t := canvas.NewText(fitText(b.text, b.rect.w-16), themeColor(theme.ColorNameForeground))
	t.TextSize = gTextSize
	t.Move(fyne.NewPos(b.rect.x+8, b.rect.y+(b.rect.h-t.MinSize().Height)/2))
	r.objs = append(r.objs, bg, t)
}

func (r *graphRenderer) chip(ch *graphChip) {
	oc := themeColor(outcomeColor(ch.edge.Outcome))
	bg := canvas.NewRectangle(themeColor(theme.ColorNameBackground))
	bg.StrokeColor, bg.StrokeWidth, bg.CornerRadius = oc, 1, gChipH/2
	if ch.edge == r.c.selEdge {
		bg.FillColor, bg.StrokeWidth = tint(oc, 0x55), 2
	}
	bg.Move(fyne.NewPos(ch.rect.x, ch.rect.y))
	bg.Resize(fyne.NewSize(ch.rect.w, ch.rect.h))
	t := canvas.NewText(ch.text, themeColor(theme.ColorNameForeground))
	t.TextSize = gTextSize
	if ch.edge.Outcome == forensics.OutcomeDenied {
		t.TextStyle = fyne.TextStyle{Bold: true}
	}
	t.Move(fyne.NewPos(ch.rect.x+7, ch.rect.y+(ch.rect.h-t.MinSize().Height)/2))
	r.objs = append(r.objs, bg, t)
}
