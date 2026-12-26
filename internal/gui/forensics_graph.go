//go:build gui

package gui

import (
	"fmt"
	"image/color"
	"math"
	"slices"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/canvas"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/driver/desktop"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"

	"github.com/Virgula0/app-listener/internal/forensics"
	"github.com/Virgula0/app-listener/internal/forensics/graph"
	"github.com/Virgula0/app-listener/internal/forensics/view"
	"github.com/Virgula0/app-listener/internal/logging"
)

// Flow geometry at zoom 1, fyne units. A target's row holds nothing to its right, so its box takes the
// screen's free width between fLeafMin and fLeafMax.
const (
	fProcW             = 136
	fLeafMin, fLeafMax = 230, 900
	fColGap            = 22
	fBoxH, fRowH       = 26, 32
	fMargin            = 12
	fTextSize          = 12
	fCaret             = 22
	fSticky            = 4
	fMinText           = 6 // smaller text is not drawn
	fMinZoom           = 0.25
	fOpenZoom          = 0.8
	fMaxZoom           = 2.5
	fZoomStep          = 1.25
)

type gRect struct{ x, y, w, h float32 }

func (r gRect) contains(p fyne.Position) bool {
	return p.X >= r.x && p.X <= r.x+r.w && p.Y >= r.y && p.Y <= r.y+r.h
}

func (r gRect) mid() float32 { return r.y + r.h/2 }

// flowView draws a view.Flow: drag or wheel to pan, Ctrl+wheel to zoom, tap to select. It builds
// objects only for what is on screen. Labels are canvas.Text: attacker-named paths and comms are never
// parsed as markup.
type flowView struct {
	widget.BaseWidget
	flow *view.Flow
	zoom float32
	// off is the viewport's top left corner in zoomed content units.
	off      fyne.Position
	extent   fyne.Size // at zoom 1
	last     []int     // each process's last child
	selected int
	same     []int
	matches  []int
	labels   map[int]fittedLabel
	// fresh: nothing was touched since set, so a new size opens at the first cited item again.
	fresh    bool
	hovered  bool
	onSelect func(*view.FlowNode)
	onZoom   func()
	onUse    func() // at every click, drag and scroll
	ctrlHeld func() bool
}

// fittedLabel is a box's texts cut to its width: measuring text is what a redraw would spend its time on.
type fittedLabel struct {
	width float32
	texts [2]string
}

func newFlowView(onSelect func(*view.FlowNode)) *flowView {
	c := &flowView{onSelect: onSelect, zoom: 1, selected: -1, ctrlHeld: func() bool {
		d, ok := fyne.CurrentApp().Driver().(desktop.Driver)
		return ok && d.CurrentKeyModifiers()&(fyne.KeyModifierControl|fyne.KeyModifierSuper) != 0
	}}
	c.ExtendBaseWidget(c)
	return c
}

func (c *flowView) nodes() []view.FlowNode {
	if c.flow == nil {
		return nil
	}
	return c.flow.Nodes()
}

// set shows f, opened at the first item the finding rests on.
func (c *flowView) set(f *view.Flow) {
	c.flow, c.zoom, c.off, c.matches = f, 1, fyne.Position{}, nil
	c.measure()
	c.clearSelection()
	c.open()
}

// open goes to the first item the finding rests on, zoomed out a little when that shows the full width.
func (c *flowView) open() {
	c.zoom, c.labels = 1, map[int]fittedLabel{}
	if w := c.Size().Width; w > 0 && c.extent.Width > w {
		c.zoom = max(fOpenZoom, w/c.extent.Width)
	}
	c.moveTo(fyne.Position{})
	if cited := c.flow.Cited(); len(cited) > 0 {
		c.reveal(cited[0])
	}
	c.fresh = true
	c.zoomed()
}

func (c *flowView) clearSelection() {
	c.selected, c.same = -1, nil
	c.Refresh()
}

func (c *flowView) measure() {
	ns := c.nodes()
	c.labels, c.extent, c.last = map[int]fittedLabel{}, fyne.Size{}, make([]int, len(ns))
	for i := range ns {
		c.last[i] = -1
		if p := ns[i].Parent; p >= 0 {
			c.last[p] = i
		}
		right := float32(2*fMargin + ns[i].Depth*(fProcW+fColGap) + fProcW)
		if ns[i].Kind == view.RowEdge {
			right += fLeafMin - fProcW
		}
		c.extent.Width = max(c.extent.Width, right)
		c.extent.Height = max(c.extent.Height, float32(2*fMargin+(ns[i].Row+ns[i].Span)*fRowH))
	}
}

// rect is box i on screen. A process follows the view down its own rows, so what is on screen always
// shows whose it is.
func (c *flowView) rect(i int) gRect {
	n := &c.nodes()[i]
	y := func(row int) float32 { return float32(fMargin+row*fRowH)*c.zoom - c.off.Y }
	r := gRect{float32(fMargin+n.Depth*(fProcW+fColGap))*c.zoom - c.off.X, y(n.Row), fProcW * c.zoom, fBoxH * c.zoom}
	if n.Kind == view.RowProc {
		r.y = max(r.y, min(fSticky, y(n.Row+n.Span-1)))
	} else {
		r.w = max(fLeafMin*c.zoom, min(fLeafMax*c.zoom, c.Size().Width-r.x-fMargin))
	}
	return r
}

func (c *flowView) visible(r gRect) bool {
	s := c.Size()
	return r.x < s.Width && r.x+r.w > 0 && r.y < s.Height && r.y+r.h > 0
}

func (c *flowView) moveTo(off fyne.Position) {
	s := c.Size()
	c.fresh = false
	c.off = fyne.NewPos(
		max(0, min(off.X, c.extent.Width*c.zoom-s.Width)),
		max(0, min(off.Y, c.extent.Height*c.zoom-s.Height)))
	c.Refresh()
}

// zoomAt scales by factor and keeps the content under at where it is.
func (c *flowView) zoomAt(factor float32, at fyne.Position) {
	z := max(fMinZoom, min(fMaxZoom, c.zoom*factor))
	k := z / c.zoom
	if k == 1 {
		return
	}
	c.zoom, c.labels = z, map[int]fittedLabel{}
	c.moveTo(fyne.NewPos((c.off.X+at.X)*k-at.X, (c.off.Y+at.Y)*k-at.Y))
	c.zoomed()
}

func (c *flowView) zoomed() {
	if c.onZoom != nil {
		c.onZoom()
	}
}

func (c *flowView) zoomBy(factor float32) {
	c.zoomAt(factor, fyne.NewPos(c.Size().Width/2, c.Size().Height/2))
}

// fit shows as much as the smallest zoom allows, from the top.
func (c *flowView) fit() {
	s := c.Size()
	if c.extent.Width <= 0 || c.extent.Height <= 0 {
		return
	}
	c.zoomAt(min(1, s.Width/c.extent.Width, s.Height/c.extent.Height)/c.zoom, fyne.Position{})
	c.moveTo(fyne.Position{})
}

// reveal scrolls box i to the middle, and sideways as little as shows it.
func (c *flowView) reveal(i int) {
	n, s := &c.nodes()[i], c.Size()
	x, w := float32(fMargin+n.Depth*(fProcW+fColGap))*c.zoom, c.rect(i).w
	if n.Kind == view.RowEdge {
		w = fLeafMin * c.zoom
	}
	off := fyne.NewPos(c.off.X, float32(fMargin+n.Row*fRowH)*c.zoom-s.Height/2)
	off.X = max(off.X, x+w+fMargin-s.Width)
	off.X = min(off.X, x-fMargin)
	c.moveTo(off)
}

func (c *flowView) used() {
	if c.onUse != nil {
		c.onUse()
	}
}

func (c *flowView) selectBox(i int) {
	c.used()
	c.selected, c.same = i, c.flow.Same(c.nodes()[i].Node)
	c.Refresh()
	if c.onSelect != nil {
		c.onSelect(&c.nodes()[i])
	}
}

// step selects and reveals the box of list after the selected one, from the start past the end.
func (c *flowView) step(list []int) {
	if len(list) == 0 {
		return
	}
	next := slices.IndexFunc(list, func(i int) bool { return i > c.selected })
	i := list[max(0, next)]
	c.selectBox(i)
	c.reveal(i)
}

// toggle folds process i, keeping it on screen and the selection on the box it was on.
func (c *flowView) toggle(i int) {
	var edge *graph.Edge
	var node graph.NodeID
	if c.selected >= 0 {
		n := &c.nodes()[c.selected]
		node = n.Node
		if len(n.Edges) > 0 {
			edge = n.Edges[0]
		}
	}
	row := c.nodes()[i].Row
	c.flow.Toggle(c.nodes()[i].Node)
	c.measure()
	c.matches = nil
	c.selected = slices.IndexFunc(c.nodes(), func(n view.FlowNode) bool {
		return n.Node == node && (len(n.Edges) == 0 && edge == nil || len(n.Edges) > 0 && n.Edges[0] == edge)
	})
	c.same = nil
	if c.selected >= 0 {
		c.same = c.flow.Same(node)
	}
	c.moveTo(fyne.NewPos(c.off.X, min(c.off.Y, float32(row*fRowH)*c.zoom)))
}

func (c *flowView) boxAt(p fyne.Position) int {
	for i := range c.nodes() {
		if c.rect(i).contains(p) {
			return i
		}
	}
	return -1
}

func (c *flowView) Tapped(ev *fyne.PointEvent) {
	c.used()
	i := c.boxAt(ev.Position)
	if i < 0 {
		return
	}
	if c.nodes()[i].Expandable && ev.Position.X < c.rect(i).x+fCaret*c.zoom {
		c.toggle(i)
		return
	}
	c.selectBox(i)
}

func (c *flowView) Dragged(ev *fyne.DragEvent) {
	c.used()
	c.moveTo(fyne.NewPos(c.off.X-ev.Dragged.DX, c.off.Y-ev.Dragged.DY))
}

func (c *flowView) DragEnd() {}

// Scrolled: fyne reports 25 units a wheel notch, and turns Shift+wheel into a sideways one.
func (c *flowView) Scrolled(ev *fyne.ScrollEvent) {
	c.used()
	if c.ctrlHeld() {
		c.zoomAt(float32(math.Pow(1.15, float64(ev.Scrolled.DY)/25)), ev.Position)
		return
	}
	c.moveTo(fyne.NewPos(c.off.X-ev.Scrolled.DX*wheelGain, c.off.Y-ev.Scrolled.DY*wheelGain))
}

func (c *flowView) MouseIn(ev *desktop.MouseEvent)    { c.MouseMoved(ev) }
func (c *flowView) MouseMoved(ev *desktop.MouseEvent) { c.hovered = c.boxAt(ev.Position) >= 0 }
func (c *flowView) MouseOut()                         { c.hovered = false }
func (c *flowView) Cursor() desktop.Cursor            { return handCursor(!c.hovered) }

func (c *flowView) MinSize() fyne.Size { return fyne.NewSize(200, 60) }

func (c *flowView) CreateRenderer() fyne.WidgetRenderer {
	r := &flowRenderer{c: c}
	r.Refresh()
	return r
}

type flowRenderer struct {
	c    *flowView
	objs []fyne.CanvasObject
	size fyne.Size
}

func (r *flowRenderer) MinSize() fyne.Size           { return r.c.MinSize() }
func (r *flowRenderer) Objects() []fyne.CanvasObject { return r.objs }
func (r *flowRenderer) Destroy()                     {}

func (r *flowRenderer) Layout(size fyne.Size) {
	if size != r.size {
		r.size = size
		if r.c.fresh {
			r.c.open()
			return
		}
		r.c.moveTo(r.c.off)
	}
}

// Refresh rebuilds the visible objects: positions are absolute, and a theme change recolors them all.
func (r *flowRenderer) Refresh() {
	c := r.c
	r.objs = r.objs[:0]
	var boxes []int
	for i := range c.nodes() {
		box := c.rect(i)
		if c.nodes()[i].Kind == view.RowProc && c.last[i] >= 0 {
			r.spine(i, box)
		}
		if c.visible(box) {
			boxes = append(boxes, i)
		}
	}
	for _, i := range boxes {
		if c.nodes()[i].Parent >= 0 {
			box := c.rect(i)
			r.line(fyne.NewPos(box.x-fColGap/2*c.zoom, box.mid()), fyne.NewPos(box.x, box.mid()))
		}
	}
	for _, i := range boxes {
		r.box(i, c.rect(i))
	}
	r.position()
	canvas.Refresh(c)
}

// spine is process i's line down to its last child, cut to the screen.
func (r *flowRenderer) spine(i int, box gRect) {
	x, h := box.x+box.w+fColGap/2*r.c.zoom, r.c.Size().Height
	from, to := box.mid(), r.c.rect(r.c.last[i]).mid()
	if x < 0 || x > r.c.Size().Width || to < 0 || from > h {
		return
	}
	r.line(fyne.NewPos(box.x+box.w, from), fyne.NewPos(x, from))
	if box.y <= fSticky {
		from = 0 // children pass above the middle of a box held at the top
	}
	r.line(fyne.NewPos(x, from), fyne.NewPos(x, min(to, h)))
}

func (r *flowRenderer) line(a, b fyne.Position) {
	l := canvas.NewLine(tint(themeColor(colorMuted), 0x90))
	l.StrokeWidth = 1
	l.Position1, l.Position2 = a, b
	r.objs = append(r.objs, l)
}

func (r *flowRenderer) rectangle(at gRect, fill color.Color) *canvas.Rectangle {
	bg := canvas.NewRectangle(fill)
	bg.Move(fyne.NewPos(at.x, at.y))
	bg.Resize(fyne.NewSize(at.w, at.h))
	r.objs = append(r.objs, bg)
	return bg
}

// position marks where in the whole graph the screen is.
func (r *flowRenderer) position() {
	c, s := r.c, r.c.Size()
	w, h := c.extent.Width*c.zoom, c.extent.Height*c.zoom
	fill := tint(themeColor(colorMuted), 0x80)
	if h > s.Height && s.Height > 0 {
		r.rectangle(gRect{s.Width - 5, c.off.Y / h * s.Height, 4, max(12, s.Height*s.Height/h)}, fill).CornerRadius = 2
	}
	if w > s.Width && s.Width > 0 {
		r.rectangle(gRect{c.off.X / w * s.Width, s.Height - 5, max(12, s.Width*s.Width/w), 4}, fill).CornerRadius = 2
	}
}

func (r *flowRenderer) box(i int, at gRect) {
	c, n := r.c, &r.c.nodes()[i]
	kind := graph.NodeProc
	if t := c.flow.Target(n); t != nil {
		kind = t.Kind
	}
	stroke, width := tint(themeColor(kindColor(kind)), 0x90), float32(1)
	fill := themeColor(colorSurface)
	if n.Kind == view.RowProc {
		fill = mix(fill, themeColor(theme.ColorNamePrimary), 0.16)
	}
	if n.Outcome == forensics.OutcomeDenied || n.Outcome == forensics.OutcomeFailed {
		stroke = themeColor(outcomeColor(n.Outcome))
		if n.Kind == view.RowEdge {
			fill = mix(fill, stroke, 0.14)
		}
	}
	if n.Cited {
		width = 2.5
	}
	if slices.Contains(c.matches, i) {
		fill = mix(fill, themeColor(theme.ColorNameWarning), 0.28)
	}
	switch {
	case i == c.selected:
		fill, stroke, width = mix(fill, themeColor(theme.ColorNamePrimary), 0.4), themeColor(theme.ColorNamePrimary), 3
	case slices.Contains(c.same, i):
		stroke, width = themeColor(theme.ColorNamePrimary), max(width, 2)
	}
	bg := r.rectangle(at, fill)
	bg.StrokeColor, bg.StrokeWidth, bg.CornerRadius = stroke, width, 5*c.zoom
	if fTextSize*c.zoom < fMinText {
		return
	}
	if n.Kind == view.RowProc {
		r.proc(i, n, at)
		return
	}
	r.leaf(i, n, at)
}

func (r *flowRenderer) proc(i int, n *view.FlowNode, at gRect) {
	z := r.c.zoom
	if n.Expandable {
		res := theme.MenuDropDownIcon()
		if n.Folded {
			res = theme.MenuExpandIcon()
		}
		img := canvas.NewImageFromResource(res)
		img.Move(fyne.NewPos(at.x+2*z, at.y+4*z))
		img.Resize(fyne.NewSquareSize(at.h - 8*z))
		r.objs = append(r.objs, img)
	}
	bold := fyne.TextStyle{Bold: true}
	fitted := r.c.labels[i]
	if fitted.width != at.w {
		fitted = fittedLabel{at.w, [2]string{fitTail(logging.SanitizeText(n.Label), at.w-(fCaret+6)*z, fTextSize*z, bold)}}
		r.c.labels[i] = fitted
	}
	r.text(fitted.texts[0], at.x+fCaret*z, at, theme.ColorNameForeground, bold)
}

// leaf writes what happened, then to what.
func (r *flowRenderer) leaf(i int, n *view.FlowNode, at gRect) {
	z := r.c.zoom
	col, style := colorMuted, fyne.TextStyle{}
	if n.Outcome == forensics.OutcomeDenied || n.Outcome == forensics.OutcomeFailed {
		col, style = outcomeColor(n.Outcome), fyne.TextStyle{Bold: true}
	}
	fitted := r.c.labels[i]
	texts := &fitted.texts
	if i == r.c.selected {
		col = theme.ColorNameForeground // the selection's fill hides the outcome colors
	}
	if fitted.width != at.w {
		fitted.width = at.w
		texts[0] = fitText(logging.SanitizeText(n.Detail), at.w*0.5, fTextSize*z, style)
		used := fyne.MeasureText(texts[0], fTextSize*z, style).Width
		texts[1] = fitTail(logging.SanitizeText(n.Label), at.w-used-28*z, fTextSize*z, fyne.TextStyle{})
		r.c.labels[i] = fitted
	}
	x := at.x + 8*z
	r.text(texts[0], x, at, col, style)
	x += fyne.MeasureText(texts[0], fTextSize*z, style).Width + 10*z
	r.text(texts[1], x, at, theme.ColorNameForeground, fyne.TextStyle{})
}

func (r *flowRenderer) text(s string, x float32, at gRect, col fyne.ThemeColorName, style fyne.TextStyle) {
	t := canvas.NewText(s, themeColor(col))
	t.TextSize, t.TextStyle = fTextSize*r.c.zoom, style
	t.Move(fyne.NewPos(x, at.mid()-t.MinSize().Height/2))
	r.objs = append(r.objs, t)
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

func outcomeImportance(o forensics.Outcome) widget.Importance {
	switch o {
	case forensics.OutcomeDenied:
		return widget.DangerImportance
	case forensics.OutcomeFailed:
		return widget.WarningImportance
	}
	return widget.MediumImportance
}

// mix is a with share of b, opaque: lines must not show through a box.
func mix(a, b color.Color, share float64) color.Color {
	x, y := color.NRGBAModel.Convert(a).(color.NRGBA), color.NRGBAModel.Convert(b).(color.NRGBA)
	m := func(p, q uint8) uint8 { return uint8(float64(p)*(1-share) + float64(q)*share) }
	return color.NRGBA{R: m(x.R, y.R), G: m(x.G, y.G), B: m(x.B, y.B), A: 0xFF}
}

// fitText cuts s to width with an ellipsis at its end, fitTail at its start.
func fitText(s string, width, size float32, style fyne.TextStyle) string {
	return fit(s, width, size, style, func(r []rune, n int) string { return string(r[:n]) + "…" })
}

func fitTail(s string, width, size float32, style fyne.TextStyle) string {
	return fit(s, width, size, style, func(r []rune, n int) string { return "…" + string(r[len(r)-n:]) })
}

func fit(s string, width, size float32, style fyne.TextStyle, cut func(r []rune, n int) string) string {
	if fyne.MeasureText(s, size, style).Width <= width {
		return s
	}
	r := []rune(s)
	lo, hi := 0, len(r)
	for lo < hi {
		mid := (lo + hi + 1) / 2
		if fyne.MeasureText(cut(r, mid), size, style).Width <= width {
			lo = mid
		} else {
			hi = mid - 1
		}
	}
	return cut(r, lo)
}

// graphPane is a flowView with its search and zoom controls.
type graphPane struct {
	root   fyne.CanvasObject
	flow   *flowView
	search *widget.Entry
	count  *widget.Label
	cited  *handButton
	level  *widget.Label
}

func newGraphPane(onSelect func(*view.FlowNode)) *graphPane {
	g := &graphPane{flow: newFlowView(onSelect), count: widget.NewLabel(""), level: widget.NewLabel("")}
	g.count.Importance, g.level.Importance = widget.LowImportance, widget.LowImportance
	g.search = newSearchEntry("Search the graph", g.find)
	g.search.OnSubmitted = func(string) { g.flow.step(g.flow.matches) }
	g.cited = newButton("Next cited", icon("caret-right"), func() { g.flow.step(g.flow.flow.Cited()) })
	g.flow.onZoom = func() { g.level.SetText(fmt.Sprintf("%.0f%%", g.flow.zoom*100)) }
	bar := newWrapRow(container.NewGridWrap(fyne.NewSize(200, g.search.MinSize().Height), g.search), g.count, g.cited,
		newTextButton("-", func() { g.flow.zoomBy(1 / fZoomStep) }), g.level,
		newTextButton("+", func() { g.flow.zoomBy(fZoomStep) }), newTextButton("Fit", g.flow.fit))
	hint := widget.NewLabel("Drag to move, Ctrl+wheel to zoom, Enter for the next match. Thick border: the finding rests on it.")
	hint.Importance, hint.Truncation, hint.SizeName = widget.LowImportance, fyne.TextTruncateEllipsis, theme.SizeNameCaptionText
	clip := container.NewClip(g.flow)
	clip.ExtendBaseWidget(clip) // fyne does it only in MinSize: until then Resize leaves the content unsized
	g.root = container.New(graphLayout{}, bar, hint, clip)
	return g
}

// graphLayout stacks the controls, the graph and the hint, which goes when the pane is low.
type graphLayout struct{}

const hintMinPane = 220

func (graphLayout) Layout(objs []fyne.CanvasObject, size fyne.Size) {
	bar, hint, flow := objs[0], objs[1], objs[2]
	bar.Resize(fyne.NewSize(size.Width, bar.MinSize().Height))
	top, bottom := bar.MinSize().Height+theme.Padding(), size.Height
	if size.Height < hintMinPane {
		hint.Resize(fyne.Size{})
		hint.Hide()
	} else {
		bottom -= hint.MinSize().Height
		hint.Show()
		hint.Move(fyne.NewPos(0, bottom))
		hint.Resize(fyne.NewSize(size.Width, hint.MinSize().Height))
	}
	flow.Move(fyne.NewPos(0, top))
	flow.Resize(fyne.NewSize(size.Width, max(0, bottom-top)))
}

func (graphLayout) MinSize(objs []fyne.CanvasObject) fyne.Size {
	return objs[0].MinSize().AddWidthHeight(0, theme.Padding()+60)
}

func (g *graphPane) set(f *view.Flow) {
	g.search.SetText("")
	g.count.SetText("")
	g.flow.set(f)
	if len(f.Cited()) == 0 {
		g.cited.Hide()
	} else {
		g.cited.Show()
	}
}

func (g *graphPane) find(text string) {
	if g.flow.flow == nil {
		return
	}
	g.flow.matches = g.flow.flow.Find(text)
	g.count.SetText("")
	if text != "" {
		g.count.SetText(plural(len(g.flow.matches), "match"))
	}
	if len(g.flow.matches) > 0 {
		g.flow.reveal(g.flow.matches[0])
		return
	}
	g.flow.Refresh()
}
