//go:build gui

package gui

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/test"
	"fyne.io/fyne/v2/theme"

	"github.com/Virgula0/app-listener/internal/forensics/view"
	"github.com/Virgula0/app-listener/internal/forensics/viewtest"
)

func TestForensicsPage_FitsWindow(t *testing.T) {
	link := newForensicsLink()
	link.finding = viewtest.LargeFinding()
	s, p := forensicsShell(t, link)
	fits := func(state string) {
		t.Helper()
		for _, size := range []fyne.Size{{Width: 860, Height: 600}, {Width: 1100, Height: 760}, {Width: 1258, Height: 792}} {
			s.win.Resize(size)
			page := s.views[pageForensics].(*fadeScroll)
			if need, have := page.content.MinSize(), page.Size(); need.Width > have.Width || need.Height > have.Height {
				t.Errorf("%s at %v: the page needs %v, the window leaves it %v", state, size, need, have)
			}
		}
	}
	fits("overview")
	p.open()
	confirmOpen(t, s)
	fits("list")
	p.groupBtn.OnTapped()
	fits("groups")
	p.openRow(0)
	fits("one group")
	p.groupBtn.OnTapped()
	p.selectFinding(0)
	a := p.activity
	for i := range a.tabs.pages {
		a.deselect()
		a.tabs.SelectIndex(i)
		fits("finding tab " + a.tabs.buttons[i].label)
		a.showEvidence(p.cur.Facts[0].Text, p.cur.Facts[0].Evidence)
		fits("side panel on " + a.tabs.buttons[i].label)
	}
	a.insp.pivot.Show()
	p.pivotOn(p.cur.Dataset, a.graph.flow.nodes()[0].Node)
	if p.screen.Objects[0] != p.pivotRoot {
		t.Fatal("no pivot page")
	}
	fits("pivot")
}

func TestDataTable_FlexColumn(t *testing.T) {
	test.NewTempApp(t).Settings().SetTheme(&appTheme{variant: theme.VariantDark})
	d := newDataTable([]column{{"A", 100}, {"B", 0}, {"C", 60}}, func() int { return 1 },
		func(int, int) cell {
			return cell{text: "/a/very/long/path/that/does/not/fit/its/column/file.go", tail: true}
		}, nil)
	d.Resize(fyne.NewSize(600, 200))
	if total := d.widths[0] + d.widths[1] + d.widths[2]; d.widths[0] != 100 || d.widths[2] != 60 || total > 600 || total < 580 {
		t.Fatalf("widths %v in 600", d.widths)
	}
	d.Resize(fyne.NewSize(200, 200))
	if d.widths[1] != flexMin {
		t.Fatalf("flex column %v wide, want its minimum %v", d.widths[1], float32(flexMin))
	}
	if got := fitTail("/a/long/path/file.go", 60, 14, fyne.TextStyle{}); !strings.HasPrefix(got, "…") || !strings.HasSuffix(got, "le.go") {
		t.Fatalf("a path cut to %q lost its end", got)
	}
}

func largeFlowView(t *testing.T) (*flowView, *flowRenderer) {
	t.Helper()
	test.NewTempApp(t).Settings().SetTheme(&appTheme{variant: theme.VariantDark})
	f := viewtest.LargeFinding()
	c := newFlowView(nil)
	c.ctrlHeld = func() bool { return true }
	w := test.NewTempWindow(t, container.NewClip(c))
	w.SetPadded(false)
	w.Resize(fyne.NewSize(700, 500))
	c.set(view.NewFlow(&f.Graph, f.Episode.Root, view.CitedBy(f)))
	return c, test.WidgetRenderer(c).(*flowRenderer)
}

func TestGraphView_DrawsOnlyVisible(t *testing.T) {
	c, r := largeFlowView(t)
	all := len(c.nodes())
	for _, z := range []float32{1, fMinZoom} {
		c.zoomAt(z/c.zoom, fyne.Position{})
		if n := len(r.Objects()); n == 0 || n > all/2 {
			t.Errorf("%d objects for %d boxes at zoom %v", n, all, z)
		}
	}
	c.zoomAt(1/c.zoom, fyne.Position{})
	c.moveTo(fyne.NewPos(0, 1e6))
	if c.off.Y != c.extent.Height-c.Size().Height {
		t.Fatalf("scrolled past the end: %v", c.off)
	}
	// The chain of processes above what is on screen stays on screen.
	last := len(c.nodes()) - 1
	for i := c.nodes()[last].Parent; i >= 0; i = c.nodes()[i].Parent {
		if box := c.rect(i); box.y < 0 || box.y > c.Size().Height {
			t.Errorf("%q left the screen: %+v", c.nodes()[i].Label, box)
		}
	}
}

func TestGraphView_ZoomKeepsPointUnderCursor(t *testing.T) {
	c, _ := largeFlowView(t)
	c.zoomAt(1/c.zoom, fyne.Position{})
	c.moveTo(fyne.NewPos(300, 4000))
	at := fyne.NewPos(200, 150)
	before := fyne.NewPos((c.off.X+at.X)/c.zoom, (c.off.Y+at.Y)/c.zoom)
	c.Scrolled(&fyne.ScrollEvent{PointEvent: fyne.PointEvent{Position: at}, Scrolled: fyne.NewDelta(0, 50)})
	after := fyne.NewPos((c.off.X+at.X)/c.zoom, (c.off.Y+at.Y)/c.zoom)
	if c.zoom <= 1.3 || max(before.X-after.X, after.X-before.X, before.Y-after.Y, after.Y-before.Y) > 0.5 {
		t.Fatalf("zoom %v moved the point under the cursor from %v to %v", c.zoom, before, after)
	}
	c.ctrlHeld = func() bool { return false }
	y := c.off.Y
	c.Scrolled(&fyne.ScrollEvent{Scrolled: fyne.NewDelta(0, -25)})
	if c.off.Y <= y {
		t.Fatal("the wheel alone does not scroll")
	}
}

func TestGraphView_FoldSearchAndCited(t *testing.T) {
	c, _ := largeFlowView(t)
	cited := c.flow.Cited()
	if !c.visible(c.rect(cited[0])) {
		t.Fatal("the graph does not open at what the finding rests on")
	}
	c.step(cited)
	c.step(cited)
	if c.selected != cited[1] || !c.visible(c.rect(c.selected)) {
		t.Fatalf("Next cited selected box %d, want %d on screen", c.selected, cited[1])
	}
	edge, all := c.nodes()[c.selected].Edges[0], len(c.nodes())
	row := c.nodes()[c.selected].Row
	other := slices.IndexFunc(c.nodes(), func(n view.FlowNode) bool { return n.Expandable && row >= n.Row+n.Span })
	c.toggle(other)
	if len(c.nodes()) >= all || c.nodes()[c.selected].Edges[0] != edge {
		t.Fatal("folding another process lost the selection")
	}
	c.matches = c.flow.Find("file_0003")
	if len(c.matches) != 1 {
		t.Fatalf("%d matches", len(c.matches))
	}
}

// The graph draws whatever size it opens at, and again after the window's size changes.
func TestForensicsPage_GraphDrawnWhenOpened(t *testing.T) {
	for _, size := range []fyne.Size{{Width: 860, Height: 600}, {Width: 1258, Height: 792}, {Width: 1280, Height: 820}} {
		s, p := forensicsShell(t, newForensicsLink())
		s.win.Resize(size)
		openSession(t, s, p)
		drawn := func(state string, g *graphPane) {
			t.Helper()
			s.win.Canvas().Capture()
			f := g.flow
			r := test.WidgetRenderer(f).(*flowRenderer)
			if len(r.Objects()) < 5 || f.Size().Height < 60 || g.level.Text != fmt.Sprintf("%.0f%%", f.zoom*100) {
				t.Errorf("%s at %v: %d objects, size %v, zoom %v shown as %q, extent %v, fresh %v, offset %v",
					state, size, len(r.Objects()), f.Size(), f.zoom, g.level.Text, f.extent, f.fresh, f.off)
			}
		}
		p.activity.tabs.SelectIndex(p.activity.graphTab)
		drawn("graph", p.activity.graph)
		p.pivotOn(p.cur.Dataset, p.cur.Graph.Edges[0].Dst)
		drawn("pivot", p.pivot.graph)
	}
}
