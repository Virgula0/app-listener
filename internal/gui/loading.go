//go:build gui

package gui

import (
	"image/color"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/canvas"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/widget"
)

// loadingPane shows a spinner and what is loading over its content while a request runs.
type loadingPane struct {
	root   *fyne.Container
	cover  *fyne.Container
	spin   *widget.Activity
	label  *widget.Label
	latest int
}

func newLoadingPane(content fyne.CanvasObject) *loadingPane {
	l := &loadingPane{spin: widget.NewActivity(), label: widget.NewLabel("")}
	veil := canvas.NewRectangle(color.Transparent)
	box := newPanel(container.NewHBox(l.spin, l.label))
	box.inset = 8
	l.cover = container.NewStack(veil, container.NewCenter(box))
	l.cover.Hide()
	l.root = container.NewStack(content, l.cover)
	return l
}

// begin shows label and returns the request's number for end.
func (l *loadingPane) begin(label string) int {
	l.latest++
	l.label.SetText(label)
	l.spin.Start()
	l.cover.Show()
	return l.latest
}

// end hides the spinner; false when a newer request took over the pane, so n's answer is out of date.
func (l *loadingPane) end(n int) bool {
	if n != l.latest {
		return false
	}
	l.spin.Stop()
	l.cover.Hide()
	return true
}

// cancel drops the answer of whatever is loading.
func (l *loadingPane) cancel() { l.end(l.begin("")) }
