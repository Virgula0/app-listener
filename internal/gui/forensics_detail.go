//go:build gui

package gui

import (
	"fmt"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/canvas"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/layout"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"

	"github.com/Virgula0/app-listener/internal/forensics"
	"github.com/Virgula0/app-listener/internal/forensics/doc"
	"github.com/Virgula0/app-listener/internal/forensics/graph"
	"github.com/Virgula0/app-listener/internal/forensics/view"
	"github.com/Virgula0/app-listener/internal/logging"
)

// reportFormats are `report --format` values.
var reportFormats = []string{"html", "csv", "json", "yaml"}

// findingView is the selected finding: header, verdict and export, and its graph, lineage,
// timeline and explain tabs.
type findingView struct {
	detail      *fyne.Container
	hint        fyne.CanvasObject
	findingRoot fyne.CanvasObject

	cur       *doc.Finding
	tree      *view.Tree
	lineage   *lineageList
	graph     *graphCanvas
	timeline  []view.EventRow
	timelineT *dataTable
	explain   *fyne.Container
	tabs      *tabBar

	title    *widget.Label
	meta     *widget.Label
	verdict  *pill
	verdicts []*handButton
	export   *handButton
	pivotBtn *handButton
	// sel is the node the lineage selection picked for a pivot.
	sel graph.NodeID
}

func (p *forensicsPage) buildFinding() {
	p.title = widget.NewLabelWithStyle("", fyne.TextAlignLeading, fyne.TextStyle{Bold: true})
	p.title.Wrapping = fyne.TextWrapWord
	p.meta = mutedText("")
	p.verdict = newPill("unmarked", colorMuted)
	for _, v := range []doc.Verdict{doc.VerdictBenign, doc.VerdictMalicious, doc.VerdictIgnoreExe} {
		b := newTextButton(verdictButtonLabel(v), func() { p.setVerdict(v) })
		p.verdicts = append(p.verdicts, b)
	}
	p.export = newButton("Export…", icon("export"), p.exportDialog)
	p.pivotBtn = newButton("Pivot", icon("magnifying-glass"), func() { p.pivotOn(p.sel) })
	p.pivotBtn.Disable()

	p.graph = newGraphCanvas(p.drillEdge, p.pivotOn)
	p.lineage = newLineageList(func(e *graph.Edge) {
		p.pick(e.Dst)
		p.drillEdge(e)
	}, p.pick)
	p.timelineT = newEventTable(&p.timeline)
	p.explain = container.NewVBox()
	p.tabs = newTabBar(
		tabItem{"Graph", iconGraph, newFadeScroll(p.graph)},
		tabItem{"Lineage", iconTree, container.NewBorder(nil, mutedText("The caret folds a process. "+
			"Select an activity to list its events, or a process to Pivot on it."), nil, nil, p.lineage.list)},
		tabItem{"Timeline", "pulse", p.timelineT},
		tabItem{"Explain", "info", newFadeVScroll(p.explain)},
	)
	actions := container.NewHBox(boldLabel(labelVerdict), container.NewCenter(p.verdict))
	for _, b := range p.verdicts {
		actions.Add(b)
	}
	actions.Add(layout.NewSpacer())
	actions.Add(p.pivotBtn)
	actions.Add(p.export)
	head := container.NewVBox(p.title, p.meta, actions)
	p.findingRoot = container.NewBorder(head, nil, nil, nil, p.tabs.root)
	p.hint = container.NewCenter(mutedText("Select a finding to see its graph, lineage, timeline and explanation."))
	p.detail = container.NewStack(newPanel(p.hint))
}

func verdictButtonLabel(v doc.Verdict) string {
	switch v {
	case doc.VerdictBenign:
		return "Benign"
	case doc.VerdictMalicious:
		return "Malicious"
	}
	return "Ignore exe"
}

func (p *forensicsPage) showDetail(o fyne.CanvasObject) {
	p.detail.Objects = []fyne.CanvasObject{newPanel(o)}
	p.detail.Refresh()
}

func (p *forensicsPage) clearFinding() {
	p.cur, p.tree, p.pivot, p.sel = nil, nil, nil, ""
	if p.detail != nil {
		p.showDetail(p.hint)
		p.clearDrill()
	}
}

func (p *forensicsPage) showFinding(f *doc.Finding) {
	p.cur, p.pivot, p.sel = f, nil, ""
	p.pivotBtn.Disable()
	p.tree = view.NewTree(&f.Graph, f.Episode.Root)
	p.lineage.set(p.tree)
	p.graph.set(&f.Graph, f.Episode.Root)
	p.timeline = view.Timeline(f)
	p.timelineT.reset()
	p.renderExplain()
	p.renderHeader()
	p.clearDrill()
	p.showDetail(p.findingRoot)
}

func (p *forensicsPage) renderHeader() {
	f := p.cur
	p.title.SetText(fmt.Sprintf("Finding #%d  %s", f.ID, logging.SanitizeText(view.FindingTitle(f))))
	r := view.ListRowOf(f)
	meta := []string{"severity " + r.Severity, "score " + r.Score, "source " + r.Sources,
		"dataset " + logging.SanitizeText(f.Dataset)}
	if len(f.Tags) > 0 {
		meta = append(meta, logging.SanitizeText(strings.Join(f.Tags, ", ")))
	}
	ep := "episode " + logging.SanitizeText(strings.Join(f.Lineage, " <- "))
	if f.Episode.Start != 0 {
		ep += "   " + wallTime(f.Episode.Start) + " - " + wallTime(f.Episode.End)
	}
	p.meta.SetText(strings.Join(meta, "   ") + "\n" + ep)
	c := colorMuted
	switch f.Verdict {
	case doc.VerdictMalicious:
		c = theme.ColorNameError
	case doc.VerdictBenign, doc.VerdictIgnoreExe:
		c = theme.ColorNameSuccess
	}
	p.verdict.Set(r.Verdict, c)
	ro := p.sess == nil || p.sess.ReadOnly()
	for _, b := range append(slices.Clone(p.verdicts), p.export) {
		if ro {
			b.Disable()
		} else {
			b.Enable()
		}
	}
}

func wallTime(ns int64) string { return time.Unix(0, ns).Local().Format(view.TimeLayout) }

// renderExplain lists the facts, reasons, inferences and rule proposal; each line's Evidence lists
// the records it rests on.
func (p *forensicsPage) renderExplain() {
	p.explain.RemoveAll()
	for _, b := range view.Explain(p.cur) {
		p.explain.Add(sectionTitle(strings.ToUpper(b.Title)))
		for _, ln := range b.Lines {
			p.explain.Add(p.explainLine(ln))
		}
	}
	p.explain.Refresh()
}

func (p *forensicsPage) explainLine(ln view.Line) fyne.CanvasObject {
	text := logging.SanitizeText(ln.Text)
	if ln.Wall != 0 {
		text = wallTime(ln.Wall) + "  " + text
	}
	label := widget.NewLabel(text)
	label.Wrapping = fyne.TextWrapWord
	label.Importance = outcomeImportance(ln.Outcome)
	var lead, trail fyne.CanvasObject
	if ln.Outcome != forensics.OutcomeUnknown {
		dot := canvas.NewCircle(themeColor(outcomeColor(ln.Outcome)))
		lead = container.NewCenter(container.NewGridWrap(fyne.NewSquareSize(10), dot))
	}
	if len(ln.Evidence) > 0 {
		ids := ln.Evidence
		trail = container.NewCenter(newTextButton("Evidence ("+strconv.Itoa(len(ids))+")",
			func() { p.showEvidence(ln.Text, ids) }))
	}
	return container.NewBorder(nil, nil, lead, trail, label)
}

// pick selects node for Pivot on selection.
func (p *forensicsPage) pick(node graph.NodeID) {
	p.sel = node
	if view.Pivotable(node) {
		p.pivotBtn.Enable()
	} else {
		p.pivotBtn.Disable()
	}
}

// setVerdict marks the finding; ignore-exe asks first, since it hides that exe's later findings.
func (p *forensicsPage) setVerdict(v doc.Verdict) {
	if p.cur == nil || p.sess == nil {
		return
	}
	if v != doc.VerdictIgnoreExe {
		p.sendVerdict(v)
		return
	}
	d := dialog.NewConfirm("Ignore this executable?", "Later findings whose acting executable is this "+
		"one (by dev:ino) are suppressed. A replaced binary is a new inode and is not covered.",
		func(ok bool) {
			if ok {
				p.sendVerdict(v)
			}
		}, p.s.win)
	p.s.showSized(d, fyne.NewSize(520, 220))
}

func (p *forensicsPage) sendVerdict(v doc.Verdict) {
	id, sess := p.cur.ID, p.sess
	var f *doc.Finding
	var err error
	p.s.background(func() { f, err = sess.SetVerdict(id, v) }, func() {
		if err != nil {
			p.s.showError("Verdict", err)
			return
		}
		p.list.Replace(f)
		p.findings.Refresh()
		if p.cur != nil && p.cur.ID == f.ID {
			p.cur.Verdict = f.Verdict
			p.renderHeader()
		}
	})
}

// exportDialog asks where to write the shown finding's report.
func (p *forensicsPage) exportDialog() {
	if p.cur == nil {
		return
	}
	p.reportDialog("Export finding", "finding-"+strconv.FormatInt(p.cur.ID, 10), nil, p.exportTo)
}

// reportDialog asks for a report format, folder and file name (stem, a timestamp and the
// format's extension), extra items first, then calls run.
func (p *forensicsPage) reportDialog(title, stem string, extra []*widget.FormItem, run func(format, path string)) {
	format := newRadioGroup(reportFormats, nil)
	format.Horizontal, format.Required = true, true
	format.Selected = reportFormats[0]
	folder := widget.NewEntry()
	folder.SetText(invokingHome())
	name := widget.NewEntry()
	stem += "-" + time.Now().Format("20060102-150405")
	name.SetText(stem + formatExt(reportFormats[0]))
	format.OnChanged = func(f string) { name.SetText(stem + formatExt(f)) }
	browse := newButton("Folder…", icon(kindFolder), func() {
		p.s.pickPath(pickFolder, "Export folder", folder.Text, folder.SetText)
	})
	form := widget.NewForm(append(extra,
		widget.NewFormItem("Format", format),
		widget.NewFormItem("Folder", container.NewBorder(nil, nil, nil, browse, folder)),
		widget.NewFormItem("File name", name),
	)...)
	note := mutedText("The daemon renders the report; the file is owned by you, not root.")
	d := dialog.NewCustomConfirm(title, "Export", "Cancel", scrollable(container.NewVBox(form, note)),
		func(ok bool) {
			if ok {
				run(format.Selected, filepath.Join(strings.TrimSpace(folder.Text), strings.TrimSpace(name.Text)))
			}
		}, p.s.win)
	p.s.showSized(d, fyne.NewSize(640, 300))
}

// exportTo fetches the report from the daemon, then writes it as the invoking user (safeio).
func (p *forensicsPage) exportTo(format, path string) {
	if p.cur == nil || p.sess == nil {
		return
	}
	id, sess := p.cur.ID, p.sess
	var data []byte
	var err error
	p.s.background(func() { data, err = sess.Export(id, format) }, func() {
		if err != nil {
			p.s.showError("Export", err)
			return
		}
		p.writeExport(path, data, "finding #"+strconv.FormatInt(id, 10), nil)
	})
}

// datasetToExport is the shown finding's dataset, else the first listed finding's.
func (p *forensicsPage) datasetToExport() string {
	if p.cur != nil {
		return p.cur.Dataset
	}
	if items := p.list.Items(); len(items) > 0 {
		return items[0].Dataset
	}
	return ""
}

// exportDatasetDialog asks which dataset to report (verified, with its segments and findings).
func (p *forensicsPage) exportDatasetDialog() {
	ds := widget.NewEntry()
	ds.SetText(p.datasetToExport())
	p.reportDialog("Export dataset", "dataset", []*widget.FormItem{widget.NewFormItem("Dataset", ds)},
		func(format, path string) { p.exportDatasetTo(strings.TrimSpace(ds.Text), format, path) })
}

func (p *forensicsPage) exportDatasetTo(dataset, format, path string) {
	if p.sess == nil {
		return
	}
	sess := p.sess
	var data []byte
	var notes []string
	var err error
	p.s.background(func() { data, notes, err = sess.ExportDataset(dataset, format) }, func() {
		if err != nil {
			p.s.showError("Export", err)
			return
		}
		p.writeExport(path, data, "dataset "+logging.SanitizeText(dataset), notes)
	})
}

// writeExport writes a fetched report as the invoking user (safeio), after an overwrite check.
func (p *forensicsPage) writeExport(path string, data []byte, what string, notes []string) {
	p.s.confirmOverwrite(path, func() {
		if werr := writeUserFile(path, data); werr != nil {
			showErrorDialog(fmt.Errorf("export to %s: %w", path, werr), p.s.win)
			return
		}
		msg := "Wrote " + what + " to " + path + "."
		if len(notes) > 0 {
			msg += " " + logging.SanitizeText(strings.Join(notes, " "))
		}
		showInformation("Exported", msg, p.s.win)
	})
}
