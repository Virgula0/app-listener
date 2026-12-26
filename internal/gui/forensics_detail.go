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
	"github.com/Virgula0/app-listener/internal/forensics/view"
	inst "github.com/Virgula0/app-listener/internal/install"
	"github.com/Virgula0/app-listener/internal/logging"
)

// reportFormats are `report --format` values.
var reportFormats = []string{"html", "csv", "json", "yaml"}

// findingView is the opened finding: header, verdict and export, over its overview, graph and timeline.
type findingView struct {
	findingRoot fyne.CanvasObject
	findingPane *loadingPane

	cur      *doc.Finding
	activity *activityView
	overview *fyne.Container

	prev, next *handButton
	number     *widget.Label
	severity   *pill
	title      *widget.Label
	meta       *widget.Label
	verdict    *pill
	verdicts   []*handButton
	unmark     *handButton
	rule       *handButton
	export     *handButton
}

func (p *forensicsPage) buildFinding() {
	p.title = widget.NewLabelWithStyle("", fyne.TextAlignLeading, fyne.TextStyle{Bold: true})
	p.title.Wrapping = fyne.TextWrapWord
	p.meta = widget.NewLabel("")
	p.meta.Importance, p.meta.Truncation = widget.LowImportance, fyne.TextTruncateEllipsis
	p.number = boldLabel("")
	p.severity, p.verdict = newPill("", colorMuted), newPill(verdictUnmarked, colorMuted)
	back := newTextButton("< Findings", p.showList)
	p.prev = newTextButton("Previous", func() { p.stepFinding(-1) })
	p.next = newTextButton("Next", func() { p.stepFinding(1) })
	bar := newWrapRow(back, p.prev, p.next, p.number, p.severity, boldLabel(labelVerdict), p.verdict)
	p.verdicts = nil
	for _, v := range []doc.Verdict{doc.VerdictBenign, doc.VerdictMalicious, doc.VerdictIgnoreExe} {
		b := newTextButton(verdictButtonLabel(v), func() { p.setVerdict(v) })
		p.verdicts = append(p.verdicts, b)
		bar.Add(b)
	}
	p.unmark = newTextButton("Unmark", func() { p.setVerdict(doc.VerdictNone) })
	bar.Add(p.unmark)
	p.rule = newTextButton("Review rule", p.reviewRule)
	bar.Add(p.rule)
	p.export = newButton("Export", icon("export"), p.exportDialog)
	bar.Add(p.export)

	p.overview = container.NewVBox()
	p.activity = newActivityView(p, tabItem{"Overview", "info", newFadeVScroll(p.overview)})
	head := container.New(layout.NewCustomPaddedVBoxLayout(-4), bar, p.title, p.meta)
	p.findingPane = newLoadingPane(container.NewBorder(head, nil, nil, nil, p.activity.root))
	p.findingRoot = p.findingPane.root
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

func (p *forensicsPage) showFinding(f *doc.Finding) {
	p.cur = f
	recs := make([]forensics.Record, len(f.Timeline))
	for i := range f.Timeline {
		recs[i] = f.Timeline[i].Record
	}
	p.activity.set(f.Dataset, &f.Graph, f.Episode.Root, view.CitedBy(f), recs)
	p.renderOverview()
	p.renderHeader()
	p.showScreen(p.findingRoot)
}

// curIndex is the open finding's place in the list, -1 when it is not listed.
func (p *forensicsPage) curIndex() int {
	return slices.IndexFunc(p.list.Items(), func(f *doc.Finding) bool { return p.cur != nil && f.ID == p.cur.ID })
}

// stepFinding opens the finding by places further down the list.
func (p *forensicsPage) stepFinding(by int) {
	if i := p.curIndex(); i >= 0 {
		p.selectFinding(i + by)
	}
}

func (p *forensicsPage) renderHeader() {
	f, r := p.cur, view.ListRowOf(p.cur)
	i, n := p.curIndex(), len(p.list.Items())
	p.number.SetText(fmt.Sprintf("#%d", f.ID))
	enable(p.prev, i > 0)
	enable(p.next, i >= 0 && i < n-1)
	c := colorMuted
	switch severityImportance(f.Severity) {
	case widget.DangerImportance:
		c = theme.ColorNameError
	case widget.WarningImportance:
		c = theme.ColorNameWarning
	}
	p.severity.Set(r.Severity, c)
	p.title.SetText(logging.SanitizeText(view.FindingTitle(f)))
	meta := []string{}
	if f.Episode.Start != 0 {
		meta = append(meta, r.Time)
	}
	meta = append(meta, logging.SanitizeText(strings.Join(f.Lineage, " > ")), "source "+r.Sources)
	if len(f.Tags) > 0 {
		meta = append(meta, logging.SanitizeText(strings.Join(f.Tags, ", ")))
	}
	p.meta.SetText(strings.Join(meta, "   "))
	c = colorMuted
	switch f.Verdict {
	case doc.VerdictMalicious:
		c = theme.ColorNameError
	case doc.VerdictBenign, doc.VerdictIgnoreExe:
		c = theme.ColorNameSuccess
	}
	p.verdict.Set(r.Verdict, c)
	for _, b := range append(slices.Clone(p.verdicts), p.export) {
		enable(b, p.sess != nil && !p.sess.ReadOnly())
	}
	enable(p.unmark, p.sess != nil && !p.sess.ReadOnly() && f.Verdict != doc.VerdictNone)
	enable(p.rule, p.sess != nil && !p.sess.ReadOnly() && len(f.RuleEdits) > 0)
}

// reviewRule opens the configuration editor (a session of its own, so the password again) with the
// finding's rule made in it and the diff up for review.
func (p *forensicsPage) reviewRule() {
	if p.cur == nil || len(p.cur.RuleEdits) == 0 {
		return
	}
	edits := p.cur.RuleEdits
	p.s.show(pageProtected)
	p.s.protect.startConfigWith(func(conf string) (string, error) { return inst.RestrictLines(conf, edits) })
}

func enable(b *handButton, on bool) {
	if on {
		b.Enable()
	} else {
		b.Disable()
	}
}

// renderOverview lists the facts, reasons, inferences and rule proposal, each with the records it
// rests on, then what the header has no room for.
func (p *forensicsPage) renderOverview() {
	p.overview.RemoveAll()
	for _, b := range view.Explain(p.cur) {
		p.overview.Add(sectionTitle(strings.ToUpper(b.Title)))
		for _, ln := range b.Lines {
			p.overview.Add(p.overviewLine(ln))
		}
	}
	f := p.cur
	details := []string{"dataset " + f.Dataset, "score " + view.ListRowOf(f).Score,
		plural(len(f.Episode.Records), "event") + ", " + plural(len(f.Graph.Nodes), "graph item")}
	if f.Episode.Start != 0 {
		details = append(details, "episode "+f.Episode.ID+" "+span(f.Episode.Start, f.Episode.End))
	}
	if note := view.VerdictNote(f.Verdict); note != "" {
		details = append(details, "marked "+string(f.Verdict)+": "+note)
	}
	p.overview.Add(sectionTitle("DETAILS"))
	p.overview.Add(mutedText(sanitizeLines(strings.Join(details, "\n"))))
	p.overview.Refresh()
}

func (p *forensicsPage) overviewLine(ln view.Line) fyne.CanvasObject {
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
		trail = container.NewCenter(newTextButton("Evidence ("+strconv.Itoa(len(ln.Evidence))+")",
			func() { p.activity.showEvidence(ln.Text, ln.Evidence) }))
	}
	return container.NewBorder(nil, nil, lead, trail, label)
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
	if p.cur == nil || p.sess == nil { // the session closed while its question was open
		return
	}
	id, sess := p.cur.ID, p.sess
	var f *doc.Finding
	var err error
	p.s.background(func() { f, err = sess.SetVerdict(id, v) }, func() {
		if err != nil {
			p.s.showError("Verdict", err)
			return
		}
		p.list.Replace(f)
		if !p.list.ShowsGroups() {
			p.findings.selected = p.curIndex()
		}
		p.findings.Refresh()
		if p.cur != nil && p.cur.ID == f.ID {
			p.cur.Verdict = f.Verdict
			p.renderHeader()
			p.renderOverview()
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

// datasetToExport is the dataset filtered on, else the first listed finding's.
func (p *forensicsPage) datasetToExport() string {
	if d := p.dataset(); d != "" {
		return d
	}
	if items := p.list.Items(); len(items) > 0 {
		return items[0].Dataset
	}
	if gs := p.list.Groups(); len(gs) > 0 {
		return gs[0].Newest.Dataset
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
