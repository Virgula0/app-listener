//go:build gui

package gui

import (
	"errors"
	"slices"
	"strings"
	"time"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/layout"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"

	"github.com/Virgula0/app-listener/internal/editbackend"
	"github.com/Virgula0/app-listener/internal/forensics/doc"
	"github.com/Virgula0/app-listener/internal/forensics/graph"
	"github.com/Virgula0/app-listener/internal/forensics/view"
	"github.com/Virgula0/app-listener/internal/logging"
)

// forensicsPingInterval keeps an idle session inside the daemon's 5-minute per-frame deadline.
const forensicsPingInterval = time.Minute

const (
	filterAny       = "any"
	verdictUnmarked = "unmarked"
)

var sortLabels = []string{view.SortTime: "Newest first", view.SortScore: "Highest score first"}

// forensicsPage is `forensics analyze` in the window. Forensics data discloses protected paths, so
// every frame goes through the installed binary's edit-protected backend after AUTH; this window
// never opens the control socket or forensics.db, and only renders the view model.
type forensicsPage struct {
	s     *shell
	stack *fyne.Container
	over  fyne.CanvasObject
	inv   fyne.CanvasObject

	probing  bool
	hello    *editbackend.Hello
	probeErr error
	statusT  *statusTile
	openGate actionGate

	link     backendLink
	sess     *view.Session
	stopPing chan struct{}
	ended    *fyne.Container

	list       view.List
	findings   *dataTable
	listNote   *widget.Label
	sortSel    *handSelect
	sevSel     *handSelect
	srcSel     *handSelect
	verdictSel *handSelect
	exeEntry   *widget.Entry
	resEntry   *widget.Entry
	filterNote *widget.Label

	findingView
	drillView
	pivotView
}

func newForensicsPage(s *shell) *forensicsPage { return &forensicsPage{s: s} }

func (p *forensicsPage) view() fyne.CanvasObject {
	p.statusT = newStatusTile("magnifying-glass", "Findings")
	open := newButton("Open findings", icon("caret-right"), p.open)
	open.IconPlacement = widget.ButtonIconTrailingText
	open.Importance = widget.HighImportance
	p.openGate.btn, p.openGate.note = open, warnText()
	p.openGate.box = container.NewVBox(
		mutedText("Browse the daemon's findings, follow each one's process tree, graph and timeline down to "+
			"the recorded events, pivot on any executable, file or endpoint, mark a verdict and export a "+
			"report. Collect a dataset first with sudo app-listener forensics dataset start."),
		p.openGate.note, container.NewHBox(open))
	p.over = newFadeVScroll(container.New(layout.NewCustomPaddedLayout(0, 0, 0, 14), newGapVBox(
		p.statusT.card,
		container.NewVBox(sectionTitle("INVESTIGATE"), newPanel(p.openGate.box)),
		container.NewVBox(sectionTitle("HOW IT WORKS"), newPanel(mutedText(
			"Forensics data names protected paths, so the daemon shows it only after the edit-protected "+
				"password. This window runs the installed headless binary (edit-protected --backend), which "+
				"authenticates and relays each request; the window only shows the answers. Findings are "+
				"detection only: nothing here changes what the guard allows or denies."))),
	)))
	// The overview's right inset, clear of the scroll bar.
	p.inv = container.New(layout.NewCustomPaddedLayout(0, 0, 0, 14), p.investigation())
	p.stack = container.NewStack(p.over)
	p.probe()
	return p.stack
}

// probe asks a short-lived backend whether the daemon's control socket is up.
func (p *forensicsPage) probe() {
	if p.probing || p.link != nil {
		return
	}
	p.probing = true
	var hello *editbackend.Hello
	var err error
	p.s.background(func() {
		link, serr := p.s.startBackend()
		if serr != nil {
			err = serr
			return
		}
		defer link.Close()
		h := link.Hello()
		hello = &h
	}, func() {
		p.probing = false
		p.hello, p.probeErr = hello, err
		p.renderStatus()
	})
}

func (p *forensicsPage) renderStatus() {
	note := ""
	switch {
	case p.probeErr != nil:
		p.statusT.set(false, "unavailable", p.probeErr.Error(), "")
		note = "Unavailable: see above."
	case p.hello == nil:
		note = checkingDaemon
	case !p.hello.Live:
		p.statusT.set(true, "daemon not live", "Datasets are collected and analyzed inside the daemon: it must "+
			"run with an edit-protected password.", colorInfo)
		note = "Needs the daemon running with a password: start it on the Daemon page."
	default:
		p.statusT.set(true, "available", "The daemon is running with a password: its findings open after "+
			"the password.", theme.ColorNameSuccess)
	}
	p.openGate.set(note)
}

// showSession swaps the page between the overview and the open session.
func (p *forensicsPage) showSession(open bool) {
	o := p.over
	if open {
		o = p.inv
	}
	p.stack.Objects = []fyne.CanvasObject{o}
	p.stack.Refresh()
}

// open starts a backend, asks for the password, then loads the findings list.
func (p *forensicsPage) open() {
	if p.link != nil {
		p.showSession(true)
		return
	}
	p.openGate.btn.Disable()
	var link backendLink
	var err error
	p.s.background(func() { link, err = p.s.startBackend() }, func() {
		p.renderStatus()
		if err != nil {
			p.s.showError("Forensics", err)
			return
		}
		if !link.Hello().Live {
			link.Close()
			p.s.showError("Forensics", errors.New("the daemon is not running with an edit-protected password"))
			return
		}
		p.link = link
		p.sess = view.NewSession(editbackend.ForensicsClient{C: link}, false)
		p.s.authenticate(link, "Forensics", 0, p.end, func([]string) { p.firstLoad() })
	})
}

func (p *forensicsPage) firstLoad() {
	p.ended.Hide()
	p.clearFinding()
	p.showSession(true)
	p.watch(p.link)
	p.load()
}

// watch pings the idle session and shows a banner when the backend exits.
func (p *forensicsPage) watch(link backendLink) {
	if p.s.syncBackground {
		return
	}
	stop := make(chan struct{})
	p.stopPing = stop
	sess := p.sess
	go func() {
		tick := time.NewTicker(forensicsPingInterval)
		defer tick.Stop()
		for {
			select {
			case <-stop:
				return
			case <-link.Done():
				fyne.Do(func() {
					if p.link == link {
						p.onEnded("The edit-protected backend exited: the forensics session is over.")
					}
				})
				return
			case <-tick.C:
				_ = sess.Ping() // a dead session surfaces as Done
			}
		}
	}()
}

func (p *forensicsPage) onEnded(why string) {
	p.ended.Objects = []fyne.CanvasObject{endedBanner(why)}
	p.ended.Show()
	p.ended.Refresh()
}

// end closes the backend (it sends END to the daemon on EOF) and returns to the overview.
func (p *forensicsPage) end() {
	link := p.link
	p.link, p.sess = nil, nil
	if p.stopPing != nil {
		close(p.stopPing)
		p.stopPing = nil
	}
	p.clearFinding()
	p.list.Set(nil)
	if p.findings != nil {
		p.findings.reset()
	}
	p.showSession(false)
	if link != nil {
		p.s.background(link.Close, p.probe)
	}
}

// load fetches the findings the current filters select.
func (p *forensicsPage) load() {
	f, err := p.filterFromInputs()
	if err != nil {
		setWarn(p.filterNote, err.Error())
		return
	}
	setWarn(p.filterNote, "")
	sess := p.sess
	var fs []*doc.Finding
	var notes []string
	p.s.background(func() { fs, notes, err = sess.List(f) }, func() {
		if err != nil {
			p.s.showError("Forensics", err)
			return
		}
		p.list.Set(fs)
		p.findings.reset()
		p.listNote.SetText(listSummary(len(fs), "finding", notes))
	})
}

// listSummary is "<n> <what>s" and the daemon's notes (truncation).
func listSummary(n int, what string, notes []string) string {
	text := plural(n, what)
	if len(notes) > 0 {
		text += ". " + logging.SanitizeText(strings.Join(notes, " "))
	}
	return text
}

func (p *forensicsPage) applyFilter() {
	if p.sess != nil {
		p.load()
	}
}

// filterFromInputs reads the filter controls; an exe is dev:ino only, never a path.
func (p *forensicsPage) filterFromInputs() (view.Filter, error) {
	var f view.Filter
	exe, err := view.ParseInodeKey(p.exeEntry.Text)
	if err != nil {
		return f, err
	}
	f.Exe, f.Resource = exe, strings.TrimSpace(p.resEntry.Text)
	if v := p.sevSel.Selected; v != filterAny {
		f.Severity = doc.Severity(v)
	}
	if v := p.srcSel.Selected; v != filterAny {
		f.Source = doc.Source(v)
	}
	switch v := p.verdictSel.Selected; v {
	case filterAny:
	case verdictUnmarked:
		none := doc.VerdictNone
		f.Verdict = &none
	default:
		verdict := doc.Verdict(v)
		f.Verdict = &verdict
	}
	return f, nil
}

// investigation is the open session's layout: filters and findings on the left, the selected
// finding (or a pivot) on the right, the drill-down under it.
func (p *forensicsPage) investigation() fyne.CanvasObject {
	p.ended = container.NewVBox()
	p.ended.Hide()
	p.findings = newDataTable([]column{{"Severity", 72}, {"Finding", 240}, {labelVerdict, 90}, {"Score", 60},
		{labelTime, 150}}, func() int { return len(p.list.Items()) }, p.findingCell, p.selectFinding)
	p.listNote = mutedText("")
	p.sortSel = newSelect(sortLabels, func(v string) {
		p.list.SetSort(view.SortKey(slices.Index(sortLabels, v)))
		p.findings.reset()
	})
	p.sortSel.Selected = sortLabels[p.list.Sort()]
	p.sevSel = newSelect([]string{filterAny, string(doc.SeverityLow), string(doc.SeverityMedium),
		string(doc.SeverityHigh), string(doc.SeverityCritical)}, nil)
	p.srcSel = newSelect([]string{filterAny, string(doc.SourceRule), string(doc.SourceModel)}, nil)
	p.verdictSel = newSelect([]string{filterAny, verdictUnmarked, string(doc.VerdictBenign),
		string(doc.VerdictMalicious), string(doc.VerdictIgnoreExe)}, nil)
	for _, sel := range []*handSelect{p.sevSel, p.srcSel, p.verdictSel} {
		sel.Selected = filterAny
	}
	p.exeEntry, p.resEntry = widget.NewEntry(), widget.NewEntry()
	p.exeEntry.SetPlaceHolder("exe dev:ino")
	p.resEntry.SetPlaceHolder("resource")
	p.exeEntry.OnSubmitted = func(string) { p.applyFilter() }
	p.resEntry.OnSubmitted = func(string) { p.applyFilter() }
	p.filterNote = warnText()
	apply := newButton("Apply", icon("funnel"), p.applyFilter)
	exportDS := newButton("Export dataset…", icon("export"), p.exportDatasetDialog)
	endBtn := newButton("End session", icon("x"), p.end)
	filters := container.NewVBox(
		container.NewGridWithColumns(2, labeled("Sort", p.sortSel), labeled("Min. severity", p.sevSel)),
		container.NewGridWithColumns(2, labeled("Source", p.srcSel), labeled(labelVerdict, p.verdictSel)),
		container.NewGridWithColumns(2, p.exeEntry, p.resEntry),
		container.NewHBox(apply, exportDS, layout.NewSpacer(), endBtn),
		p.filterNote)
	left := container.NewBorder(container.NewVBox(sectionTitle("FINDINGS"), filters), p.listNote, nil, nil,
		p.findings)

	p.buildFinding()
	p.buildDrill()
	p.buildPivot()
	top := container.NewHSplit(newPanel(left), p.detail)
	top.SetOffset(0.34)
	split := container.NewVSplit(top, p.drillBox)
	split.SetOffset(0.75)
	return container.NewBorder(p.ended, nil, nil, nil, split)
}

func labeled(name string, o fyne.CanvasObject) fyne.CanvasObject {
	l := mutedText(name)
	l.SizeName = theme.SizeNameCaptionText
	return container.New(layout.NewCustomPaddedVBoxLayout(-6), l, o)
}

func (p *forensicsPage) findingCell(row, col int) cell {
	items := p.list.Items()
	r := view.ListRowOf(items[row])
	c := cell{}
	switch col {
	case 0:
		c.text, c.importance = r.Severity, severityImportance(items[row].Severity)
		c.bold = c.importance == widget.DangerImportance
	case 1:
		c.text = logging.SanitizeText(r.Title)
	case 2:
		c.text = r.Verdict
		if items[row].Verdict == doc.VerdictNone {
			c.importance = widget.LowImportance
		}
	case 3:
		c.text = r.Score
	default:
		c.text = r.Time
	}
	return c
}

func severityImportance(s doc.Severity) widget.Importance {
	switch s {
	case doc.SeverityHigh, doc.SeverityCritical:
		return widget.DangerImportance
	case doc.SeverityMedium:
		return widget.WarningImportance
	}
	return widget.MediumImportance
}

// selectFinding loads the full finding of list row i.
func (p *forensicsPage) selectFinding(i int) {
	items := p.list.Items()
	if i < 0 || i >= len(items) || p.sess == nil {
		return
	}
	id, sess := items[i].ID, p.sess
	var f *doc.Finding
	var err error
	p.s.background(func() { f, err = sess.Finding(id) }, func() {
		if err != nil {
			p.s.showError("Forensics", err)
			return
		}
		p.showFinding(f)
	})
}

// pivotOn loads all activity of node across the finding's dataset.
func (p *forensicsPage) pivotOn(node graph.NodeID) {
	if p.cur == nil || p.sess == nil || !view.Pivotable(node) {
		return
	}
	dataset, sess := p.cur.Dataset, p.sess
	var res *view.PivotResult
	var err error
	p.s.background(func() { res, err = sess.Pivot(dataset, node) }, func() {
		if err != nil {
			p.s.showError("Pivot", err)
			return
		}
		p.showPivot(res)
	})
}
