//go:build gui

package gui

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/layout"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"

	"github.com/Virgula0/app-listener/internal/editbackend"
	"github.com/Virgula0/app-listener/internal/forensics"
	"github.com/Virgula0/app-listener/internal/forensics/doc"
	"github.com/Virgula0/app-listener/internal/forensics/graph"
	"github.com/Virgula0/app-listener/internal/forensics/view"
	"github.com/Virgula0/app-listener/internal/forensics/wire"
	"github.com/Virgula0/app-listener/internal/logging"
)

const (
	// forensicsPingInterval keeps a silent session inside the daemon's 5-minute per-frame deadline.
	forensicsPingInterval = time.Minute
	// forensicsIdleCheck is how often the session's idle limit is checked.
	forensicsIdleCheck = 5 * time.Second
	// forensicsIdleWarning is how long before it closes an idle session says so: scrolling a table
	// is not seen as use, so whoever is reading must be able to keep it open.
	forensicsIdleWarning = time.Minute
)

// verdictCol is the findings table's verdict column.
const verdictCol = 2

const verdictUnmarked = "unmarked"

const forensicsJobWarning = "A model review or training is running: leaving stops it."

// The filters' choices, in display order; the first one doesn't filter.
var (
	severityLabels = []string{"All severities", "Medium or higher", "High or higher", "Critical"}
	severityValues = []doc.Severity{"", doc.SeverityMedium, doc.SeverityHigh, doc.SeverityCritical}
	sourceLabels   = []string{"All sources", "Rules", "Models"}
	sourceValues   = []doc.Source{"", doc.SourceRule, doc.SourceModel}
	verdictLabels  = []string{labelAllVerdicts, "Unmarked", "Benign", "Malicious", "Ignored exe"}
	verdictValues  = []doc.Verdict{"", doc.VerdictNone, doc.VerdictBenign, doc.VerdictMalicious, doc.VerdictIgnoreExe}
)

const labelAllDatasets = "All datasets"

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
	// idle is the open session's, on now's clock; idleBar warns before it runs out.
	now     func() time.Time
	idle    *view.Idle
	idleBar *fyne.Container

	// screen holds what the open session shows: the list, a finding or a pivot, one at a time.
	screen *fyne.Container
	// session is the screen under the ended banner and the job strip.
	session *fyne.Container

	list view.List
	// filter is what the list was loaded with: its next pages keep it, whatever the controls say since.
	filter view.Filter
	// tabs are the session's Findings and Models lists; listRoot is their root.
	tabs     *tabBar
	models   *modelsView
	listRoot fyne.CanvasObject
	listPane *loadingPane
	findings *dataTable
	listNote *widget.Label
	// datasets are those seen in the listed findings; labels are their options.
	datasets   []string
	datasetSel *handSelect
	sortSel    *handSelect
	groupBtn   *handButton
	// listBox holds the filters over the list. groupBar names the opened group, above its findings.
	listBox    *fyne.Container
	groupBar   *fyne.Container
	groupTitle *widget.Label
	sevSel     *handSelect
	srcSel     *handSelect
	verdictSel *handSelect
	exeEntry   *widget.Entry
	resEntry   *widget.Entry
	filterNote *widget.Label

	findingView
	pivotView
}

func newForensicsPage(s *shell) *forensicsPage { return &forensicsPage{s: s, now: time.Now} }

func (p *forensicsPage) view() fyne.CanvasObject {
	p.statusT = newStatusTile("magnifying-glass", "Findings")
	open := newButton("Open findings", icon("caret-right"), p.open)
	open.IconPlacement = widget.ButtonIconTrailingText
	open.Importance = widget.HighImportance
	p.openGate.btn, p.openGate.note = open, warnText()
	p.openGate.box = container.NewVBox(
		mutedText("Browse the daemon's findings, follow each one's graph and timeline down to the recorded "+
			"events, pivot on any executable, file or endpoint, mark a verdict, export a report, and train or "+
			"load a model. Collect a dataset first with sudo app-listener forensics dataset start NAME."),
		p.openGate.note, container.NewHBox(open))
	p.over = newFadeVScroll(container.New(layout.NewCustomPaddedLayout(0, 0, 0, 14), newGapVBox(
		p.statusT.card,
		container.NewVBox(sectionTitle("INVESTIGATE"), newPanel(p.openGate.box)),
		container.NewVBox(sectionTitle("HOW IT WORKS"), newPanel(mutedText(
			"Forensics data names protected paths, so the daemon shows it only after the edit-protected "+
				"password. This window runs the installed headless binary (edit-protected --backend), which "+
				"authenticates and relays each request; the window only shows the answers. Findings are "+
				"detection only: a rule one suggests changes nothing until you review and save it."))),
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
		p.idle = view.NewIdle(p.now)
		p.sess = view.NewSession(usedClient{editbackend.ForensicsClient{C: link}, p.idle}, false).WithJobs(
			func(ctx context.Context, req *wire.Request, onProgress func(forensics.Progress)) (*wire.Response, error) {
				return editbackend.RunForensicsJob(ctx, link, req, onProgress)
			})
		p.s.authenticate(link, "Forensics", 0, p.end, func([]string) { p.firstLoad() })
	})
}

// usedClient counts each request as use of the session; pings go around it.
type usedClient struct {
	view.Client
	idle *view.Idle
}

func (c usedClient) Do(req *wire.Request) (*wire.Response, error) {
	c.idle.Touch()
	return c.Client.Do(req)
}

func (p *forensicsPage) firstLoad() {
	p.ended.Hide()
	p.used()
	p.showList()
	p.showSession(true)
	p.watch(p.link)
	p.load()
}

// used notes that the user did something that sends no request.
func (p *forensicsPage) used() {
	if p.idle != nil {
		p.idle.Touch()
	}
	p.warnIdle(false)
}

// warnIdle shows or hides the idle warning, laying the session out again around it.
func (p *forensicsPage) warnIdle(on bool) {
	if p.idleBar == nil || p.idleBar.Visible() == on {
		return
	}
	showIf(p.idleBar, on)
	p.session.Refresh()
}

// checkIdle warns before an unused session's idle limit and ends it there, with the password its
// backend keeps. A running job is use.
func (p *forensicsPage) checkIdle() {
	if p.link == nil || p.idle == nil {
		return
	}
	if p.jobRunning() {
		p.idle.Touch()
	}
	switch left := p.idle.Left(); {
	case left <= 0:
		p.end()
		showInformation("Forensics session closed", fmt.Sprintf("Nobody used it for %d minutes. Open the "+
			"findings again to go on: the password is asked again.", int(view.IdleLimit.Minutes())), p.s.win)
	case left <= forensicsIdleWarning:
		p.warnIdle(true)
	default:
		p.warnIdle(false)
	}
}

// watch pings the open session, checks its idle limit and shows a banner when the backend exits.
func (p *forensicsPage) watch(link backendLink) {
	if p.s.syncBackground {
		return
	}
	stop := make(chan struct{})
	p.stopPing = stop
	pings := view.NewSession(editbackend.ForensicsClient{C: link}, true)
	go func() {
		tick := time.NewTicker(forensicsPingInterval)
		defer tick.Stop()
		check := time.NewTicker(forensicsIdleCheck)
		defer check.Stop()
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
			case <-check.C:
				fyne.Do(func() {
					if p.link == link {
						p.checkIdle()
					}
				})
			case <-tick.C:
				_ = pings.Ping() // a dead session surfaces as Done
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
	if p.jobRunning() {
		p.sess.Job().Cancel()
	}
	p.link, p.sess, p.idle = nil, nil, nil
	p.warnIdle(false)
	if p.stopPing != nil {
		close(p.stopPing)
		p.stopPing = nil
	}
	p.cur, p.datasets = nil, nil
	p.list.Reset()
	p.renderList()
	p.models.reset()
	p.tabs.SelectIndex(0)
	p.showList()
	p.showSession(false)
	if link != nil {
		p.s.background(link.Close, p.probe)
	}
}

func (p *forensicsPage) jobRunning() bool { return p.sess != nil && p.sess.Job() != nil }

// askEnd ends the session, asking first while a review or training runs: it ends with it.
func (p *forensicsPage) askEnd() {
	if !p.jobRunning() {
		p.end()
		return
	}
	showConfirm("End the session?", forensicsJobWarning, func(ok bool) {
		if ok {
			p.end()
		}
	}, p.s.win)
}

// load fetches the findings the current filters select, from the top.
func (p *forensicsPage) load() {
	f, err := p.filterFromInputs()
	if err != nil {
		setWarn(p.filterNote, err.Error())
		return
	}
	setWarn(p.filterNote, "")
	p.filter = f
	sess, at := p.sess, p.list.First()
	var page *view.Page
	p.run(p.listPane, "loading findings", func() { page, err = sess.List(f, at) }, func() {
		if !p.list.Take(at, page, err) {
			return
		}
		if err != nil {
			p.s.showError("Forensics", err)
			return
		}
		p.renderList()
		p.findings.ScrollToTop()
		p.noteList(page.Notes)
	})
}

// loadMore fetches the next page once row is near the last loaded one. The list stays usable
// meanwhile: no spinner over it.
func (p *forensicsPage) loadMore(row int) {
	if p.sess == nil {
		return
	}
	at, ok := p.list.Next(row)
	if !ok {
		return
	}
	sess, f := p.sess, p.filter
	var page *view.Page
	var err error
	p.s.background(func() { page, err = sess.List(f, at) }, func() {
		if p.sess != sess || !p.list.Take(at, page, err) {
			return
		}
		if err != nil {
			p.s.showError("Forensics", err)
			return
		}
		p.findings.Refresh()
		p.noteList(page.Notes)
		if p.cur != nil {
			p.renderHeader() // Next may have a finding to go to now
		}
	})
}

// renderList redraws the list and its controls after its rows were replaced.
func (p *forensicsPage) renderList() {
	p.findings.reset()
	p.renderDatasets()
	p.noteList(nil)
	p.groupBtn.SetText(map[bool]string{false: "Group repeats", true: "Ungroup"}[p.list.Grouped()])
	if p.list.ShowsGroups() {
		p.sortSel.Disable() // the groups have their own order
	} else {
		p.sortSel.Enable()
	}
	p.findings.setWidth(verdictCol, map[bool]float32{false: 88, true: 116}[p.list.ShowsGroups()]) // "120 unmarked"
	if g := p.list.Group(); g != nil {
		p.groupTitle.SetText("Findings like: " + logging.SanitizeText(view.FindingTitle(g.Newest)))
		p.groupBar.Show()
	} else {
		p.groupBar.Hide()
	}
	p.listBox.Refresh() // a child shown or hidden does not lay its parent out again
}

func (p *forensicsPage) noteList(notes []string) {
	text := p.list.Summary()
	if len(notes) > 0 {
		text += ". " + logging.SanitizeText(strings.Join(notes, " "))
	}
	p.listNote.SetText(text)
}

func (p *forensicsPage) toggleGroups() {
	if p.sess == nil {
		return
	}
	p.list.SetGrouped(!p.list.Grouped())
	p.renderList()
	p.load()
}

func (p *forensicsPage) closeGroup() {
	if p.sess != nil && p.list.CloseGroup() {
		p.renderList()
		p.load()
	}
}

// run does work off the UI goroutine under pane's spinner, then done; the answer is dropped when a
// newer request took the pane or the session ended meanwhile.
func (p *forensicsPage) run(pane *loadingPane, label string, work, done func()) {
	n, sess := pane.begin(label), p.sess
	p.s.background(work, func() {
		if pane.end(n) && p.sess == sess {
			done()
		}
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
		p.list.CloseGroup()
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
	f.Exe, f.Resource, f.Dataset = exe, strings.TrimSpace(p.resEntry.Text), p.dataset()
	f.Severity = severityValues[p.sevSel.SelectedIndex()]
	f.Source = sourceValues[p.srcSel.SelectedIndex()]
	if i := p.verdictSel.SelectedIndex(); i > 0 {
		f.Verdict = &verdictValues[i]
	}
	return f, nil
}

// dataset is the one filtered on, "" for all.
func (p *forensicsPage) dataset() string {
	if i := p.datasetSel.SelectedIndex(); i > 0 {
		return p.datasets[i-1]
	}
	return ""
}

// renderDatasets offers the selected findings' datasets, and keeps those seen under an earlier filter.
func (p *forensicsPage) renderDatasets() {
	cur := p.dataset()
	for _, d := range p.list.Datasets() {
		if !slices.Contains(p.datasets, d) {
			p.datasets = append(p.datasets, d)
		}
	}
	p.datasetSel.Options = []string{labelAllDatasets}
	for _, d := range p.datasets {
		p.datasetSel.Options = append(p.datasetSel.Options, "Dataset "+logging.SanitizeText(d))
	}
	// Assigned, not SetSelected: the callback would load again.
	p.datasetSel.Selected = p.datasetSel.Options[1+slices.Index(p.datasets, cur)]
	p.datasetSel.Refresh()
}

// investigation is the open session: one screen at a time, the full width of the page.
func (p *forensicsPage) investigation() fyne.CanvasObject {
	p.ended = container.NewVBox()
	p.ended.Hide()
	p.idleBar = container.NewVBox(newPanel(hfill(boldLabel("This session closes in less than a minute: it is not being used."),
		newTextButton("Keep it open", p.used))))
	p.idleBar.Hide()
	findings := p.buildList()
	p.models = newModelsView(p)
	p.tabs = newTabBar(tabItem{"Findings", "magnifying-glass", findings}, tabItem{titleModels, "cpu", p.models.root})
	p.tabs.trail(newButton("Export dataset", icon("export"), p.exportDatasetDialog), newButton("End session", icon("x"), p.askEnd))
	p.tabs.onSelect = func(i int) {
		p.used()
		if i == 1 {
			p.models.refresh()
		}
	}
	p.listRoot = p.tabs.root
	p.buildFinding()
	p.buildPivot()
	p.screen = container.NewStack(p.listRoot)
	p.session = container.NewBorder(container.NewVBox(p.ended, p.idleBar, p.models.strip), nil, nil, nil, p.screen)
	return p.session
}

func (p *forensicsPage) showScreen(o fyne.CanvasObject) {
	p.used()
	p.screen.Objects = []fyne.CanvasObject{o}
	p.screen.Refresh()
}

func (p *forensicsPage) showList() {
	p.findingPane.cancel()
	p.showScreen(p.listRoot)
}

func (p *forensicsPage) buildList() fyne.CanvasObject {
	p.findings = newDataTable([]column{{"Severity", 76}, {"Finding", 0}, {labelVerdict, 88}, {"Score", 60},
		{labelTime, 124}}, p.list.Len, p.findingCell, p.openRow)
	if !p.s.syncBackground { // else the answer would redraw the table while it draws
		p.findings.onShow = p.loadMore
	}
	p.listNote = mutedText("")
	p.sortSel = newSelect(sortLabels, func(v string) {
		p.list.SetSort(view.SortKey(slices.Index(sortLabels, v)))
		if p.sess != nil {
			p.load()
		}
	})
	p.sortSel.Selected = sortLabels[p.list.Sort()]
	filter := func(labels []string) *handSelect {
		sel := newSelect(labels, nil)
		sel.Selected = labels[0]
		sel.OnChanged = func(string) { p.applyFilter() }
		return sel
	}
	p.datasetSel = filter([]string{labelAllDatasets})
	p.sevSel, p.srcSel, p.verdictSel = filter(severityLabels), filter(sourceLabels), filter(verdictLabels)
	p.exeEntry, p.resEntry = widget.NewEntry(), widget.NewEntry()
	p.exeEntry.SetPlaceHolder("Executable dev:ino, then Enter")
	p.resEntry.SetPlaceHolder("Resource, then Enter")
	p.exeEntry.OnSubmitted = func(string) { p.applyFilter() }
	p.resEntry.OnSubmitted = func(string) { p.applyFilter() }
	p.filterNote = warnText()
	more := newAdaptiveGrid(2, p.exeEntry, p.resEntry)
	more.Hide()
	var moreBtn *handButton
	moreBtn = newButton("More filters", icon("funnel"), func() {
		if more.Visible() {
			more.Hide()
			moreBtn.SetText("More filters")
			return
		}
		more.Show()
		moreBtn.SetText("Fewer filters")
	})
	p.groupBtn = newTextButton("Group repeats", p.toggleGroups)
	p.groupTitle = mutedText("")
	p.groupBar = container.NewBorder(nil, nil, newTextButton("< All groups", p.closeGroup), nil, p.groupTitle)
	p.groupBar.Hide()
	head := container.NewVBox(
		newWrapRow(p.datasetSel, p.sevSel, p.srcSel, p.verdictSel, p.sortSel, p.groupBtn, moreBtn),
		more, p.filterNote, p.groupBar)
	p.listPane = newLoadingPane(p.findings)
	p.listBox = container.NewBorder(head, p.listNote, nil, nil, p.listPane.root)
	return p.listBox
}

func (p *forensicsPage) findingCell(row, col int) cell {
	var r view.ListRow
	var unmarked bool
	if p.list.ShowsGroups() {
		g := &p.list.Groups()[row]
		r, unmarked = view.GroupRowOf(g), g.Unmarked == len(g.IDs)
	} else {
		f := p.list.Items()[row]
		r, unmarked = view.ListRowOf(f), f.Verdict == doc.VerdictNone
	}
	c := cell{}
	switch col {
	case 0:
		c.text, c.importance = r.Severity, severityImportance(doc.Severity(r.Severity))
		c.bold = c.importance == widget.DangerImportance
	case 1:
		c.text = logging.SanitizeText(r.Title)
	case verdictCol:
		c.text = r.Verdict
		if unmarked {
			c.importance = widget.LowImportance
		}
	case 3:
		c.text = r.Score
	default:
		c.text = strings.TrimPrefix(r.Time, strconv.Itoa(time.Now().Year())+"-") // another year's stays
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

// openRow opens list row i: a finding, or a group's findings when it has several.
func (p *forensicsPage) openRow(i int) {
	if !p.list.ShowsGroups() {
		p.selectFinding(i)
		return
	}
	gs := p.list.Groups()
	if i < 0 || i >= len(gs) || p.sess == nil {
		return
	}
	if len(gs[i].IDs) == 1 {
		p.openFinding(gs[i].Newest.ID)
		return
	}
	p.list.OpenGroup(i)
	p.renderList()
	p.load()
}

// selectFinding opens the loaded finding i.
func (p *forensicsPage) selectFinding(i int) {
	items := p.list.Items()
	if i < 0 || i >= len(items) || p.sess == nil {
		return
	}
	p.findings.selected = i
	p.findings.Refresh()
	p.loadMore(i)
	p.openFinding(items[i].ID)
}

// openFinding loads the full finding and shows it.
func (p *forensicsPage) openFinding(id int64) {
	sess, pane := p.sess, p.listPane
	if p.screen.Objects[0] == p.findingRoot {
		pane = p.findingPane
	}
	var f *doc.Finding
	var err error
	p.run(pane, "opening finding "+strconv.FormatInt(id, 10), func() { f, err = sess.Finding(id) }, func() {
		if err != nil {
			p.s.showError("Forensics", err)
			return
		}
		p.showFinding(f)
	})
}

// pivotView is every record of one graph item across the dataset, a page of its own.
type pivotView struct {
	pivotRoot  fyne.CanvasObject
	pivot      *activityView
	pivotTitle *widget.Label
	pivotNote  *widget.Label
}

func (p *forensicsPage) buildPivot() {
	p.pivotTitle = widget.NewLabelWithStyle("", fyne.TextAlignLeading, fyne.TextStyle{Bold: true})
	p.pivotTitle.Wrapping = fyne.TextWrapWord
	p.pivotNote = mutedText("")
	p.pivot = newActivityView(p)
	back := newTextButton("< Back to the finding", func() { p.showScreen(p.findingRoot) })
	p.pivotRoot = container.NewBorder(container.New(layout.NewCustomPaddedVBoxLayout(-4), newWrapRow(back), p.pivotTitle, p.pivotNote),
		nil, nil, nil, p.pivot.root)
}

// pivotOn loads all activity of node across dataset.
func (p *forensicsPage) pivotOn(dataset string, node graph.NodeID) {
	if p.sess == nil || !view.Pivotable(node) {
		return
	}
	pane := p.activity.insp.pane
	if p.screen.Objects[0] == p.pivotRoot {
		pane = p.pivot.insp.pane
	}
	sess := p.sess
	var res *view.PivotResult
	var err error
	p.run(pane, "collecting its activity", func() { res, err = sess.Pivot(dataset, node) }, func() {
		if err != nil {
			p.s.showError("Pivot", err)
			return
		}
		label := string(res.Node)
		if res.Graph != nil && res.Graph.Nodes[res.Node] != nil && res.Graph.Nodes[res.Node].Label != "" {
			label = res.Graph.Nodes[res.Node].Label
		}
		p.pivotTitle.SetText("All activity of " + logging.SanitizeText(label))
		p.pivotNote.SetText(listSummary(len(res.Records), "event", res.Notes) + " in dataset " + logging.SanitizeText(dataset))
		p.pivot.set(dataset, res.Graph, forensics.ProcKey{}, nil, res.Records)
		p.showScreen(p.pivotRoot)
	})
}
