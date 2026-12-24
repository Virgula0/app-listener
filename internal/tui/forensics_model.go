package tui

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/charmbracelet/bubbles/cursor"
	"github.com/charmbracelet/bubbles/spinner"
	"github.com/charmbracelet/bubbles/textinput"
	tea "github.com/charmbracelet/bubbletea"

	"github.com/Virgula0/app-listener/internal/forensics/doc"
	"github.com/Virgula0/app-listener/internal/forensics/report"
	"github.com/Virgula0/app-listener/internal/forensics/store"
	"github.com/Virgula0/app-listener/internal/forensics/view"
)

// ForensicsOptions configures one `forensics analyze` view.
type ForensicsOptions struct {
	// Dataset narrows the findings list; empty lists every dataset.
	Dataset string
	// Finding opens this finding once the view starts (0: none).
	Finding int64
	// Export writes a rendered report to path; nil disables export (the served mirror).
	Export func(path string, data []byte) error
	// Rule prepares a finding's rule edits: the daemon.conf diff to review and the call that applies
	// it; nil disables it (the served mirror).
	Rule func(edits []doc.RuleEdit) (diff string, apply func() error, err error)
	// Mirror is the served copy: its keys never quit the program.
	Mirror bool
	// Banner is shown under the title (the served address and certificate fingerprint).
	Banner string
	// OnKey, when set, runs at every key: the session is in use.
	OnKey func()
}

type promptKind int

const (
	promptNone promptKind = iota
	promptFilter
	promptVerdict
	promptExport
	promptExportDataset
	promptTrainName
	// The next two take one key: y, or anything else to go back.
	promptRemoveModel
	promptQuit
)

type forensicsModel struct {
	s    *view.Session
	opts ForensicsOptions

	width, height int

	list       view.List
	filter     view.Filter
	filterText string
	listCursor int
	// groupCursor is where the groups' cursor was when one was opened.
	groupCursor int
	// pages stack over the list: a finding, then pivots / drill-downs / evidence opened from it.
	pages []*fpage

	prompt promptKind
	// exportDataset is the dataset promptExportDataset writes.
	exportDataset string
	input         textinput.Model
	status        string
	isErr         bool

	// pending counts the requests under way; loading names the last one started.
	pending int
	loading string
	since   time.Time
	spin    spinner.Model

	// job is the review or training under way, review the last one finished and not yet trained on,
	// reviewing the dataset a review was started for.
	job       *view.Job
	review    *modelReview
	reviewing string
	// training is the review promptTrainName asks for.
	training *modelReview
	// removing is the model promptRemoveModel asks about.
	removing store.ModelInfo
}

// begin runs request off the UI goroutine and shows label with a spinner until its message arrives.
func (m *forensicsModel) begin(label string, request tea.Cmd) tea.Cmd {
	m.pending++
	m.loading, m.since = label, time.Now()
	if m.pending > 1 || m.job != nil {
		return request // the spinner runs already
	}
	return tea.Batch(request, m.spin.Tick)
}

// NewForensicsModel is the analyze view over s; a read-only s (the served mirror) refuses
// verdicts and exports itself, whatever keys reach the model.
func NewForensicsModel(s *view.Session, opts ForensicsOptions) tea.Model {
	in := textinput.New()
	in.CharLimit = 512
	in.Cursor.SetMode(cursor.CursorStatic)
	return &forensicsModel{s: s, opts: opts, input: in, filter: view.Filter{Dataset: opts.Dataset},
		spin: newLoadingSpinner()}
}

// RunForensics runs m full-screen until the user quits or quit closes.
func RunForensics(m tea.Model, quit <-chan struct{}) error {
	p := tea.NewProgram(m, tea.WithAltScreen())
	defer quitWhen(p, quit)()
	_, err := p.Run()
	return err
}

// quitWhen quits p once quit closes (nil: never); stop ends the wait.
func quitWhen(p *tea.Program, quit <-chan struct{}) (stop func()) {
	done := make(chan struct{})
	go func() {
		select {
		case <-quit:
			p.Quit()
		case <-done:
		}
	}()
	return func() { close(done) }
}

func (m *forensicsModel) Init() tea.Cmd {
	cmds := []tea.Cmd{m.loadList()}
	if m.opts.Finding > 0 {
		cmds = append(cmds, m.loadFinding(m.opts.Finding))
	}
	return tea.Batch(cmds...)
}

func (m *forensicsModel) page() *fpage {
	if len(m.pages) == 0 {
		return nil
	}
	return m.pages[len(m.pages)-1]
}

func (m *forensicsModel) setStatus(text string, err error) {
	m.isErr = err != nil
	if err != nil {
		text = err.Error()
	}
	m.status = text
}

func (m *forensicsModel) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.width, m.height = msg.Width, msg.Height
	case tea.KeyMsg:
		cmd := m.handleKey(msg)
		return m, cmd
	case spinner.TickMsg:
		if m.pending == 0 && m.job == nil {
			return m, nil
		}
		var cmd tea.Cmd
		m.spin, cmd = m.spin.Update(msg)
		return m, cmd
	case fListMsg:
		m.pending--
		m.onList(msg)
	case fPageMsg:
		m.pending--
		m.onPage(msg)
	case fVerdictMsg:
		m.pending--
		m.onVerdict(msg)
	case fAppliedMsg:
		m.pending--
		m.onApplied(msg)
	case fStatusMsg:
		m.pending--
		m.setStatus(msg.text, msg.err)
	default:
		cmd := m.updateModels(msg)
		return m, cmd
	}
	return m, nil
}

func (m *forensicsModel) onList(msg fListMsg) {
	if !m.list.Take(msg.at, msg.page, msg.err) {
		return
	}
	if msg.err != nil {
		m.setStatus("", fmt.Errorf("listing findings: %w", msg.err))
		return
	}
	m.listCursor = clampIndex(m.listCursor, m.list.Len())
	text := ""
	if len(msg.page.Notes) > 0 {
		text = "note: " + strings.Join(msg.page.Notes, "; ")
	}
	if text != "" || !msg.at.Appends() { // a page loaded on the way down leaves the status alone
		m.setStatus(text, nil)
	}
}

// selected is the finding under the list's cursor, a group's newest one (nil: none).
func (m *forensicsModel) selected() *doc.Finding {
	switch {
	case m.listCursor >= m.list.Len():
		return nil
	case m.list.ShowsGroups():
		return m.list.Groups()[m.listCursor].Newest
	}
	return m.list.Items()[m.listCursor]
}

func (m *forensicsModel) onPage(msg fPageMsg) {
	if msg.err != nil {
		m.setStatus("", msg.err)
		return
	}
	m.pages = append(m.pages, msg.page)
	text := ""
	if len(msg.notes) > 0 {
		text = "note: " + strings.Join(msg.notes, "; ")
	}
	m.setStatus(text, nil)
}

func (m *forensicsModel) onVerdict(msg fVerdictMsg) {
	if msg.err != nil {
		m.setStatus("", fmt.Errorf("verdict: %w", msg.err))
		return
	}
	m.replaceFinding(msg.f)
	status := fmt.Sprintf("finding %d marked %s", msg.f.ID, verdictText(msg.f.Verdict))
	if note := view.VerdictNote(msg.f.Verdict); note != "" {
		status += ": " + note
	}
	m.setStatus(status, nil)
}

// replaceFinding shows the daemon's new answer for f wherever it is listed or open.
func (m *forensicsModel) replaceFinding(f *doc.Finding) {
	m.list.Replace(f)
	for _, p := range m.pages {
		if p.finding != nil && p.finding.ID == f.ID {
			p.finding, p.explain = f, explainItems(f)
			p.clampCursor()
		}
	}
}

func (m *forensicsModel) onApplied(msg fAppliedMsg) {
	if msg.err != nil {
		m.setStatus("", fmt.Errorf("not applied: %w", msg.err))
		return
	}
	m.pages = slices.DeleteFunc(m.pages, func(p *fpage) bool { return p.apply != nil })
	if msg.f != nil {
		m.replaceFinding(msg.f)
	}
	m.setStatus("applied: the daemon saved daemon.conf and reloaded", nil)
}

const verdictUnmarked = "unmarked"

func verdictText(v doc.Verdict) string {
	if v == doc.VerdictNone {
		return verdictUnmarked
	}
	return string(v)
}

func (m *forensicsModel) handleKey(msg tea.KeyMsg) tea.Cmd {
	if m.opts.OnKey != nil {
		m.opts.OnKey()
	}
	if m.prompt != promptNone {
		return m.promptKey(msg)
	}
	switch msg.String() {
	case quitKey, "q":
		return m.quit()
	case "c":
		m.stopJob()
		return nil
	case "esc", "backspace":
		if len(m.pages) > 0 {
			m.pages = m.pages[:len(m.pages)-1]
			m.setStatus("", nil)
			return nil
		}
		return m.closeGroup()
	}
	if delta, ok := m.navDelta(msg); ok {
		return m.move(delta)
	}
	if p := m.page(); p.onModels() {
		return m.modelKey(p, msg.String())
	} else if p != nil {
		return m.pageKey(p, msg.String())
	}
	return m.listKey(msg.String())
}

// quit asks first while a job runs: it ends with the program.
func (m *forensicsModel) quit() tea.Cmd {
	switch {
	case m.opts.Mirror:
		return nil
	case m.job != nil:
		m.openPrompt(promptQuit, sanitizeTerminalText(m.job.Label+" stops if you quit: [y]es, any other key stays"), "")
		return nil
	}
	return tea.Quit
}

// navDelta is how far an arrow, page or j/k key moves the cursor.
func (m *forensicsModel) navDelta(msg tea.KeyMsg) (int, bool) {
	switch msg.Type {
	case tea.KeyUp:
		return -1, true
	case tea.KeyDown:
		return 1, true
	case tea.KeyPgUp:
		return -m.bodyHeight(), true
	case tea.KeyPgDown:
		return m.bodyHeight(), true
	case tea.KeyRunes:
		switch string(msg.Runes) {
		case "k":
			return -1, true
		case "j":
			return 1, true
		}
	}
	return 0, false
}

func (m *forensicsModel) listKey(k string) tea.Cmd {
	switch k {
	case keyEnter:
		return m.openRow()
	case "s":
		return m.switchSort()
	case "g":
		m.list.SetGrouped(!m.list.Grouped())
		m.listCursor = 0
		return m.loadList()
	case "/":
		m.openPrompt(promptFilter, "filter: ", m.filterText)
	case "r":
		return m.loadList()
	case "e":
		m.startDatasetExport()
	case "m":
		return m.loadModels(true)
	}
	return nil
}

// openRow opens the selected finding, or the selected group's findings when it has several.
func (m *forensicsModel) openRow() tea.Cmd {
	f := m.selected()
	if f == nil {
		return nil
	}
	if m.list.ShowsGroups() && len(m.list.Groups()[m.listCursor].IDs) > 1 {
		m.list.OpenGroup(m.listCursor)
		m.groupCursor, m.listCursor = m.listCursor, 0
		return m.loadList()
	}
	return m.loadFinding(f.ID)
}

func (m *forensicsModel) closeGroup() tea.Cmd {
	if !m.list.CloseGroup() {
		return nil
	}
	m.listCursor = m.groupCursor
	return m.loadList()
}

func (m *forensicsModel) switchSort() tea.Cmd {
	if m.list.ShowsGroups() {
		m.setStatus("groups are listed most severe first, then largest", nil)
		return nil
	}
	next := view.SortScore
	if m.list.Sort() == view.SortScore {
		next = view.SortTime
	}
	m.list.SetSort(next)
	m.listCursor = 0
	return m.loadList()
}

// startDatasetExport prompts for the dataset of --dataset, else of the selected finding.
func (m *forensicsModel) startDatasetExport() {
	ds := m.filter.Dataset
	if f := m.selected(); ds == "" && f != nil {
		ds = f.Dataset
	}
	if ds == "" {
		m.setStatus("", errors.New("no dataset to export: select a finding or pass --dataset"))
		return
	}
	m.exportDataset = ds
	m.openPrompt(promptExportDataset, "export dataset "+ds+": FORMAT FILE (html, csv, json, yaml): ", "")
}

func (m *forensicsModel) pageKey(p *fpage, k string) tea.Cmd {
	switch k {
	case "tab":
		p.pane = (p.pane + 1) % len(p.panes)
	case "shift+tab":
		p.pane = (p.pane + len(p.panes) - 1) % len(p.panes)
	case keyEnter:
		return m.activate(p)
	case " ":
		if row, ok := p.treeRow(); ok && row.Kind == view.RowProc {
			p.tree.Toggle(row.Node)
			p.clampCursor()
		}
	case "+":
		if p.tree != nil {
			p.tree.ExpandAll()
		}
	case "-":
		if p.tree != nil {
			p.tree.CollapseAll()
			p.clampCursor()
		}
	case "p":
		return m.pivotSelected(p)
	}
	return m.findingKey(p, k)
}

// findingKey acts on the finding the page belongs to.
func (m *forensicsModel) findingKey(p *fpage, k string) tea.Cmd {
	switch k {
	case "v":
		return m.startFindingAction(p, promptVerdict)
	case "e":
		return m.startFindingAction(p, promptExport)
	case "a":
		return m.reviewRule(p)
	case "y":
		return m.applyRule(p)
	}
	return nil
}

// activate is Enter: a process row toggles, an edge row drills down, an explain line shows its
// evidence.
func (m *forensicsModel) activate(p *fpage) tea.Cmd {
	switch p.panes[p.pane] {
	case paneTree:
		row, ok := p.treeRow()
		switch {
		case !ok:
		case row.Kind == view.RowProc:
			p.tree.Toggle(row.Node)
			p.clampCursor()
		case row.Edge != nil:
			return m.drill(p.dataset, row)
		}
	case paneExplain:
		if line, ok := p.explainLine(); ok && len(line.Evidence) > 0 {
			return m.evidence(p, line)
		}
	}
	return nil
}

func (m *forensicsModel) pivotSelected(p *fpage) tea.Cmd {
	row, ok := p.treeRow()
	if !ok {
		m.setStatus("", errors.New("select a row of the lineage tree to pivot on"))
		return nil
	}
	if !view.Pivotable(row.Node) {
		m.setStatus("", fmt.Errorf("%s can't be pivoted on", row.Node))
		return nil
	}
	return m.pivot(p.dataset, row)
}

// startFindingAction opens the verdict or export prompt on the finding this page belongs to.
func (m *forensicsModel) startFindingAction(p *fpage, kind promptKind) tea.Cmd {
	if m.findingOf(p) == nil {
		m.setStatus("", errors.New("no finding on this page"))
		return nil
	}
	if kind == promptVerdict {
		m.openPrompt(promptVerdict, "verdict: [b]enign [m]alicious [i]gnore-exe [u]nmark, esc cancels", "")
		return nil
	}
	m.openPrompt(promptExport, "export FORMAT FILE (html, csv, json, yaml): ", "")
	return nil
}

// findingOf is the finding the page shows or was opened from.
func (m *forensicsModel) findingOf(p *fpage) *doc.Finding {
	i := slices.Index(m.pages, p)
	for ; i >= 0; i-- {
		if f := m.pages[i].finding; f != nil {
			return f
		}
	}
	return nil
}

func (m *forensicsModel) openPrompt(kind promptKind, label, value string) {
	m.prompt = kind
	m.input.Prompt = label
	m.input.SetValue(value)
	m.input.CursorEnd()
	m.input.Focus()
}

func (m *forensicsModel) closePrompt() {
	m.prompt = promptNone
	m.input.Blur()
}

func (m *forensicsModel) promptKey(msg tea.KeyMsg) tea.Cmd {
	if m.prompt == promptRemoveModel || m.prompt == promptQuit {
		return m.confirmKey(msg.String())
	}
	if msg.Type == tea.KeyEsc || msg.Type == tea.KeyCtrlC {
		m.closePrompt()
		return nil
	}
	if m.prompt == promptVerdict {
		return m.verdictKey(msg.String())
	}
	if msg.Type != tea.KeyEnter {
		// The cursor is static: its blink command is not needed.
		m.input, _ = m.input.Update(msg)
		return nil
	}
	kind, value := m.prompt, strings.TrimSpace(m.input.Value())
	m.closePrompt()
	switch kind {
	case promptFilter:
		return m.applyFilter(value)
	case promptTrainName:
		return m.train(value)
	}
	return m.export(kind, value)
}

func (m *forensicsModel) confirmKey(k string) tea.Cmd {
	kind := m.prompt
	m.closePrompt()
	switch {
	case kind == promptQuit && (k == "y" || k == quitKey):
		return tea.Quit
	case kind == promptRemoveModel && k == "y":
		return m.removeModel(m.removing)
	}
	return nil
}

func (m *forensicsModel) verdictKey(k string) tea.Cmd {
	v, ok := map[string]doc.Verdict{"b": doc.VerdictBenign, "m": doc.VerdictMalicious,
		"i": doc.VerdictIgnoreExe, "u": doc.VerdictNone}[k]
	if !ok {
		return nil
	}
	m.closePrompt()
	f := m.findingOf(m.page())
	if f == nil {
		return nil
	}
	return m.setVerdict(f.ID, v)
}

func (m *forensicsModel) applyFilter(text string) tea.Cmd {
	f, err := parseFindingsFilter(text)
	if err != nil {
		m.setStatus("", err)
		return nil
	}
	f.Dataset = m.opts.Dataset
	m.filter, m.filterText, m.listCursor, m.groupCursor = f, text, 0, 0
	m.list.CloseGroup()
	return m.loadList()
}

func (m *forensicsModel) export(kind promptKind, value string) tea.Cmd {
	if m.opts.Export == nil {
		m.setStatus("", view.ErrReadOnly)
		return nil
	}
	format, path, ok := strings.Cut(value, " ")
	path = strings.TrimSpace(path)
	if !ok || path == "" {
		m.setStatus("", errors.New("export needs a format and a file, e.g. html finding.html"))
		return nil
	}
	fm, err := report.ParseFormat(format)
	if err != nil {
		m.setStatus("", err)
		return nil
	}
	if kind == promptExportDataset {
		return m.exportDatasetCmd(m.exportDataset, string(fm), path)
	}
	f := m.findingOf(m.page())
	if f == nil {
		return nil
	}
	return m.exportFinding(f.ID, string(fm), path)
}

func (m *forensicsModel) move(delta int) tea.Cmd {
	p := m.page()
	if p == nil {
		m.listCursor = clampIndex(m.listCursor+delta, m.list.Len())
		return m.loadMore()
	}
	n := len(p.lines())
	p.cursor[p.panes[p.pane]] = clampIndex(p.cursor[p.panes[p.pane]]+delta, n)
	return nil
}

func clampIndex(i, n int) int {
	return max(0, min(i, n-1))
}
