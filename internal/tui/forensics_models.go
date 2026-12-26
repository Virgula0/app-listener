package tui

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/Virgula0/app-listener/internal/forensics/store"
	"github.com/Virgula0/app-listener/internal/forensics/view"
	"github.com/Virgula0/app-listener/internal/forensics/wire"
)

type (
	fModelsMsg struct {
		rows []wire.ModelRow
		// open shows the models page when it isn't in the stack.
		open bool
		err  error
	}
	fDatasetsMsg struct {
		choices []view.DatasetChoice
		err     error
	}
	// fModelOpMsg ends a load, unload or removal: the list is read again.
	fModelOpMsg struct {
		text string
		err  error
	}
	fJobMsg struct{ job *view.Job }
)

// modelReview is a finished review: the training learns from the same snapshot, without the episodes
// ticked in out.
type modelReview struct {
	name  string
	snap  wire.Snapshot
	notes []string
	rare  []view.RareRow
	out   map[string]bool
	// attacks indexes view.AttackChoices.
	attacks int
}

// lines are the review as display text; episode is each line's index into rare, -1 for the head.
func (r *modelReview) lines() (text []string, episode []int) {
	add := func(ep int, s string) { text, episode = append(text, sanitizeTerminalText(s)), append(episode, ep) }
	add(-1, view.SnapshotLine(&r.snap))
	for _, n := range r.notes {
		add(-1, "note: "+n)
	}
	add(-1, fmt.Sprintf("Tick what must not count as normal (space). %d left out.", len(r.excluded())))
	add(-1, "Attacks to learn from (a changes it): "+view.AttackChoices[r.attacks].Label)
	for i := range r.rare {
		e := &r.rare[i]
		box := "[ ]"
		if r.out[e.Episode] {
			box = "[x]"
		}
		add(i, fmt.Sprintf("%s %s  %s  %s", box, e.Score, e.Time, e.Lineage))
		add(i, "      "+e.Episode)
		for _, why := range e.Reasons {
			add(i, "      - "+why)
		}
	}
	return text, episode
}

func (r *modelReview) excluded() []string {
	var ids []string
	for i := range r.rare {
		if id := r.rare[i].Episode; r.out[id] {
			ids = append(ids, id)
		}
	}
	return ids
}

func modelsPage(rows []wire.ModelRow) *fpage {
	return &fpage{title: "models", models: rows, panes: []paneKind{paneModels}, cursor: map[paneKind]int{}}
}

func modelTextPage(title, hash string, lines []string) *fpage {
	return &fpage{title: title, modelHash: hash, text: lines, panes: []paneKind{paneModelText}, cursor: map[paneKind]int{}}
}

func trainedPage(resp *wire.Response) *fpage {
	lines := view.ModelDetails(resp.Model)
	for _, n := range resp.Notes {
		lines = append(lines, "note: "+n)
	}
	if len(resp.Rare) > 0 {
		lines = append(lines, "", "Rarest episodes it learned as normal:")
	}
	for i := range resp.Rare {
		r := view.RareRowOf(&resp.Rare[i])
		lines = append(lines, r.Score+"  "+r.Time+"  "+r.Lineage)
		for _, why := range r.Reasons {
			lines = append(lines, "    - "+why)
		}
	}
	return modelTextPage("trained model "+resp.Model.Name, resp.Model.Hash, lines)
}

func modelLine(m *wire.ModelRow) string {
	r := view.ModelRowOf(m)
	s := fmt.Sprintf("%-20s %s  %-14s dataset %s  trained %s  threshold %s", r.Name, r.Hash, r.Status, r.Dataset, r.Trained,
		r.Threshold)
	if m.Loaded {
		s += fmt.Sprintf("  %s findings in %d days, %s expected", r.Findings, wire.AlertDays, r.Expected)
	}
	if r.Detail != "" {
		s += "  (" + r.Detail + ")"
	}
	return sanitizeTerminalText(s)
}

// modelLines is a models pane's display text.
func (p *fpage) modelLines() []string {
	var out []string
	switch p.panes[p.pane] {
	case paneModels:
		for i := range p.models {
			out = append(out, modelLine(&p.models[i]))
		}
	case paneDatasets:
		for i := range p.choices {
			c := &p.choices[i]
			s := c.Label + "  " + c.Baseline + " of baseline"
			switch {
			case c.Problem != "":
				s += "  (" + c.Problem + ")"
			case p.review != nil && p.review.snap.Hash == c.Hash:
				s += "  (reviewed)"
			}
			out = append(out, sanitizeTerminalText(s))
		}
	case paneReview:
		out, _ = p.review.lines()
	case paneModelText:
		for _, l := range p.text {
			out = append(out, sanitizeTerminalText(l))
		}
	}
	return out
}

func (p *fpage) onModels() bool { return p != nil && p.panes[0] >= paneModels }

func (m *forensicsModel) updateModels(msg tea.Msg) tea.Cmd {
	switch msg := msg.(type) {
	case fModelsMsg:
		m.pending--
		m.onModels(msg)
	case fDatasetsMsg:
		m.pending--
		m.onDatasets(msg)
	case fModelOpMsg:
		m.pending--
		m.setStatus(msg.text, msg.err)
		return m.loadModels(false)
	case fJobMsg:
		return m.onJob(msg.job)
	}
	return nil
}

func (m *forensicsModel) loadModels(open bool) tea.Cmd {
	s := m.s
	return m.begin("loading models", func() tea.Msg {
		rows, err := s.Models()
		return fModelsMsg{rows: rows, open: open, err: err}
	})
}

func (m *forensicsModel) onModels(msg fModelsMsg) {
	if msg.err != nil {
		m.setStatus("", fmt.Errorf("listing models: %w", msg.err))
		return
	}
	i := m.modelsPageAt()
	switch {
	case i >= 0:
		m.pages[i].models = msg.rows
		m.pages[i].clampCursor()
	case msg.open:
		m.pages = append(m.pages, modelsPage(msg.rows))
		m.setStatus(fmt.Sprintf("%d models", len(msg.rows)), nil)
	}
}

// modelsPageAt is the models list's place in the stack, -1 when it isn't open.
func (m *forensicsModel) modelsPageAt() int {
	return slices.IndexFunc(m.pages, func(p *fpage) bool { return p.panes[0] == paneModels })
}

func (m *forensicsModel) modelKey(p *fpage, k string) tea.Cmd {
	switch p.panes[0] {
	case paneModels:
		return m.modelListKey(p, k)
	case paneDatasets:
		if i := p.cursor[paneDatasets]; (k == keyEnter || k == "r") && i < len(p.choices) {
			return m.startReview(p, &p.choices[i], k == "r")
		}
	case paneReview:
		return m.reviewKey(p, k)
	case paneModelText:
		if k == "l" && p.modelHash != "" {
			return m.loadModel(p.modelHash)
		}
	}
	return nil
}

func (m *forensicsModel) modelListKey(p *fpage, k string) tea.Cmd {
	switch {
	case k == "r":
		return m.loadModels(false)
	case k == "t" && !m.s.ReadOnly():
		return m.loadDatasets()
	}
	i := p.cursor[paneModels]
	if i >= len(p.models) {
		return nil
	}
	row := &p.models[i]
	if k == keyEnter {
		m.pages = append(m.pages, modelTextPage("model "+row.Name, m.loadable(row), view.ModelDetails(&row.ModelInfo)))
		return nil
	}
	if m.s.ReadOnly() {
		return nil
	}
	switch k {
	case "l":
		return m.loadModel(row.Hash)
	case "u":
		s, hash := m.s, row.Hash
		return m.modelOp("unloading "+row.Name, "unloaded model "+row.Name+": only the rules raise findings now",
			func() error { return s.UnloadModel(hash) })
	case "d":
		m.removing = row.ModelInfo
		m.openPrompt(promptRemoveModel, sanitizeTerminalText("remove model "+row.Name+"? Its findings stay. [y]es, any other key keeps it"), "")
	}
	return nil
}

// loadable is the hash a details page's l key loads; none in the mirror.
func (m *forensicsModel) loadable(row *wire.ModelRow) string {
	if m.s.ReadOnly() {
		return ""
	}
	return row.Hash
}

func (m *forensicsModel) loadModel(hash string) tea.Cmd {
	s := m.s
	return m.begin("loading the model", func() tea.Msg {
		info, notes, err := s.LoadModel(hash)
		if err != nil {
			return fModelOpMsg{err: err}
		}
		text := "loaded model " + info.Name + ": new activity is scored from now on"
		if len(notes) > 0 {
			text += "; note: " + strings.Join(notes, "; ")
		}
		return fModelOpMsg{text: text}
	})
}

func (m *forensicsModel) removeModel(info store.ModelInfo) tea.Cmd { //nolint:gocritic // copied: the row may be gone
	s := m.s
	return m.modelOp("removing "+info.Name, "removed model "+info.Name,
		func() error { return s.RemoveModel(info.Hash) })
}

func (m *forensicsModel) modelOp(label, done string, op func() error) tea.Cmd {
	return m.begin(label, func() tea.Msg { return fModelOpMsg{text: done, err: op()} })
}

func (m *forensicsModel) loadDatasets() tea.Cmd {
	s := m.s
	return m.begin("loading datasets", func() tea.Msg {
		choices, err := s.Datasets()
		return fDatasetsMsg{choices: choices, err: err}
	})
}

func (m *forensicsModel) onDatasets(msg fDatasetsMsg) {
	if msg.err != nil {
		m.setStatus("", fmt.Errorf("listing datasets: %w", msg.err))
		return
	}
	m.pages = append(m.pages, &fpage{title: "train a model: choose a dataset", choices: msg.choices, review: m.review,
		panes: []paneKind{paneDatasets}, cursor: map[paneKind]int{}})
	m.setStatus("", nil)
}

// startReview opens the review of c's current snapshot when there is one, unless again.
func (m *forensicsModel) startReview(p *fpage, c *view.DatasetChoice, again bool) tea.Cmd {
	if c.Problem != "" {
		m.setStatus("", fmt.Errorf("%s: %s", c.Label, c.Problem))
		return nil
	}
	if r := m.review; r != nil && !again && r.snap.Hash == c.Hash {
		p.review = r
		m.openReview()
		return nil
	}
	m.reviewing = c.Name
	return m.startJob(m.s.Review(c.ID, c.Name))
}

func (m *forensicsModel) openReview() {
	p := &fpage{title: "review of " + m.review.name, review: m.review, panes: []paneKind{paneReview}, cursor: map[paneKind]int{}}
	_, episode := m.review.lines()
	p.cursor[paneReview] = max(slices.Index(episode, 0), 0)
	m.pages = append(m.pages, p)
}

func (m *forensicsModel) reviewKey(p *fpage, k string) tea.Cmd {
	switch k {
	case " ":
		_, episode := p.review.lines()
		if i := p.cursor[paneReview]; i < len(episode) && episode[i] >= 0 {
			id := p.review.rare[episode[i]].Episode
			p.review.out[id] = !p.review.out[id]
		}
	case "a":
		p.review.attacks = (p.review.attacks + 1) % len(view.AttackChoices)
	case "t":
		m.training = p.review
		m.openPrompt(promptTrainName, "name of the model (empty: the dataset's name and the snapshot's hash): ", "")
	}
	return nil
}

func (m *forensicsModel) train(name string) tea.Cmd {
	r := m.training
	return m.startJob(m.s.Train(r.snap.Hash, name, view.AttackChoices[r.attacks].Value, r.excluded()))
}

func (m *forensicsModel) startJob(j *view.Job, err error) tea.Cmd {
	if err != nil {
		m.setStatus("", err)
		return nil
	}
	m.job = j
	m.setStatus("", nil)
	wait := func() tea.Msg {
		<-j.Done()
		return fJobMsg{job: j}
	}
	if m.pending > 0 {
		return wait // the spinner runs already
	}
	return tea.Batch(wait, m.spin.Tick)
}

func (m *forensicsModel) stopJob() {
	if m.job != nil {
		m.job.Cancel()
		m.setStatus("stopping …", nil)
	}
}

func (m *forensicsModel) onJob(j *view.Job) tea.Cmd {
	m.job = nil
	resp, err := j.Result()
	training := j.Op == wire.OpModelTrain
	switch {
	case errors.Is(err, view.ErrStopped):
		m.setStatus("stopped "+j.Label, nil)
	case err != nil:
		m.setStatus("", fmt.Errorf("%s: %w", j.Label, err))
	case resp.Snapshot == nil || (training && resp.Model == nil):
		m.setStatus("", fmt.Errorf("%s: the daemon sent no result", j.Label))
	case training:
		m.onTrained(resp)
	default:
		m.onReviewed(resp)
	}
	if training {
		return m.loadModels(false) // a stop may have come after the model was stored
	}
	return nil
}

func (m *forensicsModel) onReviewed(resp *wire.Response) {
	r := &modelReview{name: m.reviewing, snap: *resp.Snapshot, notes: resp.Notes, out: map[string]bool{}}
	for i := range resp.Rare {
		r.rare = append(r.rare, view.RareRowOf(&resp.Rare[i]))
	}
	m.review = r
	for _, p := range m.pages {
		if p.panes[0] == paneDatasets {
			p.review = r
		}
	}
	if !m.page().onModels() {
		m.setStatus("the review of "+r.name+" is ready: m on the findings list, then t, opens it", nil)
		return
	}
	m.openReview()
	m.setStatus("", nil)
}

func (m *forensicsModel) onTrained(resp *wire.Response) {
	m.review = nil
	if !m.page().onModels() {
		m.setStatus("trained model "+resp.Model.Name+": m on the findings list loads it", nil)
		return
	}
	m.pages = append(m.pages[:m.modelsPageAt()+1], trainedPage(resp))
	m.setStatus("trained model "+resp.Model.Name+": it scores nothing until you load it", nil)
}

// jobText is the line above the status while a job runs.
func (m *forensicsModel) jobText() string {
	if m.job == nil {
		return ""
	}
	w, _ := m.size()
	const stop = "  c stop"
	p := m.job.Progress()
	p.Stage = m.job.Label + ": " + p.Stage
	return fLoadingStyle.line(m.spin.View(), p, time.Since(m.job.Start), w-len(stop)) + fTabStyle.Render(stop)
}

func (m *forensicsModel) modelHelp(p *fpage) string {
	switch p.panes[0] {
	case paneModels:
		if m.s.ReadOnly() {
			return "enter details  r reload  esc back"
		}
		return "enter details  l load  u unload  d remove  t train a model  r reload  esc back"
	case paneDatasets:
		return "enter review its baseline  r review again  esc back"
	case paneReview:
		return "space leave out  a attacks to learn from  t train without the ticked ones  esc back"
	}
	if p.modelHash == "" {
		return "up/down move  esc back"
	}
	return "l load  up/down move  esc back"
}
