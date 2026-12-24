//go:build gui

package gui

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/layout"
	"fyne.io/fyne/v2/widget"

	"github.com/Virgula0/app-listener/internal/forensics/store"
	"github.com/Virgula0/app-listener/internal/forensics/view"
	"github.com/Virgula0/app-listener/internal/forensics/wire"
	"github.com/Virgula0/app-listener/internal/logging"
)

const (
	jobInterval  = 250 * time.Millisecond
	titleModels  = "Models"
	trainExplain = "A model learns what is normal from a dataset's baseline. Choose the dataset: its review lists the " +
		"episodes that stand out most, so you can leave out what must not count as normal before the training."
)

// modelsView is the session's Models tab, the screen that trains a model, and the strip that shows a
// review or training under way over every screen.
type modelsView struct {
	p    *forensicsPage
	root fyne.CanvasObject
	pane *loadingPane

	rows       []wire.ModelRow
	table      *dataTable
	split      *sideSplit
	body       *fyne.Container
	status     *widget.Label
	statusNote *widget.Label
	details    *widget.Label

	loadBtn, unloadBtn, removeBtn, trainBtn *handButton

	trainRoot  fyne.CanvasObject
	trainPane  *loadingPane
	choices    []view.DatasetChoice
	datasetSel *handSelect
	reviewBtn  *handButton
	trainNote  *widget.Label
	result     *fyne.Container
	// checks are the review's episodes, in rare's order; ticked: left out.
	checks       []*handCheck
	rare         []wire.Rare
	snapshot     string
	trainBar     fyne.CanvasObject
	nameEntry    *widget.Entry
	attackSel    *handSelect // view.AttackChoices
	trainGo      *handButton
	loadIt       *handButton
	trainedModel string

	strip     *fyne.Container
	stripSpin *widget.Activity
	stripText *widget.Label
	stripBar  *widget.ProgressBar
	stripBtn  *handButton
	// await runs wait off the UI goroutine, then done; tests hold it.
	await func(wait, done func())
}

func newModelsView(p *forensicsPage) *modelsView {
	v := &modelsView{p: p, await: p.s.background}
	v.buildStrip()
	v.buildList()
	v.buildTrain()
	v.render()
	return v
}

func (v *modelsView) buildList() {
	v.table = newDataTable([]column{{"Name", 0}, {"Trained", 100}, {"Status", 100}, {"Findings 7d", 96}, {"Expected", 78}},
		func() int { return len(v.rows) }, v.cell, v.selectRow)
	v.status, v.statusNote = boldLabel(""), mutedText("")
	v.status.Truncation = fyne.TextTruncateEllipsis
	v.details = mutedText("")
	v.loadBtn = newTextButton("Load", func() { v.withSelected(func(m *store.ModelInfo) { v.load(m.Hash) }) })
	v.unloadBtn = newTextButton("Unload", func() {
		v.withSelected(func(m *store.ModelInfo) {
			sess := v.p.sess
			v.change("unloading the model", func() error { return sess.UnloadModel(m.Hash) }, nil)
		})
	})
	v.removeBtn = newTextButton("Remove", func() { v.withSelected(v.remove) })
	v.trainBtn = newButton("Train a model", icon("caret-right"), v.openTrain)
	v.trainBtn.Importance = widget.HighImportance
	refresh := newTextButton("Refresh", v.refresh)
	v.split = &sideSplit{empty: true}
	v.body = container.New(v.split, v.table, newPanel(newFadeVScroll(v.details)))
	head := container.New(layout.NewCustomPaddedVBoxLayout(-4), v.status, v.statusNote,
		newWrapRow(v.trainBtn, v.loadBtn, v.unloadBtn, v.removeBtn, refresh))
	v.pane = newLoadingPane(v.body)
	v.root = container.NewBorder(head, nil, nil, nil, v.pane.root)
}

func (v *modelsView) buildTrain() {
	back := newTextButton("< "+titleModels, func() { v.p.showScreen(v.p.listRoot) })
	v.datasetSel = newSelect(nil, func(string) { v.clearResult() }) // a review is of the dataset shown
	v.datasetSel.PlaceHolder = "(Choose a dataset)"
	v.reviewBtn = newTextButton("Review", v.review)
	v.trainNote = mutedText(trainExplain)
	v.result = container.NewVBox()
	v.nameEntry = widget.NewEntry()
	v.nameEntry.SetPlaceHolder("Name of the model (optional)")
	v.trainGo = newTextButton("Train", v.train)
	v.trainGo.Importance = widget.HighImportance
	labels := make([]string, len(view.AttackChoices))
	for i, c := range view.AttackChoices {
		labels[i] = c.Label
	}
	v.attackSel = newSelect(labels, nil)
	v.attackSel.SetSelectedIndex(0)
	v.trainBar = container.NewVBox(container.NewBorder(nil, nil, widget.NewLabel("Learn attacks from"), nil, v.attackSel),
		hfill(v.nameEntry, v.trainGo))
	v.loadIt = newTextButton("Load it", func() { v.load(v.trainedModel) })
	v.loadIt.Importance = widget.HighImportance
	head := container.NewVBox(newWrapRow(back, boldLabel("Train a model")), hfill(v.datasetSel, v.reviewBtn), v.trainNote)
	foot := container.NewVBox(v.trainBar, container.NewHBox(v.loadIt))
	v.trainPane = newLoadingPane(container.NewBorder(head, foot, nil, nil, newFadeVScroll(v.result)))
	v.trainRoot = v.trainPane.root
}

func (v *modelsView) buildStrip() {
	v.stripSpin, v.stripText, v.stripBar = widget.NewActivity(), widget.NewLabel(""), widget.NewProgressBar()
	v.stripText.Truncation = fyne.TextTruncateEllipsis
	v.stripBtn = newTextButton("Stop", nil)
	bar := container.NewGridWrap(fyne.NewSize(150, v.stripBar.MinSize().Height), v.stripBar)
	v.strip = container.NewBorder(nil, widget.NewSeparator(), v.stripSpin, container.NewHBox(bar, v.stripBtn), v.stripText)
	v.strip.Hide()
}

func (v *modelsView) cell(row, col int) cell {
	m := &v.rows[row]
	r := view.ModelRowOf(m)
	c := cell{}
	switch col {
	case 0:
		c.text = r.Name
		c.bold = m.Loaded
	case 1:
		c.text = r.Trained[:len(time.DateOnly)] // the details have the time
	case 2:
		c.text = r.Status
		switch {
		case !m.Loaded:
			c.importance = widget.LowImportance
		case m.State == wire.ModelScoring:
			c.importance = widget.SuccessImportance
		default:
			c.importance = widget.WarningImportance
		}
	case 3:
		c.text = r.Findings
	default:
		c.text = r.Expected
	}
	c.text = logging.SanitizeText(c.text)
	return c
}

func (v *modelsView) selected() *wire.ModelRow {
	if i := v.table.selected; i >= 0 && i < len(v.rows) {
		return &v.rows[i]
	}
	return nil
}

func (v *modelsView) withSelected(do func(m *store.ModelInfo)) {
	if m := v.selected(); m != nil && v.p.sess != nil {
		info := m.ModelInfo // the rows may be replaced under a dialog
		do(&info)
	}
}

func (v *modelsView) selectRow(i int) {
	v.table.selected = i
	v.table.Refresh()
	v.render()
}

// render shows the loaded model's state and what the selected one allows.
func (v *modelsView) render() {
	v.status.SetText("No model is loaded")
	v.statusNote.SetText("Only the rules raise findings. Load a model to have new activity scored against a baseline.")
	if i := slices.IndexFunc(v.rows, func(m wire.ModelRow) bool { return m.Loaded }); i >= 0 {
		r := view.ModelRowOf(&v.rows[i])
		note := fmt.Sprintf("%s findings in %d days, %s expected.", r.Findings, wire.AlertDays, r.Expected)
		if r.Detail != "" {
			note += " " + r.Detail
		}
		v.status.SetText(logging.SanitizeText("Loaded: " + r.Name + ", " + r.Status))
		v.statusNote.SetText(logging.SanitizeText(note))
	}
	m := v.selected()
	enable(v.loadBtn, m != nil && !m.Loaded)
	enable(v.unloadBtn, m != nil && m.Loaded)
	enable(v.removeBtn, m != nil && !m.Loaded)
	v.split.empty = m == nil
	if m != nil {
		v.details.SetText(sanitizeLines(m.Name + "\n" + strings.Join(view.ModelDetails(&m.ModelInfo), "\n")))
	}
	v.body.Refresh()
}

// refresh reads the models again and keeps the selection.
func (v *modelsView) refresh() {
	sess := v.p.sess
	if sess == nil {
		return
	}
	hash := ""
	if m := v.selected(); m != nil {
		hash = m.Hash
	}
	var rows []wire.ModelRow
	var err error
	v.p.run(v.pane, "loading models", func() { rows, err = sess.Models() }, func() {
		if err != nil {
			v.p.s.showError(titleModels, err)
			return
		}
		v.rows = rows
		v.table.reset()
		v.selectRow(slices.IndexFunc(rows, func(m wire.ModelRow) bool { return m.Hash == hash }))
	})
}

// change runs one model op, then reads the list again; done runs only if it worked.
func (v *modelsView) change(label string, op func() error, done func()) {
	pane := v.pane
	if v.p.screen.Objects[0] == v.trainRoot {
		pane = v.trainPane
	}
	var err error
	v.p.run(pane, label, func() { err = op() }, func() {
		if err != nil {
			v.p.s.showError(titleModels, err)
		} else if done != nil {
			done()
		}
		v.refresh()
	})
}

func (v *modelsView) load(hash string) {
	sess := v.p.sess
	if sess == nil {
		return
	}
	var notes []string
	v.change("loading the model", func() (err error) {
		_, notes, err = sess.LoadModel(hash)
		return err
	}, func() {
		v.p.showScreen(v.p.listRoot)
		if len(notes) > 0 {
			showInformation("Model loaded", logging.SanitizeText(strings.Join(notes, " ")), v.p.s.win)
		}
	})
}

func (v *modelsView) remove(m *store.ModelInfo) {
	sess := v.p.sess
	d := dialog.NewConfirm("Remove this model?", "The stored model "+logging.SanitizeText(m.Name)+
		" is deleted. Its findings and its dataset stay.", func(ok bool) {
		if ok && v.p.sess == sess {
			v.change("removing the model", func() error { return sess.RemoveModel(m.Hash) }, nil)
		}
	}, v.p.s.win)
	v.p.s.showSized(d, fyne.NewSize(480, 200))
}

// openTrain shows the training screen; a review done before is still there.
func (v *modelsView) openTrain() {
	sess := v.p.sess
	if sess == nil {
		return
	}
	v.p.showScreen(v.trainRoot)
	if v.trainedModel != "" {
		v.clearResult()
	}
	var choices []view.DatasetChoice
	var err error
	v.p.run(v.trainPane, "loading datasets", func() { choices, err = sess.Datasets() }, func() {
		if err != nil {
			v.p.s.showError(titleModels, err)
			return
		}
		sel := v.choice()
		v.choices = choices
		v.datasetSel.Options = nil
		v.datasetSel.Selected = ""
		for i := range choices {
			c := &choices[i]
			label := logging.SanitizeText(c.Label + ", " + c.Baseline + " of baseline")
			v.datasetSel.Options = append(v.datasetSel.Options, label)
			if sel != nil && sel.ID == c.ID {
				v.datasetSel.Selected = label
			}
		}
		v.datasetSel.Refresh()
		v.renderTrain()
	})
}

func (v *modelsView) choice() *view.DatasetChoice {
	if i := v.datasetSel.SelectedIndex(); i >= 0 && i < len(v.choices) {
		return &v.choices[i]
	}
	return nil
}

func (v *modelsView) clearResult() {
	v.checks, v.rare, v.snapshot, v.trainedModel = nil, nil, "", ""
	v.result.RemoveAll()
	v.nameEntry.SetText("")
	v.renderTrain()
}

// renderTrain offers what the screen's state allows: one job at a time, a training only on a review.
func (v *modelsView) renderTrain() {
	c := v.choice()
	idle := v.p.sess != nil && v.p.sess.Job() == nil
	enable(v.reviewBtn, idle && c != nil && c.Problem == "")
	enable(v.trainGo, idle)
	if idle {
		v.datasetSel.Enable()
	} else {
		v.datasetSel.Disable()
	}
	note := trainExplain
	switch {
	case v.trainedModel != "":
		note = "The model is stored. It scores nothing until it is loaded."
	case v.snapshot != "":
		note = "Tick what must not count as normal: the training leaves it out."
	case c != nil && c.Problem != "":
		note = c.Label + ": " + c.Problem + "."
	}
	v.trainNote.SetText(logging.SanitizeText(note))
	showIf(v.trainBar, v.snapshot != "")
	showIf(v.trainGo, v.snapshot != "")
	showIf(v.loadIt, v.trainedModel != "")
	v.trainRoot.Refresh()
}

func showIf(o fyne.CanvasObject, on bool) {
	if on {
		o.Show()
	} else {
		o.Hide()
	}
}

func (v *modelsView) review() {
	c := v.choice()
	if c == nil || v.p.sess == nil {
		return
	}
	v.clearResult()
	j, err := v.p.sess.Review(c.ID, c.Name)
	v.follow(j, err, v.showReview)
}

func (v *modelsView) train() {
	if v.p.sess == nil || v.snapshot == "" {
		return
	}
	var out []string
	for i, c := range v.checks {
		if c.Checked {
			out = append(out, v.rare[i].Episode)
		}
	}
	j, err := v.p.sess.Train(v.snapshot, v.nameEntry.Text, view.AttackChoices[v.attackSel.SelectedIndex()].Value, out)
	v.follow(j, err, v.showTrained)
}

// follow shows j in the strip until it ends, then hands its answer to done.
func (v *modelsView) follow(j *view.Job, err error, done func(resp *wire.Response) error) {
	if err != nil {
		v.p.s.showError(titleModels, err)
		return
	}
	v.stripBtn.SetText("Stop")
	v.stripBtn.OnTapped = func() {
		v.stripBtn.Disable()
		j.Cancel()
	}
	v.stripBtn.Enable()
	v.stripSpin.Show()
	v.stripSpin.Start()
	v.showStrip(true)
	v.renderJob()
	v.renderTrain()
	if !v.p.s.syncBackground {
		go func() {
			tick := time.NewTicker(jobInterval)
			defer tick.Stop()
			for {
				select {
				case <-j.Done():
					return
				case <-tick.C:
					fyne.Do(v.renderJob)
				}
			}
		}()
	}
	sess := v.p.sess
	v.await(func() { <-j.Done() }, func() {
		if v.p.sess == sess {
			v.finished(j, done)
		}
	})
}

// renderJob shows the running job's stage; nothing once it ended.
func (v *modelsView) renderJob() {
	if v.p.sess == nil {
		return
	}
	j := v.p.sess.Job()
	if j == nil {
		return
	}
	pr := j.Progress()
	v.stripText.SetText(logging.SanitizeText(fmt.Sprintf("%s: %s, %s", j.Label, pr.Stage, time.Since(j.Start).Truncate(time.Second))))
	showIf(v.stripBar, pr.Total > 0)
	if pr.Total > 0 {
		v.stripBar.SetValue(float64(pr.Done) / float64(pr.Total))
	}
}

func (v *modelsView) finished(j *view.Job, done func(resp *wire.Response) error) {
	v.hideStrip()
	resp, err := j.Result()
	if err == nil {
		err = done(resp)
	}
	v.renderTrain()
	if j.Op == wire.OpModelTrain {
		v.refresh() // a stop may have come after the model was stored
	}
	switch {
	case errors.Is(err, view.ErrStopped):
	case err != nil:
		v.p.s.showError(titleModels, err)
	case v.p.screen.Objects[0] != v.trainRoot:
		v.stripText.SetText(logging.SanitizeText("Done " + j.Label + "."))
		v.stripBar.Hide()
		v.stripBtn.SetText("Open")
		v.stripBtn.OnTapped = func() {
			v.hideStrip()
			v.p.showScreen(v.trainRoot)
		}
		v.stripBtn.Enable()
		v.showStrip(true)
	}
}

func (v *modelsView) hideStrip() {
	v.stripSpin.Stop()
	v.stripSpin.Hide()
	v.showStrip(false)
}

// showStrip lays the session out again too: the strip takes room from the screen.
func (v *modelsView) showStrip(on bool) {
	showIf(v.strip, on)
	v.p.session.Refresh()
}

func (v *modelsView) showReview(resp *wire.Response) error {
	if resp.Snapshot == nil {
		return errors.New("the daemon sent no review")
	}
	v.snapshot, v.rare = resp.Snapshot.Hash, resp.Rare
	v.addNotes(view.SnapshotLine(resp.Snapshot), resp.Notes)
	v.result.Add(sectionTitle("LEAVE OUT"))
	for i := range resp.Rare {
		r := view.RareRowOf(&resp.Rare[i])
		c := newCheck(r.Score+"  "+r.Time, nil)
		v.checks = append(v.checks, c)
		v.result.Add(container.New(layout.NewCustomPaddedVBoxLayout(-8), c, rareText(&r)))
	}
	v.result.Refresh()
	return nil
}

func (v *modelsView) showTrained(resp *wire.Response) error {
	if resp.Model == nil {
		return errors.New("the daemon sent no model")
	}
	v.clearResult()
	v.trainedModel = resp.Model.Hash
	v.result.Add(boldLabel(logging.SanitizeText("Trained " + resp.Model.Name)))
	v.addNotes(strings.Join(view.ModelDetails(resp.Model), "\n"), resp.Notes)
	if len(resp.Rare) > 0 {
		v.result.Add(sectionTitle("RAREST EPISODES IT LEARNED AS NORMAL"))
	}
	for i := range resp.Rare {
		r := view.RareRowOf(&resp.Rare[i])
		v.result.Add(container.New(layout.NewCustomPaddedVBoxLayout(-8), widget.NewLabel(r.Score+"  "+r.Time), rareText(&r)))
	}
	v.result.Refresh()
	return nil
}

func (v *modelsView) addNotes(text string, notes []string) {
	v.result.Add(mutedText(sanitizeLines(text)))
	for _, n := range notes {
		w := warnText()
		setWarn(w, logging.SanitizeText(n))
		v.result.Add(w)
	}
}

func rareText(r *view.RareRow) *widget.Label {
	return mutedText(sanitizeLines(r.Lineage + "\n" + strings.Join(r.Reasons, "\n")))
}

// reset forgets the ended session's models; its job is canceled by the page.
func (v *modelsView) reset() {
	v.hideStrip()
	v.rows, v.choices = nil, nil
	v.table.reset()
	v.datasetSel.Options, v.datasetSel.Selected = nil, ""
	v.clearResult()
	v.render()
}
