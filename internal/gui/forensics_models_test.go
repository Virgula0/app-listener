//go:build gui

package gui

import (
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"fyne.io/fyne/v2"

	"github.com/Virgula0/app-listener/internal/editbackend"
	"github.com/Virgula0/app-listener/internal/forensics"
	"github.com/Virgula0/app-listener/internal/forensics/doc"
	"github.com/Virgula0/app-listener/internal/forensics/model"
	"github.com/Virgula0/app-listener/internal/forensics/store"
	"github.com/Virgula0/app-listener/internal/forensics/wire"
)

// modelsLink adds stored models, datasets and jobs to forensicsLink. A job answers at once, or once it
// is canceled when block is set.
type modelsLink struct {
	*forensicsLink
	block  bool
	cancel chan struct{}
	models []wire.ModelRow
}

func newModelsLink() *modelsLink {
	at := time.Date(2026, 12, 21, 18, 4, 0, 0, time.Local)
	card := model.Card{Dataset: "ds-7f3a", Snapshot: strings.Repeat("ab", 32), Binary: "v1.9.0", Fitted: 742, HeldOut: 186,
		Threshold: 0.99123, ExpectedPerDay: 3, Excluded: []string{"b:4102:3#1"},
		Window: doc.Window{From: at.Add(-14 * 24 * time.Hour).UnixNano(), To: at.UnixNano()}}
	return &modelsLink{forensicsLink: newForensicsLink(), cancel: make(chan struct{}), models: []wire.ModelRow{
		{ModelInfo: store.ModelInfo{Name: "laptop-abababab", Hash: strings.Repeat("a1", 32), Created: at, Card: card, Loaded: true},
			State: wire.ModelScoring, Alerts: 4},
		{ModelInfo: store.ModelInfo{Name: "before-upgrade", Hash: strings.Repeat("b2", 32), Created: at.Add(-240 * time.Hour), Card: card}}}}
}

func (l *modelsLink) Call(req *editbackend.Request) (editbackend.Message, error) {
	switch req.Op {
	case editbackend.OpForensicsJob:
		return l.job(req)
	case editbackend.OpForensicsCancel:
		close(l.cancel)
		return editbackend.Message{}, nil
	}
	m, err := l.forensicsLink.Call(req)
	if m.Forensics == nil || err != nil {
		return m, err
	}
	switch op := req.Forensics.Op; op {
	case wire.OpModelLs:
		m.Forensics.Models = slices.Clone(l.models)
	case wire.OpModelLoad, wire.OpModelUnload:
		for i := range l.models {
			on := l.models[i].Hash == req.Forensics.Model && op == wire.OpModelLoad
			if l.models[i].Loaded = on; on {
				l.models[i].State = wire.ModelScoring
			}
		}
		m.Forensics.Model = &store.ModelInfo{Name: "loaded", Hash: req.Forensics.Model}
	case wire.OpModelRm:
		m.Forensics.Model = &store.ModelInfo{Name: "gone", Hash: req.Forensics.Model}
	case wire.OpDatasetLs:
		m.Forensics.Datasets = []store.Dataset{
			{ID: "ds-new"},
			{ID: "ds-7f3a", Config: store.DatasetConfig{Name: "laptop"}, Hash: strings.Repeat("ab", 32), BaselineSec: 14 * 86400}}
	}
	return m, nil
}

func (l *modelsLink) job(req *editbackend.Request) (editbackend.Message, error) {
	l.mu.Lock()
	l.reqs = append(l.reqs, *req)
	l.mu.Unlock()
	l.events <- editbackend.Message{Kind: editbackend.KindProgress,
		ForensicsProgress: &forensics.Progress{Stage: "fitting", Done: 1, Total: 4}}
	if l.block {
		<-l.cancel
		return editbackend.Message{}, errors.New("use of closed network connection")
	}
	at := time.Date(2026, 12, 9, 3, 12, 40, 0, time.Local)
	resp := &wire.Response{
		Snapshot: &wire.Snapshot{Hash: strings.Repeat("ab", 32), Dataset: "ds-7f3a", Episodes: 928, CollectedSec: 14 * 86400,
			Window: doc.Window{From: at.UnixNano(), To: at.Add(14 * 24 * time.Hour).UnixNano()}},
		Notes: []string{"the baseline has 3 gaps"}}
	for i := range 25 {
		resp.Rare = append(resp.Rare, wire.Rare{Episode: fmt.Sprintf("b:%d:3#1", 4102+i), Start: at.UnixNano(), Score: 0.9991 - float64(i)/1000,
			Lineage: []string{"systemd", "bash", "make", "go", "li\x1b[2Jnk"},
			Reasons: []string{"link read /home/alice/.config/gh/hosts.yml, which its baseline never saw", "4100 B sent, more than 99.8% of episodes"}})
	}
	if req.Forensics.Op == wire.OpModelTrain {
		resp.Model = &store.ModelInfo{Name: "laptop-2", Hash: strings.Repeat("c3", 32), Created: at, Card: l.models[0].Card}
		resp.Rare = resp.Rare[:5]
	}
	return editbackend.Message{Forensics: resp}, nil
}

func (l *modelsLink) jobs() []*wire.Request {
	l.mu.Lock()
	defer l.mu.Unlock()
	var out []*wire.Request
	for i := range l.reqs {
		if l.reqs[i].Op == editbackend.OpForensicsJob {
			out = append(out, l.reqs[i].Forensics)
		}
	}
	return out
}

// openModels opens the session's Models tab.
func openModels(t *testing.T, link *modelsLink) (*shell, *forensicsPage) {
	t.Helper()
	s, p := forensicsShell(t, link.forensicsLink)
	s.startBackend = func() (backendLink, error) { return link, nil }
	p.open()
	confirmOpen(t, s)
	p.tabs.SelectIndex(1)
	return s, p
}

func (v *modelsView) testSelect(name string) {
	v.selectRow(slices.IndexFunc(v.rows, func(r wire.ModelRow) bool { return r.Name == name }))
}

func TestForensicsModels_LoadUnloadRemove(t *testing.T) {
	link := newModelsLink()
	s, p := openModels(t, link)
	v := p.models
	if len(v.rows) != 2 || !strings.Contains(v.status.Text, "laptop-abababab") || !strings.Contains(v.statusNote.Text, "4 findings in 7 days, 21 expected") {
		t.Fatalf("%d rows, status %q, %q", len(v.rows), v.status.Text, v.statusNote.Text)
	}
	if !v.loadBtn.Disabled() || !v.unloadBtn.Disabled() || !v.removeBtn.Disabled() {
		t.Fatal("an action without a selected model")
	}
	v.testSelect("laptop-abababab")
	if !v.loadBtn.Disabled() || v.unloadBtn.Disabled() || !v.removeBtn.Disabled() || !strings.Contains(v.details.Text, "742 episodes") {
		t.Fatalf("a loaded model: load %v unload %v remove %v, details %q", v.loadBtn.Disabled(), v.unloadBtn.Disabled(),
			v.removeBtn.Disabled(), v.details.Text)
	}
	v.testSelect("before-upgrade")
	v.loadBtn.OnTapped()
	if r := link.lastFrame(wire.OpModelLoad); r == nil || r.Model != strings.Repeat("b2", 32) {
		t.Fatalf("load sent %+v", r)
	}
	if !strings.Contains(v.status.Text, "before-upgrade") || v.unloadBtn.Disabled() {
		t.Fatalf("after the load: status %q, unload disabled %v", v.status.Text, v.unloadBtn.Disabled())
	}
	v.unloadBtn.OnTapped()
	if !strings.Contains(v.status.Text, "No model is loaded") {
		t.Fatalf("after the unload: %q", v.status.Text)
	}
	v.removeBtn.OnTapped()
	if link.lastFrame(wire.OpModelRm) != nil {
		t.Fatal("removed without asking")
	}
	confirmOpen(t, s)
	if r := link.lastFrame(wire.OpModelRm); r == nil || r.Model != strings.Repeat("b2", 32) {
		t.Fatalf("rm sent %+v", r)
	}
}

func TestForensicsModels_ReviewExcludeTrainLoad(t *testing.T) {
	link := newModelsLink()
	_, p := openModels(t, link)
	v := p.models
	v.trainBtn.OnTapped()
	if p.screen.Objects[0] != v.trainRoot || v.trainGo.Visible() {
		t.Fatal("not the train screen, or training is offered before a review")
	}
	v.datasetSel.SetSelectedIndex(0)
	if !v.reviewBtn.Disabled() || !strings.Contains(v.trainNote.Text, "no sealed segment") {
		t.Fatalf("a dataset without a snapshot: disabled %v, %q", v.reviewBtn.Disabled(), v.trainNote.Text)
	}
	v.datasetSel.SetSelectedIndex(1)
	v.reviewBtn.OnTapped()
	if jobs := link.jobs(); len(jobs) != 1 || jobs[0].Op != wire.OpModelReview || jobs[0].Snapshot != "ds-7f3a" {
		t.Fatalf("review sent %+v", jobs)
	}
	if len(v.checks) != 25 || !v.trainGo.Visible() || strings.ContainsRune(v.checks[0].Text, 0x1b) {
		t.Fatalf("%d episodes, train offered %v, first %q", len(v.checks), v.trainGo.Visible(), v.checks[0].Text)
	}
	v.checks[1].SetChecked(true)
	v.nameEntry.SetText(" laptop-2 ")
	v.attackSel.SetSelectedIndex(1)
	v.trainGo.OnTapped()
	want := &wire.Request{Op: wire.OpModelTrain, Snapshot: strings.Repeat("ab", 32), Name: "laptop-2",
		Attacks: wire.AttacksScripted, Exclude: []string{"b:4103:3#1"}}
	if jobs := link.jobs(); len(jobs) != 2 || !reflect.DeepEqual(jobs[1], want) {
		t.Fatalf("train sent %+v, want %+v", jobs[len(jobs)-1], want)
	}
	if v.trainGo.Visible() || !v.loadIt.Visible() {
		t.Fatal("the result does not offer the load, or still offers to train")
	}
	v.loadIt.OnTapped()
	if r := link.lastFrame(wire.OpModelLoad); r == nil || r.Model != strings.Repeat("c3", 32) {
		t.Fatalf("load sent %+v", r)
	}
	if p.screen.Objects[0] != p.listRoot || p.tabs.SelectedIndex() != 1 {
		t.Fatal("not back on the Models tab")
	}
}

// The training takes the review on screen: another dataset drops it, and none can be chosen mid-job.
func TestForensicsModels_TrainsOnlyTheShownReview(t *testing.T) {
	link := newModelsLink()
	_, p := openModels(t, link)
	v := p.models
	v.trainBtn.OnTapped()
	v.datasetSel.SetSelectedIndex(1)
	v.reviewBtn.OnTapped()
	v.datasetSel.SetSelectedIndex(0)
	if v.snapshot != "" || v.trainGo.Visible() || len(v.checks) != 0 {
		t.Fatal("another dataset is chosen, the earlier one's review can still be trained on")
	}
	finish := heldJob(t, link, p)
	if !v.datasetSel.Disabled() {
		t.Fatal("the dataset can change under a running review")
	}
	p.sess.Job().Cancel()
	finish()
	if v.datasetSel.Disabled() {
		t.Fatal("no dataset can be chosen after the job")
	}
}

// heldJob starts a review whose end waits for finish: the test driver runs no UI goroutines.
func heldJob(t *testing.T, link *modelsLink, p *forensicsPage) (finish func()) {
	t.Helper()
	link.block = true
	var wait, done func()
	p.models.await = func(w, d func()) { wait, done = w, d }
	p.models.trainBtn.OnTapped()
	p.models.datasetSel.SetSelectedIndex(1)
	p.models.reviewBtn.OnTapped()
	j := p.sess.Job()
	for end := time.Now().Add(5 * time.Second); j.Progress().Stage != "fitting"; time.Sleep(time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("no progress")
		}
	}
	p.models.renderJob()
	return func() { wait(); done() }
}

func TestForensicsModels_FindingsDuringJobAndStop(t *testing.T) {
	link := newModelsLink()
	s, p := openModels(t, link)
	finish := heldJob(t, link, p)
	v := p.models
	if !v.strip.Visible() || !strings.Contains(v.stripText.Text, "reviewing laptop: fitting") || v.stripBar.Value != 0.25 {
		t.Fatalf("strip %v %q %v", v.strip.Visible(), v.stripText.Text, v.stripBar.Value)
	}
	p.showList()
	p.selectFinding(0)
	if p.cur == nil || !v.strip.Visible() || !v.reviewBtn.Disabled() {
		t.Fatal("no finding during a review, its progress is hidden, or a second one is offered")
	}
	// Leaving asks first, both ways out.
	s.confirmClose()
	if len(s.dialogs) == 0 && s.win.Canvas().Overlays().Top() == nil {
		t.Fatal("closing the window did not ask")
	}
	s.win.Canvas().Overlays().Top().Hide()
	p.askEnd()
	if p.sess == nil {
		t.Fatal("ended the session during a job without asking")
	}
	s.win.Canvas().Overlays().Top().Hide()

	v.stripBtn.OnTapped()
	finish()
	if v.strip.Visible() || p.sess.Job() != nil || v.reviewBtn.Disabled() || p.cur == nil {
		t.Fatal("the stopped review is still shown, or it took the finding's page")
	}
}

func TestForensicsModels_EndCancelsTheJob(t *testing.T) {
	link := newModelsLink()
	_, p := openModels(t, link)
	finish := heldJob(t, link, p)
	p.end()
	finish() // returns only if the job was canceled
	if p.models.strip.Visible() || len(p.models.rows) != 0 || p.screen.Objects[0] != p.listRoot || p.tabs.SelectedIndex() != 0 {
		t.Fatal("the ended session's models are still shown")
	}
}

func TestForensicsModels_FitsWindow(t *testing.T) {
	link := newModelsLink()
	s, p := openModels(t, link)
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
	fits("models")
	p.models.testSelect("laptop-abababab")
	fits("selected model")
	p.models.trainBtn.OnTapped()
	p.models.datasetSel.SetSelectedIndex(1)
	fits("train")
	p.models.reviewBtn.OnTapped()
	fits("review")
	p.models.trainGo.OnTapped()
	fits("trained")
	p.showList()
	heldJob(t, link, p)
	fits("running job")
	p.sess.Job().Cancel()
}
