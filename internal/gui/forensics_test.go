//go:build gui

package gui

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/test"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"

	"github.com/Virgula0/app-listener/internal/editbackend"
	"github.com/Virgula0/app-listener/internal/forensics"
	"github.com/Virgula0/app-listener/internal/forensics/doc"
	"github.com/Virgula0/app-listener/internal/forensics/graph"
	"github.com/Virgula0/app-listener/internal/forensics/store"
	"github.com/Virgula0/app-listener/internal/forensics/view"
	"github.com/Virgula0/app-listener/internal/forensics/wire"
)

// forensicsLink answers forensics frames from one finding (and records every request in fakeLink).
type forensicsLink struct {
	*fakeLink
	finding *doc.Finding
	// more: a second page follows the first.
	more   bool
	closes int
}

var snapGroup = store.GroupKey{Detector: "secret-then-new-endpoint", Exe: forensics.InodeKey{Dev: 259, Ino: 1838}}

func (f *forensicsLink) Close() {
	f.mu.Lock()
	f.closes++
	f.mu.Unlock()
	f.fakeLink.Close()
}

func newForensicsLink() *forensicsLink {
	return &forensicsLink{fakeLink: newFakeLink(true), finding: snapFinding()}
}

func (f *forensicsLink) Call(req *editbackend.Request) (editbackend.Message, error) {
	m, err := f.fakeLink.Call(req)
	if req.Op != editbackend.OpForensics || err != nil {
		return m, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	fr, resp := req.Forensics, &wire.Response{}
	switch fr.Op {
	case wire.OpFindingsLs:
		second := *f.finding
		second.ID, second.Severity, second.Title, second.Verdict = 4790, doc.SeverityMedium,
			"python3: stat x12 of /home/alice/.gnupg", doc.VerdictBenign
		second.Episode.Start -= int64(time.Hour)
		resp.Findings = []*doc.Finding{f.finding, &second}
		resp.Tally = &store.Tally{Total: 2, Severities: map[doc.Severity]int{f.finding.Severity: 1, doc.SeverityMedium: 1},
			Datasets: []string{f.finding.Dataset}}
		switch {
		case fr.Grouped:
			resp.Findings, resp.GroupTotal = nil, 2
			resp.Groups = []store.FindingGroup{
				{Key: snapGroup, IDs: []int64{4790, 4821}, Unmarked: 1, Severity: doc.SeverityHigh, Last: second.Episode.Start,
					Newest: f.finding},
				{IDs: []int64{4790}, Severity: doc.SeverityMedium, Last: second.Episode.Start, Newest: &second},
			}
		case fr.Before != 0:
			third := second
			third.ID = 4700
			resp.Findings, resp.Tally.Total = []*doc.Finding{&third}, 3
		case f.more:
			resp.More, resp.Tally.Total = true, 3
		}
	case wire.OpFinding:
		resp.Finding = f.finding
	case wire.OpRecords:
		for i := range f.finding.Timeline {
			if slices.Contains(fr.IDs, f.finding.Timeline[i].Record.ID) {
				resp.Records = append(resp.Records, f.finding.Timeline[i].Record)
			}
		}
	case wire.OpPivot:
		resp.Graph = &f.finding.Graph
		for i := range f.finding.Timeline {
			resp.Records = append(resp.Records, f.finding.Timeline[i].Record)
		}
	case wire.OpVerdict:
		cp := *f.finding
		cp.Verdict = fr.Verdict
		resp.Finding = &cp
	case wire.OpReport:
		resp.Report = []byte("<html>finding " + fr.Format + "</html>")
	}
	return editbackend.Message{Forensics: resp}, nil
}

func (f *forensicsLink) forensicsOps() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for _, r := range f.reqs {
		if r.Op == editbackend.OpForensics {
			out = append(out, r.Forensics.Op)
		}
	}
	return out
}

func (f *forensicsLink) lastFrame(op string) *wire.Request {
	f.mu.Lock()
	defer f.mu.Unlock()
	for i := len(f.reqs) - 1; i >= 0; i-- {
		if r := f.reqs[i]; r.Op == editbackend.OpForensics && r.Forensics.Op == op {
			return r.Forensics
		}
	}
	return nil
}

// snapFinding: npm forks sh forks node; node reads the key, is denied an open by handle, then sends.
func snapFinding() *doc.Finding {
	t0 := time.Date(2026, 12, 18, 12, 3, 6, 0, time.Local).UnixNano()
	ms := int64(time.Millisecond)
	npm := forensics.ProcKey{BootID: "b", PID: 4100, StartTime: 1}
	sh := forensics.ProcKey{BootID: "b", PID: 4101, StartTime: 2}
	node := forensics.ProcKey{BootID: "b", PID: 4102, StartTime: 3}
	npmExe, shExe := forensics.InodeKey{Dev: 259, Ino: 9}, forensics.InodeKey{Dev: 259, Ino: 8}
	nodeExe, key := forensics.InodeKey{Dev: 259, Ino: 1838}, forensics.InodeKey{Dev: 259, Ino: 77}
	lin := func(id int64, op string, at int64, p, parent forensics.ProcKey, exe forensics.InodeKey, path string) forensics.Record {
		return forensics.Record{ID: id, Kind: forensics.KindLineage, Op: op, Wall: t0 + at*ms, Proc: p,
			Parent: parent, Exe: exe, ExePath: path, Comm: filepath.Base(path), Outcome: forensics.OutcomeAllowed}
	}
	recs := []forensics.Record{
		lin(1, "EXEC", 0, npm, forensics.ProcKey{}, npmExe, "/usr/bin/npm"),
		lin(2, "FORK", 10, sh, npm, npmExe, "/usr/bin/npm"),
		lin(3, "EXEC", 11, sh, forensics.ProcKey{}, shExe, "/usr/bin/sh"),
		lin(4, "FORK", 20, node, sh, shExe, "/usr/bin/sh"),
		lin(5, "EXEC", 21, node, forensics.ProcKey{}, nodeExe, "/usr/bin/node"),
		{ID: 6, Kind: forensics.KindGuard, Op: "READ", Wall: t0 + 1120*ms, Proc: node, Exe: nodeExe,
			ExePath: "/usr/bin/node", File: key, Path: "/home/alice/.ssh/id_ed25519", Resource: "ssh", Bytes: 411,
			Outcome: forensics.OutcomeAllowed, Hook: "file_permission"},
		{ID: 7, Kind: forensics.KindGuard, Op: "OPEN", Wall: t0 + 1150*ms, Proc: node, Exe: nodeExe,
			ExePath: "/usr/bin/node", File: key, Path: "/home/alice/.ssh/id_ed25519", Resource: "ssh",
			Outcome: forensics.OutcomeDenied, Hook: "open_by_handle_at", Reason: "HANDLE"},
		{ID: 8, Kind: forensics.KindNet, Op: "SEND", Wall: t0 + 1402*ms, Proc: node, Exe: nodeExe,
			ExePath: "/usr/bin/node", Endpoint: "1.2.3.4:443", Proto: 6, Bytes: 4100, Outcome: forensics.OutcomeAllowed},
	}
	f := &doc.Finding{
		Schema: doc.SchemaVersion, ID: 4821, Dataset: "ds-7f3a", Severity: doc.SeverityHigh,
		Sources: []doc.Source{doc.SourceRule}, Tags: []string{"credential-access", "exfiltration"},
		Title:   "node read 411 B of /home/alice/.ssh/id_ed25519, then sent 4100 B to 1.2.3.4:443",
		Episode: graph.Episode{ID: "ep-1", Root: npm, Start: t0, End: t0 + 1402*ms, Closed: "trigger"},
		Lineage: []string{"npm", "sh", "node"},
		Facts: []doc.Fact{
			{Text: "pid 4102: read 411 B of /home/alice/.ssh/id_ed25519", Outcome: forensics.OutcomeAllowed,
				Wall: recs[5].Wall, Evidence: []int64{6}},
			{Text: "pid 4102: attempted OPEN of /home/alice/.ssh/id_ed25519: denied (hook open_by_handle_at)",
				Outcome: forensics.OutcomeDenied, Wall: recs[6].Wall, Evidence: []int64{7}},
			{Text: "pid 4102: sent 4100 B to 1.2.3.4:443, 282 ms after the read", Outcome: forensics.OutcomeAllowed,
				Wall: recs[7].Wall, Evidence: []int64{6, 8}},
		},
		Reasons: []doc.Reason{{Source: doc.SourceRule, Detector: "secret-then-new-endpoint",
			Text:   "node (259:1838) never contacted 1.2.3.4:443 before",
			Window: doc.Window{From: t0 - 41*24*int64(time.Hour), To: t0}, Evidence: []int64{6, 8}}},
		Inferences: []doc.Inference{{Text: "Inference: likely credential exfiltration",
			Unverifiable: "payload content (TLS)", Evidence: []int64{6, 8}}},
		SuggestedRule: "[/home/alice/.ssh] deny /usr/bin/node",
		Graph:         *graph.Build(recs, nil),
	}
	for i := range recs {
		f.Episode.Records = append(f.Episode.Records, recs[i].ID)
		f.Timeline = append(f.Timeline, doc.TimelineEntry{Record: recs[i]})
	}
	return f
}

// tapBox taps the graph box i, away from its caret.
func tapBox(c *flowView, i int) {
	r := c.rect(i)
	c.Tapped(&fyne.PointEvent{Position: fyne.NewPos(r.x+r.w-4, r.mid())})
}

// boxOf is the box of e, -1 when none.
func boxOf(c *flowView, e *graph.Edge) int {
	return slices.IndexFunc(c.nodes(), func(n view.FlowNode) bool { return slices.Contains(n.Edges, e) })
}

func forensicsShell(t *testing.T, link *forensicsLink) (*shell, *forensicsPage) {
	t.Helper()
	a := test.NewApp()
	t.Cleanup(a.Quit)
	a.Settings().SetTheme(&appTheme{variant: theme.VariantDark})
	w := a.NewWindow("app-listener")
	s := newShell(a, w, &Options{Version: "dev"})
	s.syncBackground = true
	s.startBackend = func() (backendLink, error) { return link, nil }
	w.SetContent(s.view())
	w.Resize(fyne.NewSize(1280, 820))
	s.show(pageForensics)
	return s, s.forensics
}

// openSession opens the page's session (password confirmed) and selects the first finding.
func openSession(t *testing.T, s *shell, p *forensicsPage) {
	t.Helper()
	p.open()
	confirmOpen(t, s)
	if p.link == nil || len(p.list.Items()) == 0 {
		t.Fatalf("no session or findings: link=%v items=%d", p.link, len(p.list.Items()))
	}
	p.selectFinding(0)
	if p.cur == nil {
		t.Fatal("no finding loaded")
	}
}

func TestForensicsPage_AuthBeforeAnyFrame(t *testing.T) {
	link := newForensicsLink()
	s, p := forensicsShell(t, link)
	link.reqs = nil
	p.open()
	if ops := link.ops(); len(ops) != 0 {
		t.Fatalf("sent before the password: %v", ops)
	}
	confirmOpen(t, s)
	if ops := link.ops(); !slices.Equal(ops, []string{editbackend.OpAuth, editbackend.OpForensics}) {
		t.Fatalf("ops = %v", ops)
	}
	if fr := link.lastFrame(wire.OpFindingsLs); fr == nil {
		t.Fatal("no findings_ls after auth")
	}
	if got := p.list.Items(); len(got) != 2 || got[0].ID != 4821 {
		t.Fatalf("list = %d items", len(got))
	}
}

func TestForensicsPage_SortAndFilters(t *testing.T) {
	link := newForensicsLink()
	s, p := forensicsShell(t, link)
	openSession(t, s, p)
	p.sortSel.SetSelected(sortLabels[1])
	if fr := link.lastFrame(wire.OpFindingsLs); p.list.Sort() != view.SortScore || fr.Sort != wire.SortScore {
		t.Fatalf("the sort select asked for %+v", fr)
	}
	n := len(link.forensicsOps())
	p.sevSel.SetSelected("High or higher")
	if len(link.forensicsOps()) != n+1 {
		t.Fatal("a filter does not apply when it changes")
	}
	p.srcSel.SetSelected("Rules")
	p.verdictSel.SetSelected("Unmarked")
	p.datasetSel.SetSelected("Dataset ds-7f3a")
	p.resEntry.SetText("ssh")
	p.exeEntry.SetText("259:1838")
	p.exeEntry.OnSubmitted("")
	fr := link.lastFrame(wire.OpFindingsLs)
	if fr.Severity != doc.SeverityHigh || fr.Source != doc.SourceRule || fr.Resource != "ssh" || fr.Dataset != "ds-7f3a" ||
		fr.Exe != (forensics.InodeKey{Dev: 259, Ino: 1838}) || fr.VerdictFilter == nil || *fr.VerdictFilter != doc.VerdictNone {
		t.Fatalf("filter frame = %+v", fr)
	}
	if p.datasetSel.Selected != "Dataset ds-7f3a" {
		t.Fatalf("the list reset the dataset filter to %q", p.datasetSel.Selected)
	}
	n = len(link.forensicsOps())
	p.exeEntry.SetText("/usr/bin/node")
	p.applyFilter()
	if len(link.forensicsOps()) != n {
		t.Fatal("an exe path was sent as a filter: identity is dev:ino")
	}
}

func TestForensicsPage_LoadsMoreWithTheAppliedFilter(t *testing.T) {
	link := newForensicsLink()
	link.more = true
	s, p := forensicsShell(t, link)
	openSession(t, s, p) // the first finding is near the end: its page comes with it
	if got := len(p.list.Items()); got != 3 {
		t.Fatalf("%d findings, want both pages", got)
	}
	p.load()
	p.resEntry.SetText("typed, not applied")
	p.loadMore(1)
	fr := link.lastFrame(wire.OpFindingsLs)
	if fr.Before != 4790 || fr.Resource != "" {
		t.Fatalf("next page asked with %+v", fr)
	}
	if p.listNote.Text != "3 findings (1 high, 1 medium)" {
		t.Fatalf("note %q", p.listNote.Text)
	}
	n := len(link.forensicsOps())
	p.loadMore(2)
	if len(link.forensicsOps()) != n {
		t.Fatal("asked for a page after the last one")
	}
}

func TestForensicsPage_Groups(t *testing.T) {
	link := newForensicsLink()
	s, p := forensicsShell(t, link)
	openSession(t, s, p)
	p.showList()
	p.groupBtn.OnTapped()
	if fr := link.lastFrame(wire.OpFindingsLs); !fr.Grouped || p.list.Len() != 2 || !p.sortSel.Disabled() {
		t.Fatalf("grouped with %+v: %d rows", fr, p.list.Len())
	}
	if c := p.findingCell(0, 1); !strings.HasPrefix(c.text, "2x node read") {
		t.Fatalf("group row %q", c.text)
	}
	p.openRow(0)
	if fr := link.lastFrame(wire.OpFindingsLs); fr.Group == nil || *fr.Group != snapGroup || !p.groupBar.Visible() ||
		len(p.list.Items()) != 2 {
		t.Fatalf("opened a group with %+v", fr)
	}
	if bar, filters := p.groupBar.Position().Y, p.sortSel.Position().Y+p.sortSel.Size().Height; bar < filters {
		t.Fatalf("the group's bar at %v covers the filters, down to %v", bar, filters)
	}
	p.closeGroup()
	if p.groupBar.Visible() || !p.list.ShowsGroups() || p.list.Len() != 2 {
		t.Fatal("not back on the groups")
	}
	p.openRow(1) // a group of one is its finding
	if fr := link.lastFrame(wire.OpFinding); fr == nil || fr.Finding != 4790 {
		t.Fatalf("a group of one opened %+v", fr)
	}
	p.showList()
	p.groupBtn.OnTapped()
	if p.list.Grouped() || len(p.list.Items()) != 2 || p.sortSel.Disabled() {
		t.Fatal("ungrouping did not bring the findings back")
	}
}

func TestForensicsPage_GraphSelectPivotAndBack(t *testing.T) {
	link := newForensicsLink()
	s, p := forensicsShell(t, link)
	openSession(t, s, p)
	a := p.activity
	a.tabs.SelectIndex(a.graphTab)
	var denied *graph.Edge
	for _, e := range p.cur.Graph.Edges {
		if e.Outcome == forensics.OutcomeDenied {
			denied = e
		}
	}
	tapBox(a.graph.flow, boxOf(a.graph.flow, denied))
	if rows := a.insp.rows; len(rows) != 1 || rows[0].ID != 7 || rows[0].OutcomeText != "DENIED" {
		t.Fatalf("events of the denied open = %+v", rows)
	}
	if a.insp.title.Text != "/home/alice/.ssh/id_ed25519" || a.insp.title.Importance != widget.DangerImportance {
		t.Fatalf("side panel title %q", a.insp.title.Text)
	}
	if link.lastFrame(wire.OpPivot) != nil {
		t.Fatal("selecting an item started a pivot")
	}
	a.insp.pivot.OnTapped()
	if fr := link.lastFrame(wire.OpPivot); fr == nil || fr.Node != denied.Dst || fr.Dataset != "ds-7f3a" {
		t.Fatalf("pivot frame = %+v", fr)
	}
	if p.screen.Objects[0] != p.pivotRoot || len(p.pivot.events) != len(p.cur.Timeline) {
		t.Fatalf("pivot page: %d events", len(p.pivot.events))
	}
	p.showScreen(p.findingRoot)
	a.deselect()
	if !a.split.empty || a.graph.flow.selected != -1 || len(a.insp.rows) != 0 {
		t.Fatal("closing the side panel left its selection")
	}
}

func TestForensicsPage_EvidenceAndShowInGraph(t *testing.T) {
	link := newForensicsLink()
	s, p := forensicsShell(t, link)
	openSession(t, s, p)
	a, before := p.activity, len(link.forensicsOps())
	a.showEvidence("fact", []int64{6, 8})
	if len(a.insp.rows) != 2 || a.insp.rows[0].ID != 6 {
		t.Fatalf("evidence = %+v", a.insp.rows)
	}
	if len(link.forensicsOps()) != before {
		t.Fatal("evidence in the timeline was fetched again")
	}
	a.graph.flow.toggle(0)
	a.insp.show.OnTapped()
	sel := a.graph.flow.selected
	if a.tabs.SelectedIndex() != a.graphTab || sel < 0 || !slices.Contains(a.graph.flow.nodes()[sel].Events(), int64(6)) {
		t.Fatalf("show in graph selected box %d on tab %d", sel, a.tabs.SelectedIndex())
	}
	a.showEvidence("fact", []int64{6, 99})
	if fr := link.lastFrame(wire.OpRecords); fr == nil || !slices.Equal(fr.IDs, []int64{99}) {
		t.Fatalf("missing evidence not fetched: %+v", fr)
	}
}

func TestForensicsPage_TimelineFilter(t *testing.T) {
	s, p := forensicsShell(t, newForensicsLink())
	openSession(t, s, p)
	a := p.activity
	a.outcome.SetSelected(labelDenied)
	if len(a.events) != 1 || a.events[0].ID != 7 {
		t.Fatalf("denied events = %+v", a.events)
	}
	a.table.OnSelected(widget.TableCellID{Row: 0})
	if a.insp.title.Text != "/home/alice/.ssh/id_ed25519" || !strings.Contains(a.insp.info.Text, "open_by_handle_at") {
		t.Fatalf("side panel %q %q", a.insp.title.Text, a.insp.info.Text)
	}
	a.outcome.SetSelected(labelAllOutcomes)
	a.search.SetText("1.2.3.4")
	if len(a.events) != 1 || a.events[0].ID != 8 {
		t.Fatalf("search = %+v", a.events)
	}
}

func TestForensicsPage_PreviousNext(t *testing.T) {
	s, p := forensicsShell(t, newForensicsLink())
	openSession(t, s, p)
	if !p.prev.Disabled() || p.next.Disabled() {
		t.Fatal("at the first finding: Previous must be off and Next on")
	}
	n := len(p.list.Items())
	p.stepFinding(1)
	p.stepFinding(n) // past the end: ignored
	p.showList()
	if p.screen.Objects[0] != p.listRoot || p.findings.selected != 1 {
		t.Fatalf("back on the list at row %d", p.findings.selected)
	}
}

// An answer that arrives after a newer request took the pane, or after the session ended, is dropped.
func TestForensicsPage_StaleAnswersDropped(t *testing.T) {
	s, p := forensicsShell(t, newForensicsLink())
	openSession(t, s, p)
	ran := 0
	p.run(p.listPane, "old", func() { p.listPane.begin("new") }, func() { ran++ })
	if ran != 0 || !p.listPane.cover.Visible() {
		t.Fatal("an answer out of date was shown, or stopped the newer request's spinner")
	}
	p.listPane.cancel()
	p.run(p.listPane, "ends", func() { p.sess = nil }, func() { ran++ })
	if ran != 0 || p.listPane.cover.Visible() {
		t.Fatal("an answer came through after the session ended, or the spinner stayed")
	}
}

func TestForensicsPage_VerdictAndExport(t *testing.T) {
	link := newForensicsLink()
	s, p := forensicsShell(t, link)
	openSession(t, s, p)
	p.setVerdict(doc.VerdictMalicious)
	if fr := link.lastFrame(wire.OpVerdict); fr == nil || fr.Verdict != doc.VerdictMalicious || fr.Finding != 4821 {
		t.Fatalf("verdict frame = %+v", fr)
	}
	if p.cur.Verdict != doc.VerdictMalicious || p.list.Items()[0].Verdict != doc.VerdictMalicious {
		t.Fatal("verdict not shown")
	}
	if !p.unmark.Disabled() == (p.cur.Verdict == doc.VerdictNone) {
		t.Error("Unmark must be offered on a marked finding only")
	}
	p.unmark.OnTapped()
	if fr := link.lastFrame(wire.OpVerdict); fr.Verdict != doc.VerdictNone || p.cur.Verdict != doc.VerdictNone || !p.unmark.Disabled() {
		t.Fatalf("Unmark sent %+v, finding is %q", fr, p.cur.Verdict)
	}
	p.setVerdict(doc.VerdictMalicious)
	p.setVerdict(doc.VerdictIgnoreExe)
	if fr := link.lastFrame(wire.OpVerdict); fr.Verdict != doc.VerdictMalicious {
		t.Fatal("ignore-exe sent without confirmation")
	}
	confirmOpen(t, s)
	if fr := link.lastFrame(wire.OpVerdict); fr.Verdict != doc.VerdictIgnoreExe {
		t.Fatal("ignore-exe not sent after confirmation")
	}

	out := filepath.Join(t.TempDir(), "finding.html")
	p.exportTo("html", out)
	if fr := link.lastFrame(wire.OpReport); fr == nil || fr.Format != "html" || fr.Finding != 4821 {
		t.Fatalf("report frame = %+v", fr)
	}
	if b, err := os.ReadFile(out); err != nil || string(b) != "<html>finding html</html>" {
		t.Fatalf("export = %q %v", b, err)
	}
}

func TestForensicsPage_EndClosesTheBackend(t *testing.T) {
	link := newForensicsLink()
	s, p := forensicsShell(t, link)
	openSession(t, s, p)
	before := link.closes
	p.end()
	// The session's backend, then the overview's re-probe (the fake is both).
	if p.link != nil || link.closes != before+2 || p.cur != nil || len(p.list.Items()) != 0 {
		t.Fatalf("after end: link=%v closes=%d (was %d)", p.link, link.closes, before)
	}
}

func TestForensicsPage_IdleSessionCloses(t *testing.T) {
	link := newForensicsLink()
	s, p := forensicsShell(t, link)
	now := time.Now()
	p.now = func() time.Time { return now }
	openSession(t, s, p)
	wait := func(d time.Duration) {
		now = now.Add(d)
		p.checkIdle()
	}
	wait(8 * time.Minute)
	if p.link == nil || p.idleBar.Visible() {
		t.Fatal("warned or closed after 8 minutes")
	}
	wait(90 * time.Second)
	if p.link == nil || !p.idleBar.Visible() {
		t.Fatal("no warning in the last minute")
	}
	p.used()
	if p.idleBar.Visible() {
		t.Fatal("the warning stayed after use")
	}
	wait(8 * time.Minute)
	p.load() // a request
	wait(8 * time.Minute)
	p.activity.graph.flow.Scrolled(&fyne.ScrollEvent{}) // no request
	wait(8 * time.Minute)
	if p.link == nil {
		t.Fatal("closed while used")
	}
	before := link.closes
	p.setVerdict(doc.VerdictIgnoreExe) // its question is open when the session closes
	wait(2 * time.Minute)
	if p.link != nil || link.closes == before || p.cur != nil || len(p.list.Items()) != 0 {
		t.Fatalf("after 10 idle minutes: link=%v closes=%d cur=%v", p.link, link.closes, p.cur)
	}
	p.sendVerdict(doc.VerdictIgnoreExe)
	if link.lastFrame(wire.OpVerdict) != nil {
		t.Fatal("a verdict was sent on a closed session")
	}
}

func TestForensicsPage_ExportDataset(t *testing.T) {
	link := newForensicsLink()
	s, p := forensicsShell(t, link)
	openSession(t, s, p)
	if got := p.datasetToExport(); got != "ds-7f3a" {
		t.Fatalf("default dataset %q, want the selected finding's", got)
	}
	out := filepath.Join(t.TempDir(), "dataset.json")
	p.exportDatasetTo("ds-7f3a", "json", out)
	if fr := link.lastFrame(wire.OpReport); fr == nil || fr.Dataset != "ds-7f3a" || fr.Finding != 0 || fr.Format != "json" {
		t.Fatalf("report frame = %+v", fr)
	}
	if b, err := os.ReadFile(out); err != nil || string(b) != "<html>finding json</html>" {
		t.Fatalf("export = %q %v", b, err)
	}
}

func TestForensicsPage_ReviewRule(t *testing.T) {
	link := newForensicsLink()
	dir := t.TempDir()
	conf := "[watch \"" + dir + "\"]\nneed_encryption: false\n\"/usr/bin/true\"\n\"/usr/bin/false\"\n"
	link.finding.RuleEdits = []doc.RuleEdit{{Section: dir, Line: "/usr/bin/true"}}
	s, p := forensicsShell(t, link)
	openSession(t, s, p)
	if p.rule == nil || p.rule.Disabled() {
		t.Fatal("no Review rule button for a finding with a proposal")
	}
	editor := newFakeLink(true)
	editor.conf = conf
	s.startBackend = func() (backendLink, error) { return editor, nil }
	p.rule.OnTapped()
	if s.current != pageProtected {
		t.Fatalf("page %v is shown", s.current)
	}
	confirmOpen(t, s) // the password, asked again: this is another session
	if ops := editor.ops(); slices.Contains(ops, editbackend.OpConfigPut) || !slices.Contains(ops, editbackend.OpConfigGet) {
		t.Fatalf("before the diff was confirmed: %v", ops)
	}
	confirmOpen(t, s) // the diff
	put := editor.reqs[len(editor.reqs)-1]
	if put.Op != editbackend.OpConfigPut || string(put.Base) != conf ||
		strings.Contains(string(put.Data), "\n\"/usr/bin/true\"") || !strings.Contains(string(put.Data), "\n\"/usr/bin/false\"") {
		t.Fatalf("sent %s %s", put.Op, put.Data)
	}

	link.finding.RuleEdits = nil
	p.showFinding(link.finding)
	if !p.rule.Disabled() {
		t.Error("Review rule offered with nothing to review")
	}
}

func TestForensicsPage_ReviewRuleRefused(t *testing.T) {
	link := newForensicsLink()
	link.finding.RuleEdits = []doc.RuleEdit{{Section: "/nowhere", Line: "/usr/bin/true"}}
	s, p := forensicsShell(t, link)
	openSession(t, s, p)
	editor := newFakeLink(true)
	s.startBackend = func() (backendLink, error) { return editor, nil }
	p.rule.OnTapped()
	confirmOpen(t, s)
	if s.protect.link != nil || slices.Contains(editor.ops(), editbackend.OpConfigPut) {
		t.Errorf("a rule that no longer fits left the editor open: %v", editor.ops())
	}
}
