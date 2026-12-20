//go:build gui

package gui

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/test"
	"fyne.io/fyne/v2/theme"

	"github.com/Virgula0/app-listener/internal/editbackend"
	"github.com/Virgula0/app-listener/internal/forensics"
	"github.com/Virgula0/app-listener/internal/forensics/doc"
	"github.com/Virgula0/app-listener/internal/forensics/graph"
	"github.com/Virgula0/app-listener/internal/forensics/view"
	"github.com/Virgula0/app-listener/internal/forensics/wire"
)

// forensicsLink answers forensics frames from one finding (and records every request in fakeLink).
type forensicsLink struct {
	*fakeLink
	finding *doc.Finding
	closes  int
}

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

func (r gRect) center() fyne.Position { return fyne.NewPos(r.x+r.w/2, r.y+r.h/2) }

func (c *graphCanvas) boxOf(id graph.NodeID) *graphBox { return c.byNode[id] }

func (c *graphCanvas) chipOf(e *graph.Edge) *graphChip {
	for _, ch := range c.chips {
		if ch.edge == e {
			return ch
		}
	}
	return nil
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
	if p.list.Sort() != 1 {
		t.Fatal("sort select did not reorder the list")
	}
	p.sevSel.SetSelected(string(doc.SeverityHigh))
	p.srcSel.SetSelected(string(doc.SourceRule))
	p.verdictSel.SetSelected(verdictUnmarked)
	p.exeEntry.SetText("259:1838")
	p.resEntry.SetText("ssh")
	p.applyFilter()
	fr := link.lastFrame(wire.OpFindingsLs)
	if fr.Severity != doc.SeverityHigh || fr.Source != doc.SourceRule || fr.Resource != "ssh" ||
		fr.Exe != (forensics.InodeKey{Dev: 259, Ino: 1838}) || fr.VerdictFilter == nil || *fr.VerdictFilter != doc.VerdictNone {
		t.Fatalf("filter frame = %+v", fr)
	}
	n := len(link.forensicsOps())
	p.exeEntry.SetText("/usr/bin/node")
	p.applyFilter()
	if len(link.forensicsOps()) != n {
		t.Fatal("an exe path was sent as a filter: identity is dev:ino")
	}
}

func TestForensicsPage_TreeToggleAndGraph(t *testing.T) {
	s, p := forensicsShell(t, newForensicsLink())
	openSession(t, s, p)
	rows := p.tree.Rows()
	if len(rows) == 0 || rows[0].Kind != view.RowProc {
		t.Fatalf("tree rows = %+v", rows)
	}
	p.lineage.toggle(0)
	if len(p.tree.Rows()) != 1 {
		t.Fatalf("collapsed root still shows %d rows", len(p.tree.Rows()))
	}
	p.lineage.toggle(0)
	if len(p.tree.Rows()) != len(rows) {
		t.Fatal("expand did not restore the rows")
	}
	if len(p.graph.boxes) != len(p.cur.Graph.Nodes) || len(p.graph.chips) == 0 {
		t.Fatalf("graph: %d boxes for %d nodes, %d chips", len(p.graph.boxes), len(p.cur.Graph.Nodes), len(p.graph.chips))
	}
}

func TestForensicsPage_EdgeDrillDownAndNodePivot(t *testing.T) {
	link := newForensicsLink()
	s, p := forensicsShell(t, link)
	openSession(t, s, p)
	var denied *graph.Edge
	for _, e := range p.cur.Graph.Edges {
		if e.Outcome == forensics.OutcomeDenied {
			denied = e
		}
	}
	chip := p.graph.chipOf(denied)
	if chip == nil {
		t.Fatal("no chip for the denied edge")
	}
	p.graph.Tapped(&fyne.PointEvent{Position: chip.rect.center()})
	if len(p.drillRows) != 1 || p.drillRows[0].ID != 7 || p.drillRows[0].OutcomeText != "DENIED" {
		t.Fatalf("drill-down = %+v", p.drillRows)
	}

	nodeID := graph.ExeID(forensics.InodeKey{Dev: 259, Ino: 1838})
	box := p.graph.boxOf(nodeID)
	p.graph.Tapped(&fyne.PointEvent{Position: box.rect.center()})
	fr := link.lastFrame(wire.OpPivot)
	if fr == nil || fr.Node != nodeID || fr.Dataset != "ds-7f3a" {
		t.Fatalf("pivot frame = %+v", fr)
	}
	if p.pivot == nil || len(p.pivotRows) != len(p.cur.Timeline) {
		t.Fatalf("pivot = %+v", p.pivot)
	}
	p.closePivot()
	if p.pivot != nil {
		t.Fatal("back did not leave the pivot")
	}
}

func TestForensicsPage_ExplainEvidence(t *testing.T) {
	link := newForensicsLink()
	s, p := forensicsShell(t, link)
	openSession(t, s, p)
	before := len(link.forensicsOps())
	p.showEvidence("fact", []int64{6, 8})
	if len(p.drillRows) != 2 || p.drillRows[0].ID != 6 {
		t.Fatalf("evidence = %+v", p.drillRows)
	}
	if len(link.forensicsOps()) != before {
		t.Fatal("evidence in the timeline was fetched again")
	}
	p.showEvidence("fact", []int64{6, 99})
	if fr := link.lastFrame(wire.OpRecords); fr == nil || !slices.Equal(fr.IDs, []int64{99}) {
		t.Fatalf("missing evidence not fetched: %+v", fr)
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

// Every edge line runs through its own chip, also when the chip was moved below the straight
// line off another chip: a line passing under a chip never reads as that chip's edge.
func TestForensicsGraph_EdgesRunThroughTheirChips(t *testing.T) {
	s, p := forensicsShell(t, newForensicsLink())
	openSession(t, s, p)
	moved := 0
	for _, ch := range p.graph.chips {
		seg := ch.segments()
		mid := ch.rect.y + ch.rect.h/2
		if seg[0][0] != ch.from || seg[1][1] != ch.to ||
			seg[0][1] != fyne.NewPos(ch.rect.x, mid) || seg[1][0] != fyne.NewPos(ch.rect.x+ch.rect.w, mid) {
			t.Fatalf("chip %q: segments %v do not run through it (%+v)", ch.text, seg, ch.rect)
		}
		if mid != (ch.from.Y+ch.to.Y)/2 {
			moved++
		}
	}
	if moved == 0 {
		t.Fatal("fixture has no chip moved off its straight line: the test proves nothing")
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
