package tui

import (
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/Virgula0/app-listener/internal/forensics/doc"
	"github.com/Virgula0/app-listener/internal/forensics/graph"
	"github.com/Virgula0/app-listener/internal/forensics/store"
	"github.com/Virgula0/app-listener/internal/forensics/view"
	"github.com/Virgula0/app-listener/internal/forensics/wire"
)

func newTestForensics(t *testing.T, c *fakeForensics, opts ForensicsOptions) tea.Model {
	t.Helper()
	m := NewForensicsModel(view.NewSession(c, opts.Mirror), opts)
	m = runCmds(t, m, m.Init())
	return drive(t, m, tea.WindowSizeMsg{Width: 160, Height: 60})
}

// selectLine moves the cursor with the arrow keys to the first line of the current pane that
// contains sub.
func selectLine(t *testing.T, m tea.Model, sub string) tea.Model {
	t.Helper()
	fm := m.(*forensicsModel)
	lines, cur := fm.paneLines()
	want := slices.IndexFunc(lines, func(l string) bool { return strings.Contains(l, sub) })
	if want < 0 {
		t.Fatalf("no line contains %q:\n%s", sub, strings.Join(lines, "\n"))
	}
	for ; cur < want; cur++ {
		m = drive(t, m, key("down"))
	}
	for ; cur > want; cur-- {
		m = drive(t, m, key("up"))
	}
	if _, got := m.(*forensicsModel).paneLines(); got != want {
		t.Fatalf("cursor at %d, want %d", got, want)
	}
	return m
}

func openStealer(t *testing.T, c *fakeForensics, opts ForensicsOptions) tea.Model {
	t.Helper()
	m := newTestForensics(t, c, opts)
	m = selectLine(t, m, "node: read 411 B")
	return drive(t, m, key("enter"))
}

func TestForensicsModel_ListSortAndFilter(t *testing.T) {
	c := stealerDaemon()
	m := newTestForensics(t, c, ForensicsOptions{Dataset: "ds1"})
	if want := (&wire.Request{Op: wire.OpFindingsLs, Dataset: "ds1", Limit: view.PageSize}); !reflect.DeepEqual(c.reqs, []*wire.Request{want}) {
		t.Fatalf("init sent %+v", c.reqs)
	}
	order := func() []string {
		lines, _ := m.(*forensicsModel).paneLines()
		var out []string
		for _, l := range lines {
			for _, title := range []string{"node: read", "model finding", "old finding"} {
				if strings.Contains(l, title) {
					out = append(out, title)
				}
			}
		}
		return out
	}
	if got := order(); !reflect.DeepEqual(got, []string{"node: read", "model finding", "old finding"}) {
		t.Fatalf("time order %v", got)
	}
	m = drive(t, m, key("s"))
	if got := order(); !reflect.DeepEqual(got, []string{"model finding", "old finding", "node: read"}) {
		t.Fatalf("score order %v", got)
	}
	if !strings.Contains(viewOf(m), "p99.7") {
		t.Fatalf("model percentile missing:\n%s", viewOf(m))
	}

	m = drive(t, m, append(append([]tea.Msg{key("/")},
		typed("severity=high source=rule exe=259:1838 resource=ssh verdict=unmarked")...), key("enter"))...)
	unmarked := doc.VerdictNone
	want := &wire.Request{Op: wire.OpFindingsLs, Dataset: "ds1", Severity: doc.SeverityHigh, Source: doc.SourceRule,
		Exe: fExeNode, Resource: "ssh", VerdictFilter: &unmarked, Limit: view.PageSize}
	want.Sort = wire.SortScore // the order stays
	if len(c.reqs) != 3 || !reflect.DeepEqual(c.reqs[2], want) {
		t.Fatalf("filter sent %+v, want %+v", c.reqs[len(c.reqs)-1], want)
	}
	if !strings.Contains(viewOf(m), "severity=high") {
		t.Fatalf("active filter not shown:\n%s", viewOf(m))
	}

	m = drive(t, m, append(append([]tea.Msg{key("/")}, typed("severity=bogus")...), key("enter"))...)
	if len(c.reqs) != 3 {
		t.Fatalf("a bad filter was sent: %+v", c.reqs[len(c.reqs)-1])
	}
	if !strings.Contains(viewOf(m), "bogus") {
		t.Fatalf("bad filter not reported:\n%s", viewOf(m))
	}
}

func TestForensicsModel_OpenFindingFromFlag(t *testing.T) {
	c := stealerDaemon()
	m := newTestForensics(t, c, ForensicsOptions{Finding: 4821})
	// The two requests run concurrently: either may be first.
	i := slices.Index(c.ops(), wire.OpFinding)
	if got := c.ops(); len(got) != 2 || !slices.Contains(got, wire.OpFindingsLs) || i < 0 || c.reqs[i].Finding != 4821 {
		t.Fatalf("sent %v", got)
	}
	if !strings.Contains(viewOf(m), "finding 4821") {
		t.Fatalf("finding page not open:\n%s", viewOf(m))
	}
}

func TestForensicsModel_TreeToggleAndOutcome(t *testing.T) {
	m := openStealer(t, stealerDaemon(), ForensicsOptions{})
	all, _ := m.(*forensicsModel).paneLines()
	m = selectLine(t, m, "/usr/bin/sh")
	m = drive(t, m, key("space"))
	folded, _ := m.(*forensicsModel).paneLines()
	if len(folded) >= len(all) {
		t.Fatalf("collapse kept %d of %d lines", len(folded), len(all))
	}
	if slices.ContainsFunc(folded, func(l string) bool { return strings.Contains(l, "1.2.3.4:443") }) {
		t.Fatalf("collapsed subtree still shows node's send:\n%s", strings.Join(folded, "\n"))
	}
	m = drive(t, m, key("space"))
	if again, _ := m.(*forensicsModel).paneLines(); len(again) != len(all) {
		t.Fatalf("expand restored %d of %d lines", len(again), len(all))
	}
	m = drive(t, m, key("-"))
	if roots, _ := m.(*forensicsModel).paneLines(); len(roots) != 1 {
		t.Fatalf("collapse all left %d lines", len(roots))
	}
	m = drive(t, m, key("+"))
	denied := linesWith(viewOf(m), "open_by_handle_at")
	if len(denied) == 0 || !strings.Contains(denied[0], "DENIED") {
		t.Fatalf("denied edge not marked denied: %q", denied)
	}
	if read := linesWith(viewOf(m), "READ"); len(read) == 0 || strings.Contains(read[0], "DENIED") {
		t.Fatalf("allowed read marked denied: %q", read)
	}
}

func TestForensicsModel_PivotOnSelectedNode(t *testing.T) {
	c := stealerDaemon()
	m := openStealer(t, c, ForensicsOptions{})
	m = selectLine(t, m, "READ")
	m = drive(t, m, key("p"))
	last := c.reqs[len(c.reqs)-1]
	if last.Op != wire.OpPivot || last.Node != graph.FileID(fKeyFile) || last.Dataset != "ds1" {
		t.Fatalf("pivot sent %+v", last)
	}
	v := viewOf(m)
	if !strings.Contains(v, "pivot") || !strings.Contains(v, "/home/u/.ssh/id_ed25519") {
		t.Fatalf("pivot page:\n%s", v)
	}
	m = drive(t, m, key("tab"))
	if !strings.Contains(viewOf(m), "SEND") {
		t.Fatalf("pivot records tab lacks the send:\n%s", viewOf(m))
	}
	m = drive(t, m, key("esc"))
	if !strings.Contains(viewOf(m), "finding 4821") {
		t.Fatalf("esc did not go back to the finding:\n%s", viewOf(m))
	}
}

func TestForensicsModel_DrillEdgeToEvents(t *testing.T) {
	c := stealerDaemon()
	m := openStealer(t, c, ForensicsOptions{})
	m = selectLine(t, m, "READ")
	m = drive(t, m, key("enter"))
	last := c.reqs[len(c.reqs)-1]
	if last.Op != wire.OpRecords || !reflect.DeepEqual(last.IDs, []int64{6}) || last.Dataset != "ds1" {
		t.Fatalf("drill sent %+v", last)
	}
	rows := linesWith(viewOf(m), "pid 12")
	if len(rows) != 1 || !strings.Contains(rows[0], "411 B") || !strings.Contains(rows[0], "allowed") {
		t.Fatalf("drill rows %q:\n%s", rows, viewOf(m))
	}
}

func TestForensicsModel_Timeline(t *testing.T) {
	m := openStealer(t, stealerDaemon(), ForensicsOptions{})
	m = drive(t, m, key("tab"))
	v := viewOf(m)
	read, denied, send := strings.Index(v, "READ"), strings.Index(v, "open_by_handle_at"), strings.Index(v, "SEND")
	if read < 0 || denied < read || send < denied {
		t.Fatalf("timeline not in time order (read %d, denied %d, send %d):\n%s", read, denied, send, v)
	}
	if rows := linesWith(v, "open_by_handle_at"); !strings.Contains(rows[0], "DENIED") {
		t.Fatalf("denied event row %q", rows[0])
	}
}

func TestForensicsModel_ExplainEvidence(t *testing.T) {
	c := stealerDaemon()
	m := openStealer(t, c, ForensicsOptions{})
	m = drive(t, m, key("tab"), key("tab"))
	v := viewOf(m)
	for _, title := range []string{view.BlockFacts, view.BlockReasons, view.BlockInferences} {
		if !strings.Contains(v, title) {
			t.Fatalf("explain lacks %q:\n%s", title, v)
		}
	}
	sent := len(c.reqs)
	m = selectLine(t, m, "never contacted")
	m = drive(t, m, key("enter"))
	if len(c.reqs) != sent {
		t.Fatalf("evidence in the timeline was fetched: %+v", c.reqs[sent:])
	}
	v = viewOf(m)
	if !strings.Contains(v, "411 B") || !strings.Contains(v, "4100 B") {
		t.Fatalf("evidence rows:\n%s", v)
	}
	m = drive(t, m, key("esc"))
	m = selectLine(t, m, "likely credential exfiltration")
	drive(t, m, key("enter"))
	last := c.reqs[len(c.reqs)-1]
	if last.Op != wire.OpRecords || !reflect.DeepEqual(last.IDs, []int64{99}) {
		t.Fatalf("missing evidence sent %+v", last)
	}
}

func TestForensicsModel_BenignSaysWhatItDoes(t *testing.T) {
	m := drive(t, openStealer(t, stealerDaemon(), ForensicsOptions{}), key("v"), key("b"))
	if out := viewOf(m); !strings.Contains(out, "marked benign: the same behavior is counted") {
		t.Errorf("no word on what benign does:\n%s", out)
	}
}

func TestForensicsModel_Verdict(t *testing.T) {
	c := stealerDaemon()
	m := openStealer(t, c, ForensicsOptions{})
	m = drive(t, m, key("v"), key("m"))
	last := c.reqs[len(c.reqs)-1]
	if last.Op != wire.OpVerdict || last.Finding != 4821 || last.Verdict != doc.VerdictMalicious {
		t.Fatalf("verdict sent %+v", last)
	}
	if !strings.Contains(viewOf(m), "malicious") {
		t.Fatalf("verdict not shown:\n%s", viewOf(m))
	}
	m = drive(t, m, key("esc"))
	if rows := linesWith(viewOf(m), "node: read"); len(rows) == 0 || !strings.Contains(rows[0], "malicious") {
		t.Fatalf("list row not updated: %q", rows)
	}
}

func TestForensicsModel_Export(t *testing.T) {
	c := stealerDaemon()
	var gotPath string
	var gotData []byte
	opts := ForensicsOptions{Export: func(path string, data []byte) error {
		gotPath, gotData = path, data
		return nil
	}}
	m := openStealer(t, c, opts)
	m = drive(t, m, append(append([]tea.Msg{key("e")}, typed("html /root/f.html")...), key("enter"))...)
	last := c.reqs[len(c.reqs)-1]
	if last.Op != wire.OpReport || last.Finding != 4821 || last.Format != "html" {
		t.Fatalf("export sent %+v", last)
	}
	if gotPath != "/root/f.html" || string(gotData) != "<html>report</html>" {
		t.Fatalf("export wrote %q %q", gotPath, gotData)
	}
	if !strings.Contains(viewOf(m), "/root/f.html") {
		t.Fatalf("export not confirmed:\n%s", viewOf(m))
	}

	sent := len(c.reqs)
	m = drive(t, m, append(append([]tea.Msg{key("e")}, typed("pdf /root/f.pdf")...), key("enter"))...)
	if len(c.reqs) != sent {
		t.Fatalf("a bad format was sent: %+v", c.reqs[sent:])
	}
	opts.Export = func(string, []byte) error { return errors.New("symlink refused") }
	m = openStealer(t, stealerDaemon(), opts)
	m = drive(t, m, append(append([]tea.Msg{key("e")}, typed("csv /tmp/x")...), key("enter"))...)
	if !strings.Contains(viewOf(m), "symlink refused") {
		t.Fatalf("write error not shown:\n%s", viewOf(m))
	}
}

func TestForensicsModel_ReadOnlyMirror(t *testing.T) {
	c := stealerDaemon()
	m := openStealer(t, c, ForensicsOptions{Mirror: true})
	sent := len(c.reqs)
	m = drive(t, m, key("v"), key("m"))
	m = drive(t, m, append(append([]tea.Msg{key("e")}, typed("html /root/f.html")...), key("enter"))...)
	if len(c.reqs) != sent {
		t.Fatalf("the read-only view sent %+v", c.reqs[sent:])
	}
	if !strings.Contains(viewOf(m), "read-only") {
		t.Fatalf("read-only refusal not shown:\n%s", viewOf(m))
	}
	for _, k := range []string{"q", "ctrl+c"} {
		if _, cmd := m.Update(key(k)); cmd != nil {
			if _, quit := cmd().(tea.QuitMsg); quit {
				t.Fatalf("%s quit the mirror", k)
			}
		}
	}
}

func TestForensicsModel_LocalQuits(t *testing.T) {
	m := newTestForensics(t, stealerDaemon(), ForensicsOptions{})
	_, cmd := m.Update(key("q"))
	if cmd == nil {
		t.Fatal("q returned no command")
	}
	if _, quit := cmd().(tea.QuitMsg); !quit {
		t.Fatal("q did not quit")
	}
}

func TestForensicsModel_SanitizesDaemonText(t *testing.T) {
	c := stealerDaemon()
	inner := c.reply
	c.reply = func(req *wire.Request) (*wire.Response, error) {
		resp, err := inner(req)
		if resp != nil {
			for _, f := range resp.Findings {
				if f.ID == 4821 {
					f.Title = "evil\x1b]0;pwned\x07\x1b[2J\nforged line"
				}
			}
			resp.Notes = []string{"note\x1b[31m red"}
		}
		return resp, err
	}
	m := newTestForensics(t, c, ForensicsOptions{})
	v := viewOf(m)
	if strings.Contains(v, "\x1b]") || strings.Contains(v, "\x07") || strings.Contains(v, "\x1b[2J") || strings.Contains(v, "\x1b[31m") {
		t.Fatalf("control sequences reached the view: %q", v)
	}
	if len(linesWith(v, "forged line")) == 0 || len(linesWith(v, "forged line")[0]) == len("forged line") {
		t.Fatalf("a line break in a title split the row: %q", v)
	}
}

func TestForensicsModel_ExportDataset(t *testing.T) {
	c := stealerDaemon()
	var gotPath string
	opts := ForensicsOptions{Export: func(path string, _ []byte) error {
		gotPath = path
		return nil
	}}
	m := newTestForensics(t, c, opts)
	m = selectLine(t, m, "node: read 411 B")
	m = drive(t, m, append(append([]tea.Msg{key("e")}, typed("json /root/ds.json")...), key("enter"))...)
	last := c.reqs[len(c.reqs)-1]
	if last.Op != wire.OpReport || last.Dataset != "ds1" || last.Finding != 0 || last.Format != "json" {
		t.Fatalf("dataset export sent %+v", last)
	}
	if gotPath != "/root/ds.json" || !strings.Contains(viewOf(m), "dataset ds1") {
		t.Fatalf("export wrote %q:\n%s", gotPath, viewOf(m))
	}

	mirror := stealerDaemon()
	m = newTestForensics(t, mirror, ForensicsOptions{Mirror: true})
	sent := len(mirror.reqs)
	m = drive(t, m, append(append([]tea.Msg{key("e")}, typed("json /root/ds.json")...), key("enter"))...)
	if len(mirror.reqs) != sent || !strings.Contains(viewOf(m), "read-only") {
		t.Fatalf("the mirror exported: %+v\n%s", mirror.reqs[sent:], viewOf(m))
	}
}

func TestForensicsModel_LoadsMoreNearTheEnd(t *testing.T) {
	const total = 2*view.PageSize + 5
	c := &fakeForensics{}
	c.reply = func(req *wire.Request) (*wire.Response, error) {
		top := int64(total)
		if req.Before != 0 {
			top = req.Before - 1
		}
		resp := &wire.Response{Tally: &store.Tally{Total: total, Severities: map[doc.Severity]int{doc.SeverityLow: total}}}
		for id := top; id > 0 && len(resp.Findings) < req.Limit; id-- {
			resp.Findings = append(resp.Findings, &doc.Finding{ID: id, Severity: doc.SeverityLow, Title: "t"})
		}
		resp.More = top > int64(req.Limit)
		return resp, nil
	}
	m := newTestForensics(t, c, ForensicsOptions{})
	if len(c.reqs) != 1 || !strings.Contains(viewOf(m), "200 of 405 findings (405 low)") {
		t.Fatalf("%d requests:\n%s", len(c.reqs), viewOf(m))
	}
	for range 40 { // more than it takes
		m = drive(t, m, tea.KeyMsg{Type: tea.KeyPgDown})
	}
	if len(c.reqs) != 3 {
		t.Fatalf("%d requests for three pages", len(c.reqs))
	}
	fm := m.(*forensicsModel)
	if items := fm.list.Items(); len(items) != total || fm.listCursor != total-1 || items[total-1].ID != 1 {
		t.Fatalf("%d findings, cursor %d", len(items), fm.listCursor)
	}
	if v := viewOf(m); !strings.Contains(v, "405 findings (405 low)") || strings.Contains(v, " of 405") {
		t.Fatalf("summary once all are loaded:\n%s", v)
	}
}

func TestForensicsModel_GroupsOpenAndClose(t *testing.T) {
	c := stealerDaemon()
	inner := c.reply
	key1 := store.GroupKey{Detector: "secret-then-new-endpoint", Exe: fExeNode}
	c.reply = func(req *wire.Request) (*wire.Response, error) {
		if !req.Grouped {
			return inner(req)
		}
		fs := fListFindings()
		return &wire.Response{GroupTotal: 2, Groups: []store.FindingGroup{
			{Key: store.GroupKey{Detector: "x"}, IDs: []int64{7}, Unmarked: 1, Severity: doc.SeverityHigh, Newest: fs[1]},
			{Key: key1, IDs: []int64{3, 4821}, Unmarked: 2, Severity: doc.SeverityHigh, Newest: fs[0]},
		}}, nil
	}
	m := newTestForensics(t, c, ForensicsOptions{})
	m = drive(t, m, key("g"))
	if last := c.reqs[len(c.reqs)-1]; !last.Grouped || last.Limit != view.GroupLimit {
		t.Fatalf("g sent %+v", last)
	}
	m = selectLine(t, m, "2x node: read")
	m = drive(t, m, key("enter"))
	if last := c.reqs[len(c.reqs)-1]; last.Op != wire.OpFindingsLs || last.Grouped || last.Group == nil || *last.Group != key1 {
		t.Fatalf("opening a group sent %+v", last)
	}
	if v := viewOf(m); !strings.Contains(v, "findings like node: read") || !strings.Contains(v, "old finding") {
		t.Fatalf("opened group:\n%s", v)
	}
	m = drive(t, m, key("esc"))
	if lines, cur := m.(*forensicsModel).paneLines(); len(lines) != 2 || cur != 1 {
		t.Fatalf("esc left %d lines, cursor %d", len(lines), cur)
	}
	m = drive(t, m, key("up"), key("enter")) // a group of one is its finding
	if last := c.reqs[len(c.reqs)-1]; last.Op != wire.OpFinding || last.Finding != 7 {
		t.Fatalf("opening a group of one sent %+v", last)
	}
	m = drive(t, m, key("esc"), key("g"))
	if lines, _ := m.(*forensicsModel).paneLines(); len(lines) != 3 {
		t.Fatalf("ungrouped to %d lines", len(lines))
	}
}

func TestForensicsModel_AppliesRule(t *testing.T) {
	c := stealerDaemon()
	f := fStealerFinding()
	f.SuggestedRule, f.RuleEdits = "node never used it.", []doc.RuleEdit{{Section: "/s", Line: "/usr/bin/node"}}
	inner := c.reply
	c.reply = func(req *wire.Request) (*wire.Response, error) {
		if req.Op == wire.OpFinding {
			g := *f
			return &wire.Response{Finding: &g}, nil
		}
		return inner(req)
	}
	applied, fail := 0, error(nil)
	opts := ForensicsOptions{Rule: func(edits []doc.RuleEdit) (string, func() error, error) {
		if len(edits) != 1 || edits[0].Line != "/usr/bin/node" {
			t.Errorf("edits = %+v", edits)
		}
		return "@@ -1 +1 @@\n-\"/usr/bin/node\"\x1b[2J\n", func() error { applied++; return fail }, nil
	}}
	m := drive(t, openStealer(t, c, opts), key("a"))
	if v := viewOf(m); !strings.Contains(v, `-"/usr/bin/node"`) || strings.Contains(v, "\x1b[2J") || applied != 0 {
		t.Fatalf("the diff is not up for review (applied %d):\n%s", applied, v)
	}
	m = drive(t, m, key("esc"))
	if m = drive(t, m, key("y")); applied != 0 {
		t.Fatal("applied after going back")
	}
	fail = errors.New("the reload failed")
	m = drive(t, m, key("a"), key("y"))
	if v := viewOf(m); applied != 1 || !strings.Contains(v, "the reload failed") {
		t.Fatalf("a failure isn't shown (applied %d):\n%s", applied, v)
	}
	fail = nil
	f.SuggestedRule, f.RuleEdits = "", nil // the daemon's answer from now on
	m = drive(t, m, key("y"))
	if v := viewOf(m); applied != 2 || !strings.Contains(v, "reloaded") || strings.Contains(v, "@@ -1") {
		t.Fatalf("after applying (%d):\n%s", applied, v)
	}
	if m = drive(t, m, key("a")); applied != 2 || !strings.Contains(viewOf(m), "no rule") {
		t.Fatalf("a finding without a proposal:\n%s", viewOf(m))
	}

	f.SuggestedRule, f.RuleEdits = "node never used it.", []doc.RuleEdit{{Section: "/s", Line: "/usr/bin/node"}}
	mirror := drive(t, openStealer(t, c, ForensicsOptions{Mirror: true}), key("a"), key("y"))
	if v := viewOf(mirror); applied != 2 || !strings.Contains(v, "read-only") {
		t.Fatalf("the mirror (applied %d):\n%s", applied, v)
	}
}

func TestForensicsModel_VerdictUpdatesExplain(t *testing.T) {
	c := stealerDaemon()
	f := fStealerFinding()
	f.SuggestedRule = "node never used it."
	c.reply = func(req *wire.Request) (*wire.Response, error) {
		g := *f
		if req.Op == wire.OpVerdict {
			g.Verdict, g.SuggestedRule = req.Verdict, ""
		}
		return &wire.Response{Finding: &g, Findings: []*doc.Finding{&g}}, nil
	}
	m := drive(t, openStealer(t, c, ForensicsOptions{}), key("tab"), key("tab"))
	if !strings.Contains(viewOf(m), "never used it") {
		t.Fatalf("no proposal:\n%s", viewOf(m))
	}
	if m = drive(t, m, key("v"), key("b")); strings.Contains(viewOf(m), "never used it") {
		t.Fatalf("a proposal the verdict withdrew is still shown:\n%s", viewOf(m))
	}
}
