package tui

import (
	"strings"
	"sync"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/Virgula0/app-listener/internal/forensics"
	"github.com/Virgula0/app-listener/internal/forensics/doc"
	"github.com/Virgula0/app-listener/internal/forensics/graph"
	"github.com/Virgula0/app-listener/internal/forensics/wire"
)

const (
	ft0 = int64(1_800_000_000_000_000_000)
	fms = int64(time.Millisecond)
)

var (
	fProcNpm  = forensics.ProcKey{BootID: "b", PID: 10, StartTime: 1}
	fProcSh   = forensics.ProcKey{BootID: "b", PID: 11, StartTime: 2}
	fProcNode = forensics.ProcKey{BootID: "b", PID: 12, StartTime: 3}
	fExeNode  = forensics.InodeKey{Dev: 259, Ino: 1838}
	fKeyFile  = forensics.InodeKey{Dev: 259, Ino: 77}
)

type fakeForensics struct {
	mu    sync.Mutex
	reqs  []*wire.Request
	reply func(*wire.Request) (*wire.Response, error)
}

func (c *fakeForensics) Do(req *wire.Request) (*wire.Response, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.reqs = append(c.reqs, req)
	if c.reply == nil {
		return &wire.Response{}, nil
	}
	return c.reply(req)
}

func (c *fakeForensics) ops() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]string, len(c.reqs))
	for i, r := range c.reqs {
		out[i] = r.Op
	}
	return out
}

// fStealerRecords: npm forks sh forks node; node reads the key, is denied an open, then sends.
func fStealerRecords() []forensics.Record {
	lin := func(id int64, op string, at int64, p, parent forensics.ProcKey, exe forensics.InodeKey, path string) forensics.Record {
		return forensics.Record{ID: id, Kind: forensics.KindLineage, Op: op, Wall: ft0 + at*fms, Proc: p,
			Parent: parent, Exe: exe, ExePath: path, Comm: path[len(path)-4:], Outcome: forensics.OutcomeAllowed}
	}
	npmExe, shExe := forensics.InodeKey{Dev: 259, Ino: 9}, forensics.InodeKey{Dev: 259, Ino: 8}
	recs := []forensics.Record{
		lin(1, "EXEC", 0, fProcNpm, forensics.ProcKey{}, npmExe, "/usr/bin/npm"),
		lin(2, "FORK", 10, fProcSh, fProcNpm, npmExe, "/usr/bin/npm"),
		lin(3, "EXEC", 11, fProcSh, forensics.ProcKey{}, shExe, "/usr/bin/sh"),
		lin(4, "FORK", 20, fProcNode, fProcSh, shExe, "/usr/bin/sh"),
		lin(5, "EXEC", 21, fProcNode, forensics.ProcKey{}, fExeNode, "/usr/bin/node"),
	}
	read := forensics.Record{ID: 6, Kind: forensics.KindGuard, Op: "READ", Wall: ft0 + 120*fms, Proc: fProcNode,
		Exe: fExeNode, ExePath: "/usr/bin/node", File: fKeyFile, Path: "/home/u/.ssh/id_ed25519", Resource: "ssh",
		Bytes: 411, Outcome: forensics.OutcomeAllowed}
	denied := read
	denied.ID, denied.Op, denied.Wall, denied.Bytes, denied.Outcome, denied.Hook =
		7, "OPEN", ft0+150*fms, 0, forensics.OutcomeDenied, "open_by_handle_at"
	send := forensics.Record{ID: 8, Kind: forensics.KindNet, Op: "SEND", Wall: ft0 + 402*fms, Proc: fProcNode,
		Exe: fExeNode, ExePath: "/usr/bin/node", Endpoint: "1.2.3.4:443", Proto: 6, Bytes: 4100,
		Outcome: forensics.OutcomeAllowed}
	return append(recs, read, denied, send)
}

func fStealerFinding() *doc.Finding {
	recs := fStealerRecords()
	f := &doc.Finding{
		Schema: doc.SchemaVersion, ID: 4821, Dataset: "ds1", Severity: doc.SeverityHigh,
		Sources: []doc.Source{doc.SourceRule}, Title: "node: read 411 B of /home/u/.ssh/id_ed25519",
		Episode: graph.Episode{ID: "ep-1", Root: fProcNpm, Start: ft0, End: ft0 + 402*fms},
		Lineage: []string{"npm", "sh", "node"},
		Facts: []doc.Fact{
			{Text: "pid 12: read 411 B of /home/u/.ssh/id_ed25519", Outcome: forensics.OutcomeAllowed, Wall: recs[5].Wall, Evidence: []int64{6}},
			{Text: "pid 12: attempted OPEN of /home/u/.ssh/id_ed25519: denied", Outcome: forensics.OutcomeDenied, Wall: recs[6].Wall, Evidence: []int64{7}},
		},
		Reasons: []doc.Reason{{Source: doc.SourceRule, Detector: "secret-then-new-endpoint",
			Text: "never contacted 1.2.3.4:443 before", Evidence: []int64{6, 8}}},
		Inferences: []doc.Inference{{Text: "Inference: likely credential exfiltration", Unverifiable: "payload content (TLS)", Evidence: []int64{99}}},
		Graph:      *graph.Build(recs, nil),
	}
	for i := range recs {
		f.Episode.Records = append(f.Episode.Records, recs[i].ID)
		f.Timeline = append(f.Timeline, doc.TimelineEntry{Record: recs[i]})
	}
	return f
}

// fListFindings: three listed findings; 4821 is the newest, 7 scores highest.
func fListFindings() []*doc.Finding {
	a := fStealerFinding()
	b := &doc.Finding{ID: 7, Dataset: "ds1", Severity: doc.SeverityMedium, Score: 0.997,
		Sources: []doc.Source{doc.SourceModel}, Title: "model finding", Episode: graph.Episode{Start: ft0 - 10*fms}}
	c := &doc.Finding{ID: 3, Dataset: "ds1", Severity: doc.SeverityLow, Score: 0.2,
		Sources: []doc.Source{doc.SourceModel}, Title: "old finding", Episode: graph.Episode{Start: ft0 - 20*fms}}
	return []*doc.Finding{a, b, c}
}

// stealerDaemon answers like the daemon over the fixture; tests override single ops.
func stealerDaemon() *fakeForensics {
	c := &fakeForensics{}
	c.reply = func(req *wire.Request) (*wire.Response, error) {
		switch req.Op {
		case wire.OpFindingsLs:
			fs := fListFindings()
			if req.Sort == wire.SortScore {
				fs = []*doc.Finding{fs[1], fs[2], fs[0]}
			}
			return &wire.Response{Findings: fs}, nil
		case wire.OpFinding:
			return &wire.Response{Finding: fStealerFinding()}, nil
		case wire.OpVerdict:
			f := fStealerFinding()
			f.Verdict = req.Verdict
			return &wire.Response{Finding: f}, nil
		case wire.OpReport:
			return &wire.Response{Report: []byte("<html>report</html>")}, nil
		case wire.OpRecords:
			var out []forensics.Record
			for _, r := range fStealerRecords() {
				for _, id := range req.IDs {
					if r.ID == id {
						out = append(out, r)
					}
				}
			}
			return &wire.Response{Records: out}, nil
		case wire.OpPivot:
			recs := fStealerRecords()[5:]
			return &wire.Response{Records: recs, Graph: graph.Build(recs, nil)}, nil
		}
		return &wire.Response{}, nil
	}
	return c
}

// drive feeds msgs to m, running every returned command to completion synchronously.
func drive(t *testing.T, m tea.Model, msgs ...tea.Msg) tea.Model {
	t.Helper()
	for _, msg := range msgs {
		var cmd tea.Cmd
		m, cmd = m.Update(msg)
		m = runCmds(t, m, cmd)
	}
	return m
}

func runCmds(t *testing.T, m tea.Model, cmd tea.Cmd) tea.Model {
	t.Helper()
	queue := []tea.Cmd{cmd}
	for steps := 0; len(queue) > 0; steps++ {
		if steps > 100 {
			t.Fatal("command loop did not settle")
		}
		c := queue[0]
		queue = queue[1:]
		if c == nil {
			continue
		}
		switch msg := c().(type) {
		case nil:
		case tea.BatchMsg:
			queue = append(queue, msg...)
		case tea.QuitMsg:
			return m
		default:
			var next tea.Cmd
			m, next = m.Update(msg)
			queue = append(queue, next)
		}
	}
	return m
}

func key(s string) tea.KeyMsg {
	switch s {
	case "enter":
		return tea.KeyMsg{Type: tea.KeyEnter}
	case "esc":
		return tea.KeyMsg{Type: tea.KeyEsc}
	case "tab":
		return tea.KeyMsg{Type: tea.KeyTab}
	case "space":
		return tea.KeyMsg{Type: tea.KeySpace, Runes: []rune(" ")}
	case "down":
		return tea.KeyMsg{Type: tea.KeyDown}
	case "up":
		return tea.KeyMsg{Type: tea.KeyUp}
	case "ctrl+c":
		return tea.KeyMsg{Type: tea.KeyCtrlC}
	}
	return tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune(s)}
}

func typed(s string) []tea.Msg {
	out := make([]tea.Msg, 0, len(s))
	for _, r := range s {
		out = append(out, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{r}})
	}
	return out
}

func viewOf(m tea.Model) string { return m.View() }

func linesWith(view, sub string) []string {
	var out []string
	for line := range strings.Lines(view) {
		if strings.Contains(line, sub) {
			out = append(out, strings.TrimRight(line, "\n"))
		}
	}
	return out
}
