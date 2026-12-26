package view

import (
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/Virgula0/app-listener/internal/forensics/doc"
	"github.com/Virgula0/app-listener/internal/forensics/graph"
	"github.com/Virgula0/app-listener/internal/forensics/store"
	"github.com/Virgula0/app-listener/internal/forensics/wire"
)

func TestSession_ListSendsFilter(t *testing.T) {
	benign := doc.VerdictBenign
	c := &fakeClient{reply: func(*wire.Request) (*wire.Response, error) {
		return &wire.Response{Findings: []*doc.Finding{{ID: 1}}, More: true, Notes: []string{"note"}}, nil
	}}
	since := time.Unix(0, t0)
	f := Filter{Dataset: "d", Since: since, Severity: doc.SeverityHigh, Source: doc.SourceRule,
		Exe: exeNode, Resource: "ssh", Verdict: &benign}
	group := &store.GroupKey{Detector: "read", Exe: exeNode}
	page, err := NewSession(c, false).List(f, Fetch{Sort: SortScore, Before: 9, Group: group})
	if err != nil || len(page.Findings) != 1 || !page.More || !reflect.DeepEqual(page.Notes, []string{"note"}) {
		t.Fatalf("list: %+v %v", page, err)
	}
	want := &wire.Request{Op: wire.OpFindingsLs, Dataset: "d", Since: since, Severity: doc.SeverityHigh,
		Source: doc.SourceRule, Exe: exeNode, Resource: "ssh", VerdictFilter: &benign, Limit: PageSize,
		Sort: wire.SortScore, Before: 9, Group: group}
	if !reflect.DeepEqual(c.reqs, []*wire.Request{want}) {
		t.Fatalf("sent %+v, want %+v", c.reqs[0], want)
	}
}

func TestSession_ReadOnlyRefusesVerdictAndExport(t *testing.T) {
	c := &fakeClient{}
	c.reply = func(req *wire.Request) (*wire.Response, error) {
		return &wire.Response{Finding: &doc.Finding{ID: req.Finding}}, nil
	}
	s := NewSession(c, true)
	if _, err := s.SetVerdict(4821, doc.VerdictBenign); !errors.Is(err, ErrReadOnly) {
		t.Fatalf("verdict: %v, want ErrReadOnly", err)
	}
	if _, err := s.Export(4821, "html"); !errors.Is(err, ErrReadOnly) {
		t.Fatalf("export: %v, want ErrReadOnly", err)
	}
	if len(c.reqs) != 0 {
		t.Fatalf("a read-only session sent %+v", c.reqs)
	}
	if _, err := s.Finding(4821); err != nil {
		t.Fatalf("read-only finding: %v", err)
	}
}

func TestSession_VerdictAndExport(t *testing.T) {
	c := &fakeClient{reply: func(req *wire.Request) (*wire.Response, error) {
		if req.Op == wire.OpReport {
			return &wire.Response{Report: []byte("<html>")}, nil
		}
		return &wire.Response{Finding: &doc.Finding{ID: req.Finding, Verdict: req.Verdict}}, nil
	}}
	s := NewSession(c, false)
	f, err := s.SetVerdict(4821, doc.VerdictMalicious)
	if err != nil || f.Verdict != doc.VerdictMalicious {
		t.Fatalf("verdict: %+v %v", f, err)
	}
	body, err := s.Export(4821, "html")
	if err != nil || string(body) != "<html>" {
		t.Fatalf("export: %q %v", body, err)
	}
	want := []*wire.Request{
		{Op: wire.OpVerdict, Finding: 4821, Verdict: doc.VerdictMalicious},
		{Op: wire.OpReport, Finding: 4821, Format: "html"},
	}
	if !reflect.DeepEqual(c.reqs, want) {
		t.Fatalf("sent %+v", c.reqs)
	}
}

func TestSession_DrillSendsEdgeEvents(t *testing.T) {
	c := &fakeClient{}
	e := &graph.Edge{Type: graph.EdgeRead, Events: []int64{6, 9}}
	if _, _, err := NewSession(c, true).Drill("ds1", e); err != nil {
		t.Fatal(err)
	}
	want := &wire.Request{Op: wire.OpRecords, Dataset: "ds1", IDs: []int64{6, 9}}
	if !reflect.DeepEqual(c.reqs, []*wire.Request{want}) {
		t.Fatalf("sent %+v", c.reqs)
	}
}

func TestSession_PivotOnlyPivotableNodes(t *testing.T) {
	c := &fakeClient{}
	s := NewSession(c, true)
	if _, err := s.Pivot("ds1", graph.UnixPeerID("/run/x")); err == nil {
		t.Fatal("pivot on a unix peer: no error")
	}
	if len(c.reqs) != 0 {
		t.Fatal("an unpivotable node was sent")
	}
	if _, err := s.Pivot("ds1", graph.ExeID(exeNode)); err != nil {
		t.Fatal(err)
	}
	want := &wire.Request{Op: wire.OpPivot, Dataset: "ds1", Node: graph.ExeID(exeNode)}
	if !reflect.DeepEqual(c.reqs, []*wire.Request{want}) {
		t.Fatalf("sent %+v", c.reqs)
	}
}

func TestSession_Ping(t *testing.T) {
	c := &fakeClient{}
	if err := NewSession(c, true).Ping(); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(c.reqs, []*wire.Request{{Op: wire.OpPing}}) {
		t.Fatalf("sent %+v", c.reqs)
	}
}

func TestSession_ExportDataset(t *testing.T) {
	c := &fakeClient{reply: func(*wire.Request) (*wire.Response, error) {
		return &wire.Response{Report: []byte("{}"), Notes: []string{"truncated"}}, nil
	}}
	body, notes, err := NewSession(c, false).ExportDataset("ds1", "json")
	if err != nil || string(body) != "{}" || !reflect.DeepEqual(notes, []string{"truncated"}) {
		t.Fatalf("export: %q %q %v", body, notes, err)
	}
	if want := []*wire.Request{{Op: wire.OpReport, Dataset: "ds1", Format: "json"}}; !reflect.DeepEqual(c.reqs, want) {
		t.Fatalf("sent %+v", c.reqs)
	}
	if _, _, err := NewSession(c, false).ExportDataset("", "json"); err == nil {
		t.Fatal("no dataset: no error")
	}
	if _, _, err := NewSession(c, true).ExportDataset("ds1", "json"); !errors.Is(err, ErrReadOnly) {
		t.Fatalf("read-only: %v, want ErrReadOnly", err)
	}
	if len(c.reqs) != 1 {
		t.Fatalf("refused exports sent %+v", c.reqs[1:])
	}
}
