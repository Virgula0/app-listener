package analyze

import (
	"context"
	"encoding/json"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/Virgula0/app-listener/internal/forensics"
	"github.com/Virgula0/app-listener/internal/forensics/doc"
	"github.com/Virgula0/app-listener/internal/forensics/graph"
	"github.com/Virgula0/app-listener/internal/forensics/store"
	"github.com/Virgula0/app-listener/internal/forensics/wire"
)

func handle(t *testing.T, s *Service, req *wire.Request) *wire.Response {
	t.Helper()
	resp, err := s.Handle(context.Background(), req)
	if err != nil {
		t.Fatalf("%s: %v", req.Op, err)
	}
	return resp
}

func ids(recs []forensics.Record) []int64 {
	out := make([]int64, len(recs))
	for i := range recs {
		out[i] = recs[i].ID
	}
	return out
}

// oneFinding stores the read-then-new-endpoint finding and returns it as the store has it.
func oneFinding(t *testing.T, f *fixture) *doc.Finding {
	t.Helper()
	f.add(t, secretRead(procA, exeA, t0+sec), send(procA, exeA, t0+2*sec, "1.2.3.4:443"))
	got := f.run(t, t0, t0+mn)
	if len(got) != 1 {
		t.Fatalf("%d findings, want 1", len(got))
	}
	stored, err := f.st.Finding(context.Background(), got[0].ID)
	if err != nil {
		t.Fatal(err)
	}
	return stored
}

func TestService_PivotReturnsNodeActivity(t *testing.T) {
	f := newFixture(t)
	a1 := secretRead(procA, exeA, t0+sec)
	a1.Kind = forensics.KindFile
	b1 := secretRead(procB, exeB, t0+3*sec)
	b1.Kind = forensics.KindFile
	// A guard event names B without its start time: it resolves to B by falling inside B's records.
	bare := deniedVia(forensics.ProcKey{BootID: procB.BootID, PID: procB.PID}, exeB, t0+3*sec+1, "file_open")
	bare.File = forensics.InodeKey{Dev: 259, Ino: 99}
	recs := f.add(t, a1, send(procA, exeA, t0+2*sec, "1.2.3.4:443"), b1,
		send(procB, exeB, t0+4*sec, "5.5.5.5:443"), bare)
	s := NewService(f.st)

	cases := []struct {
		node graph.NodeID
		want []int64
	}{
		{graph.ExeID(exeA), []int64{recs[0].ID, recs[1].ID}},
		{graph.ExeID(exeB), []int64{recs[2].ID, recs[3].ID, recs[4].ID}},
		{graph.FileID(keyIno), []int64{recs[0].ID, recs[2].ID}},
		{graph.EndpointID("5.5.5.5:443", 6), []int64{recs[3].ID}},
		{graph.EndpointID("5.5.5.5:443", 17), nil},
		{graph.ProcID(procB), []int64{recs[2].ID, recs[3].ID, recs[4].ID}},
	}
	for _, c := range cases {
		resp := handle(t, s, &wire.Request{Op: wire.OpPivot, Dataset: f.ds, Node: c.node})
		if got := ids(resp.Records); !slices.Equal(got, c.want) {
			t.Errorf("pivot %s: records %v, want %v", c.node, got, c.want)
		}
		if len(c.want) > 0 && (resp.Graph == nil || resp.Graph.Nodes[c.node] == nil) {
			t.Errorf("pivot %s: graph lacks the node", c.node)
		}
	}
	resp := handle(t, s, &wire.Request{Op: wire.OpPivot, Dataset: f.ds, Node: graph.ExeID(exeA)})
	if resp.Graph.Nodes[graph.ExeID(exeB)] != nil {
		t.Error("pivot on exe A: graph holds exe B")
	}

	for _, bad := range []graph.NodeID{graph.ResourceID(""), graph.UnixPeerID("x"), "exe/x:y", "nonsense", ""} {
		if _, err := s.Handle(context.Background(), &wire.Request{Op: wire.OpPivot, Dataset: f.ds, Node: bad}); err == nil {
			t.Errorf("pivot %q: no error", bad)
		}
	}
	if _, err := s.Handle(context.Background(), &wire.Request{Op: wire.OpPivot, Node: graph.ExeID(exeA)}); err == nil {
		t.Error("pivot without a dataset: no error")
	}
}

func TestService_RecordsByIDs(t *testing.T) {
	f := newFixture(t)
	recs := f.add(t, secretRead(procA, exeA, t0+sec), send(procA, exeA, t0+2*sec, "1.2.3.4:443"),
		send(procB, exeB, t0+3*sec, "5.5.5.5:443"))
	resp := handle(t, NewService(f.st), &wire.Request{Op: wire.OpRecords, Dataset: f.ds,
		IDs: []int64{recs[2].ID, recs[0].ID}})
	if got := ids(resp.Records); !slices.Equal(got, []int64{recs[0].ID, recs[2].ID}) {
		t.Fatalf("records %v, want %v", got, []int64{recs[0].ID, recs[2].ID})
	}
	if !reflect.DeepEqual(resp.Records[1], recs[2]) {
		t.Fatalf("record %+v, want %+v", resp.Records[1], recs[2])
	}
	if _, err := NewService(f.st).Handle(context.Background(), &wire.Request{Op: wire.OpRecords}); err == nil {
		t.Fatal("records without IDs: no error")
	}
}

func TestService_VerdictPersists(t *testing.T) {
	f := newFixture(t)
	stored := oneFinding(t, f)
	resp := handle(t, NewService(f.st), &wire.Request{Op: wire.OpVerdict, Finding: stored.ID,
		Verdict: doc.VerdictMalicious})
	if resp.Finding == nil || resp.Finding.Verdict != doc.VerdictMalicious {
		t.Fatalf("response finding %+v, want the marked finding", resp.Finding)
	}
	again := handle(t, NewService(f.st), &wire.Request{Op: wire.OpFinding, Finding: stored.ID})
	if again.Finding.Verdict != doc.VerdictMalicious {
		t.Fatalf("verdict %q after a new service, want malicious", again.Finding.Verdict)
	}

	_, err := NewService(f.st).Handle(context.Background(), &wire.Request{Op: wire.OpVerdict, Finding: 999,
		Verdict: doc.VerdictBenign})
	if err == nil || !strings.Contains(err.Error(), "not found") || strings.Contains(strings.ToLower(err.Error()), "sql") {
		t.Fatalf("unknown finding: %v, want a clean not found", err)
	}
	if _, err := NewService(f.st).Handle(context.Background(), &wire.Request{Op: wire.OpVerdict, Finding: stored.ID,
		Verdict: "evil"}); err == nil {
		t.Fatal("unknown verdict accepted")
	}
}

func TestService_ReportMatchesStoredFinding(t *testing.T) {
	f := newFixture(t)
	stored := oneFinding(t, f)
	s := NewService(f.st)
	resp := handle(t, s, &wire.Request{Op: wire.OpReport, Finding: stored.ID, Format: "json"})
	var got doc.Finding
	if err := json.Unmarshal(resp.Report, &got); err != nil {
		t.Fatal(err)
	}
	if got.Features == nil || stored.Features != nil {
		t.Fatalf("features: report %v, stored %v (computed per report, never stored)", got.Features, stored.Features)
	}
	got.Features = nil
	if !reflect.DeepEqual(&got, stored) {
		t.Fatalf("report\n%+v\nwant the stored finding\n%+v", got, *stored)
	}
	byEpisode := handle(t, s, &wire.Request{Op: wire.OpReport, Episode: stored.Episode.ID, Format: "json"})
	if string(byEpisode.Report) != string(resp.Report) {
		t.Fatal("episode report differs from its finding's")
	}
	for _, format := range []string{"html", "csv", "yaml"} {
		if r := handle(t, s, &wire.Request{Op: wire.OpReport, Finding: stored.ID, Format: format}); len(r.Report) == 0 {
			t.Errorf("%s report empty", format)
		}
	}
	for _, bad := range []*wire.Request{
		{Op: wire.OpReport, Finding: stored.ID, Format: "pdf"},
		{Op: wire.OpReport, Finding: 999, Format: "json"},
		{Op: wire.OpReport, Format: "json"},
	} {
		if _, err := s.Handle(context.Background(), bad); err == nil {
			t.Errorf("report %+v: no error", bad)
		}
	}
}

func TestService_UnknownOpRefused(t *testing.T) {
	s := NewService(newFixture(t).st)
	for _, op := range []string{"bogus", "", wire.OpDatasetStart} {
		resp, err := s.Handle(context.Background(), &wire.Request{Op: op})
		if err == nil || resp != nil {
			t.Errorf("op %q: response %+v, err %v; want refused", op, resp, err)
		}
	}
}

func TestService_FindingsList(t *testing.T) {
	f := newFixture(t)
	stored := oneFinding(t, f)
	s := NewService(f.st)
	resp := handle(t, s, &wire.Request{Op: wire.OpFindingsLs, Dataset: f.ds, Severity: doc.SeverityHigh})
	if len(resp.Findings) != 1 || resp.Findings[0].ID != stored.ID {
		t.Fatalf("findings %+v, want the stored one", resp.Findings)
	}
	if resp := handle(t, s, &wire.Request{Op: wire.OpFindingsLs, Severity: doc.SeverityCritical}); len(resp.Findings) != 0 {
		t.Fatalf("critical filter kept %d", len(resp.Findings))
	}
	if resp := handle(t, s, &wire.Request{Op: wire.OpFindingsLs, Dataset: "other"}); len(resp.Findings) != 0 {
		t.Fatalf("other dataset kept %d", len(resp.Findings))
	}
	_, err := s.Handle(context.Background(), &wire.Request{Op: wire.OpFinding, Finding: 999})
	if !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("finding 999: %v, want ErrNotFound", err)
	}
}

func encodedLen(t *testing.T, resp *wire.Response) int {
	t.Helper()
	b, err := jsonv2.Marshal(resp, jsontext.AllowInvalidUTF8(true))
	if err != nil {
		t.Fatal(err)
	}
	return len(b)
}

func TestService_ManyRecordsTruncatedUnderMaxFrame(t *testing.T) {
	f := newFixture(t)
	long := "/" + strings.Repeat("p", 4000)
	recs := make([]forensics.Record, 3000)
	for i := range recs {
		r := secretRead(procA, exeA, t0+int64(i))
		r.Path, r.Dest, r.ExePath = long, long, long
		recs[i] = r
	}
	f.add(t, recs...)
	s := NewService(f.st)

	resp := handle(t, s, &wire.Request{Op: wire.OpPivot, Dataset: f.ds, Node: graph.ExeID(exeA), Limit: len(recs)})
	if n := encodedLen(t, resp); n > wire.MaxFrame {
		t.Fatalf("response %d bytes, MaxFrame %d", n, wire.MaxFrame)
	}
	if len(resp.Records) == 0 || len(resp.Records) >= len(recs) || len(resp.Notes) == 0 {
		t.Fatalf("%d records, notes %q: want a truncated list with a note", len(resp.Records), resp.Notes)
	}

	resp = handle(t, s, &wire.Request{Op: wire.OpPivot, Dataset: f.ds, Node: graph.ExeID(exeA)})
	if len(resp.Records) != defaultLimit || len(resp.Notes) == 0 {
		t.Fatalf("default limit: %d records, notes %q; want %d with a note", len(resp.Records), resp.Notes, defaultLimit)
	}
}

func TestService_PivotResource(t *testing.T) {
	f := newFixture(t)
	gpg := secretRead(procB, exeB, t0+3*sec)
	gpg.Resource = "gpg"
	recs := f.add(t, secretRead(procA, exeA, t0+sec), send(procA, exeA, t0+2*sec, "1.2.3.4:443"), gpg)
	resp := handle(t, NewService(f.st), &wire.Request{Op: wire.OpPivot, Dataset: f.ds, Node: graph.ResourceID("ssh")})
	if got := ids(resp.Records); !slices.Equal(got, []int64{recs[0].ID}) {
		t.Fatalf("pivot resource ssh: records %v, want %v", got, []int64{recs[0].ID})
	}
}

// TestService_FindingsFilters: every filter runs in SQL, so a Limit counts matching findings only.
func TestService_FindingsFilters(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	other, err := f.st.CreateDataset(ctx, store.DatasetConfig{Name: "other"})
	if err != nil {
		t.Fatal(err)
	}
	save := func(ds string, sev doc.Severity, exe forensics.InodeKey, res string) int64 {
		t.Helper()
		fd := &doc.Finding{Dataset: ds, Severity: sev, Sources: []doc.Source{doc.SourceRule},
			Timeline: []doc.TimelineEntry{{Record: forensics.Record{Exe: exe, Resource: res}}}}
		id, err := f.st.SaveFinding(ctx, fd)
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	a := save(f.ds, doc.SeverityHigh, exeA, "ssh")
	b := save(f.ds, doc.SeverityLow, exeB, "gpg")
	o := save(other.ID, doc.SeverityHigh, exeA, "ssh")
	if err := f.st.SetVerdict(ctx, b, doc.VerdictBenign); err != nil {
		t.Fatal(err)
	}
	benign := doc.VerdictBenign
	s := NewService(f.st)
	cases := map[string]struct {
		req  wire.Request
		want []int64
	}{
		"dataset with limit": {wire.Request{Dataset: f.ds, Limit: 1}, []int64{b}},
		"exe":                {wire.Request{Exe: exeA}, []int64{o, a}},
		"resource":           {wire.Request{Dataset: f.ds, Resource: "gpg"}, []int64{b}},
		"source":             {wire.Request{Source: doc.SourceModel}, nil},
		"verdict":            {wire.Request{VerdictFilter: &benign}, []int64{b}},
	}
	for name, c := range cases {
		c.req.Op = wire.OpFindingsLs
		resp := handle(t, s, &c.req)
		var got []int64
		for _, x := range resp.Findings {
			got = append(got, x.ID)
		}
		if !slices.Equal(got, c.want) {
			t.Errorf("%s: findings %v, want %v", name, got, c.want)
		}
	}
	if _, err := s.Handle(ctx, &wire.Request{Op: wire.OpFindingsLs, Source: "bogus"}); err == nil {
		t.Error("unknown source: no error")
	}
	if _, err := s.Handle(ctx, &wire.Request{Op: wire.OpFindingsLs, VerdictFilter: new(doc.Verdict("bogus"))}); err == nil {
		t.Error("unknown verdict filter: no error")
	}
}
