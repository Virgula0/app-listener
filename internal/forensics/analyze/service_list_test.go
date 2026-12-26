package analyze

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/Virgula0/app-listener/internal/forensics"
	"github.com/Virgula0/app-listener/internal/forensics/doc"
	"github.com/Virgula0/app-listener/internal/forensics/graph"
	"github.com/Virgula0/app-listener/internal/forensics/wire"
)

func TestFindings_ListIsSummaries(t *testing.T) {
	f := newFixture(t)
	stored := oneFinding(t, f)
	s := NewService(f.st)
	got := handle(t, s, &wire.Request{Op: wire.OpFindingsLs}).Findings
	if len(got) != 1 {
		t.Fatalf("%d findings, want 1", len(got))
	}
	l := got[0]
	if len(l.Graph.Nodes)+len(l.Graph.Edges)+len(l.Timeline)+len(l.Episode.Records)+len(l.Episode.Procs) != 0 {
		t.Fatalf("the list carries activity: %+v", l)
	}
	if l.ID != stored.ID || l.Title != stored.Title || l.Severity != stored.Severity ||
		l.Episode.Start != stored.Episode.Start || len(l.Facts) != len(stored.Facts) {
		t.Fatalf("summary %+v lost what the list shows", l)
	}
	full := handle(t, s, &wire.Request{Op: wire.OpFinding, Finding: l.ID}).Finding
	if len(full.Graph.Nodes) == 0 || len(full.Timeline) == 0 || len(full.Episode.Records) == 0 {
		t.Fatal("opening the finding no longer returns its activity")
	}
}

func TestFindings_ManyLargeFindingsNotCut(t *testing.T) {
	f := newFixture(t)
	const n, rows = 20, 200
	for i := range n {
		d := &doc.Finding{Dataset: f.ds, Severity: doc.SeverityLow, Sources: []doc.Source{doc.SourceRule},
			Title: fmt.Sprintf("finding %d", i), Episode: graph.Episode{ID: fmt.Sprintf("ep-%d", i), Start: t0 + int64(i)}}
		for j := range rows {
			d.Timeline = append(d.Timeline, doc.TimelineEntry{Record: forensics.Record{ID: int64(j + 1),
				Path: strings.Repeat("p", 200)}})
		}
		if _, err := f.st.SaveFinding(context.Background(), d); err != nil {
			t.Fatal(err)
		}
	}
	s := NewService(f.st)
	s.budget = 256 << 10
	resp := handle(t, s, &wire.Request{Op: wire.OpFindingsLs})
	if len(resp.Findings) != n || len(resp.Notes) != 0 || resp.More {
		t.Fatalf("%d of %d findings, notes %q", len(resp.Findings), n, resp.Notes)
	}
}

func TestFindings_PageSaysWhatItLeavesOut(t *testing.T) {
	f := newFixture(t)
	for i := range 5 {
		if _, err := f.st.SaveFinding(context.Background(), &doc.Finding{Dataset: f.ds, Severity: doc.SeverityLow,
			Sources: []doc.Source{doc.SourceRule}, Title: strings.Repeat("t", 2000),
			Episode: graph.Episode{Start: t0 + int64(i)}}); err != nil {
			t.Fatal(err)
		}
	}
	s := NewService(f.st)
	resp := handle(t, s, &wire.Request{Op: wire.OpFindingsLs, Limit: 2})
	if len(resp.Findings) != 2 || !resp.More || resp.Tally.Total != 5 || len(resp.Notes) != 0 {
		t.Fatalf("%d findings, more %v, tally %+v, notes %q", len(resp.Findings), resp.More, resp.Tally, resp.Notes)
	}
	resp = handle(t, s, &wire.Request{Op: wire.OpFindingsLs, Limit: 3, Before: resp.Findings[1].ID})
	if len(resp.Findings) != 3 || resp.More || resp.Tally.Total != 5 {
		t.Fatalf("last page: %d findings, more %v, tally %+v", len(resp.Findings), resp.More, resp.Tally)
	}
	s.budget = 5000 // two fit: the frame cut must read as "more", not as the end
	if resp = handle(t, s, &wire.Request{Op: wire.OpFindingsLs}); len(resp.Findings) == 5 || !resp.More {
		t.Fatalf("cut to the frame: %d findings, more %v", len(resp.Findings), resp.More)
	}
	for _, bad := range []wire.Request{{Sort: "bogus"}, {Before: -1}, {Before: 1, Grouped: true}} {
		bad.Op = wire.OpFindingsLs
		if _, err := s.Handle(context.Background(), &bad); err == nil {
			t.Errorf("%+v: not refused", bad)
		}
	}
}

func TestFindings_GroupsTheAnalyzersRepeats(t *testing.T) {
	f := newFixture(t)
	stored := oneFinding(t, f)
	resp := handle(t, NewService(f.st), &wire.Request{Op: wire.OpFindingsLs, Grouped: true})
	if len(resp.Groups) != 1 || resp.GroupTotal != 1 || resp.More || len(resp.Findings) != 0 {
		t.Fatalf("%+v", resp)
	}
	g := resp.Groups[0]
	if g.Key.Exe.IsZero() || g.Key.Detector != stored.Reasons[0].Detector || g.Newest.ID != stored.ID {
		t.Fatalf("group %+v", g)
	}
}
