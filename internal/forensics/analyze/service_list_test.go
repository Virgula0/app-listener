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
	if len(resp.Findings) != n || len(resp.Notes) != 0 {
		t.Fatalf("%d of %d findings, notes %q", len(resp.Findings), n, resp.Notes)
	}
}
