package view

import (
	"slices"
	"strings"
	"testing"

	"github.com/Virgula0/app-listener/internal/forensics/doc"
	"github.com/Virgula0/app-listener/internal/forensics/graph"
)

func listIDs(l *List) []int64 {
	var out []int64
	for _, f := range l.Items() {
		out = append(out, f.ID)
	}
	return out
}

func finding(id int64, start int64, score float64) *doc.Finding {
	return &doc.Finding{ID: id, Score: score, Episode: graph.Episode{Start: start}}
}

func TestList_Sort(t *testing.T) {
	l := &List{}
	l.Set([]*doc.Finding{finding(1, t0, 0.5), finding(2, t0+ms, 0), finding(3, t0+2*ms, 0.5)})
	if got := listIDs(l); !slices.Equal(got, []int64{3, 2, 1}) {
		t.Fatalf("by time: %v", got)
	}
	l.SetSort(SortScore)
	if got := listIDs(l); !slices.Equal(got, []int64{3, 1, 2}) {
		t.Fatalf("by score then time: %v", got)
	}
}

func TestList_ReplaceKeepsPosition(t *testing.T) {
	l := &List{}
	l.Set([]*doc.Finding{finding(1, t0, 0), finding(2, t0+ms, 0)})
	l.Replace(&doc.Finding{ID: 1, Episode: graph.Episode{Start: t0}, Verdict: doc.VerdictBenign})
	if got := listIDs(l); !slices.Equal(got, []int64{2, 1}) || l.Items()[1].Verdict != doc.VerdictBenign {
		t.Fatalf("after replace: %v %+v", got, l.Items()[1])
	}
	l.Replace(&doc.Finding{ID: 99})
	if len(l.Items()) != 2 {
		t.Fatal("replace added an unknown finding")
	}
}

func TestListRow_ScoreIsNeverAVerdict(t *testing.T) {
	rule := ListRowOf(&doc.Finding{ID: 1, Severity: doc.SeverityHigh, Sources: []doc.Source{doc.SourceRule}, Title: "t"})
	if rule.Score != "-" || rule.Verdict != "unmarked" || rule.Sources != "rule" || rule.Title != "t" {
		t.Fatalf("rule row %+v", rule)
	}
	model := ListRowOf(&doc.Finding{ID: 2, Score: 0.9973, Sources: []doc.Source{doc.SourceRule, doc.SourceModel},
		Verdict: doc.VerdictIgnoreExe})
	if model.Score != "p99.7" || model.Verdict != "ignore-exe" || model.Sources != "rule+model" {
		t.Fatalf("model row %+v", model)
	}
	untitled := ListRowOf(&doc.Finding{Facts: []doc.Fact{{Text: "pid 1: read"}}})
	if untitled.Title != "pid 1: read" {
		t.Fatalf("untitled row %+v, want the first fact", untitled)
	}
}

func TestFindingTitle_CountsGroupedRepeats(t *testing.T) {
	f := &doc.Finding{Title: "firefox: read 32768 B of places.sqlite, then connected to 1.2.3.4:443"}
	if got := FindingTitle(f); got != f.Title {
		t.Fatalf("title %q, want it unchanged without repeats", got)
	}
	f.Repeats = 7
	// First, so a row cut to fit still shows it.
	if got := FindingTitle(f); !strings.HasPrefix(got, "(+7 similar) firefox: ") {
		t.Fatalf("title %q, want the repeat count first", got)
	}
}

func TestListRow_ScoreNeverRoundsToCertainty(t *testing.T) {
	for x, want := range map[float64]string{0.999997: "p99.9", 1 - 1e-12: "p99.9", 0.997: "p99.7", 0.95: "p95.0", 1: "p100.0"} {
		if got := ListRowOf(&doc.Finding{Score: x, Sources: []doc.Source{doc.SourceModel}}).Score; got != want {
			t.Errorf("%v: %s, want %s", x, got, want)
		}
	}
}
