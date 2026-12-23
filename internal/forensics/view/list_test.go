package view

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/Virgula0/app-listener/internal/forensics/doc"
	"github.com/Virgula0/app-listener/internal/forensics/graph"
	"github.com/Virgula0/app-listener/internal/forensics/store"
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

func pageOf(more bool, fs ...*doc.Finding) *Page {
	return &Page{Findings: fs, More: more, Tally: &store.Tally{Total: 100, Severities: map[doc.Severity]int{doc.SeverityLow: 100}}}
}

func TestList_PagesInTheDaemonsOrder(t *testing.T) {
	l := &List{}
	l.SetSort(SortScore)
	first := l.First()
	if first.Sort != SortScore || first.Before != 0 {
		t.Fatalf("first %+v", first)
	}
	if _, ok := l.Next(0); ok {
		t.Fatal("asked for a second page before the first came")
	}
	l.Take(first, pageOf(true, finding(1, t0, 0.5), nil, finding(3, t0+ms, 0.1)), nil)
	next, ok := l.Next(1)
	if !ok || next.Before != 3 || next.Sort != SortScore {
		t.Fatalf("next %+v %v", next, ok)
	}
	if _, ok := l.Next(1); ok {
		t.Fatal("asked for the same page twice")
	}
	l.Take(next, pageOf(true, finding(3, t0+ms, 0.1), finding(2, t0+2*ms, 0)), nil)
	if got := listIDs(l); !slices.Equal(got, []int64{1, 3, 2}) {
		t.Fatalf("list %v", got)
	}
	if got := l.Summary(); got != "3 of 100 findings (100 low)" {
		t.Fatalf("summary %q", got)
	}
	next, _ = l.Next(2)
	l.Take(next, pageOf(true, finding(2, t0, 0)), nil) // nothing new: asking again would never end
	if _, ok := l.Next(2); ok {
		t.Fatal("a page without anything new did not end the list")
	}
}

func TestList_NextOnlyNearTheEnd(t *testing.T) {
	l := &List{}
	fs := make([]*doc.Finding, PageSize)
	for i := range fs {
		fs[i] = finding(int64(PageSize-i), t0, 0)
	}
	l.Take(l.First(), pageOf(true, fs...), nil)
	if _, ok := l.Next(10); ok {
		t.Fatal("loads more from the top of a page")
	}
	if _, ok := l.Next(PageSize - nextMargin); !ok {
		t.Fatal("loads nothing near the end")
	}
}

func TestList_DropsStaleAnswersAndStopsOnError(t *testing.T) {
	l := &List{}
	old := l.First()
	l.Take(l.First(), pageOf(true, finding(5, t0, 0)), nil)
	if l.Take(old, pageOf(false, finding(9, t0, 0)), nil) || !slices.Equal(listIDs(l), []int64{5}) {
		t.Fatalf("a replaced request's answer was kept: %v", listIDs(l))
	}
	next, _ := l.Next(0)
	if !l.Take(next, nil, errors.New("gone")) || len(l.Items()) != 1 {
		t.Fatal("an error lost the loaded findings")
	}
	if _, ok := l.Next(0); ok {
		t.Fatal("retries a failed page on every move")
	}
	next = l.First()
	l.SetGrouped(true)
	if l.Take(next, pageOf(false, finding(9, t0, 0)), nil) {
		t.Fatal("findings answered into the groups")
	}
}

func TestList_Groups(t *testing.T) {
	l := &List{}
	l.SetGrouped(true)
	key := store.GroupKey{Detector: "read", Exe: exeNode}
	newest := finding(8, t0, 0)
	newest.Title = "node: read"
	page := pageOf(false)
	page.GroupTotal, page.Groups = 1, []store.FindingGroup{{Key: key, IDs: []int64{4, 8, 9}, Unmarked: 3, Similar: 2,
		Severity: doc.SeverityHigh, Last: t0, Newest: newest}}
	at := l.First()
	if !at.Grouped || at.Group != nil {
		t.Fatalf("groups asked for with %+v", at)
	}
	l.Take(at, page, nil)
	if got := l.Summary(); got != "1 group of 100 findings (100 low)" {
		t.Fatalf("summary %q", got)
	}
	marked := *newest
	marked.Verdict = doc.VerdictBenign
	l.Replace(&marked)
	r := GroupRowOf(&l.Groups()[0])
	if r.Title != "3x (+2 similar) node: read" || r.Severity != "high" || r.Verdict != "2 unmarked" {
		t.Fatalf("row %+v", r)
	}
	l.OpenGroup(0)
	if at = l.First(); at.Grouped || at.Group == nil || *at.Group != key {
		t.Fatalf("group opened with %+v", at)
	}
	if !l.CloseGroup() || !l.ShowsGroups() || l.CloseGroup() {
		t.Fatal("closing the group did not go back to the groups, once")
	}
}

func TestList_ReplaceKeepsPosition(t *testing.T) {
	l := &List{}
	l.Take(l.First(), pageOf(false, finding(2, t0+ms, 0), finding(1, t0, 0)), nil)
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
