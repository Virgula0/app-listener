package view

import (
	"cmp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Virgula0/app-listener/internal/forensics/doc"
)

// SortKey orders the findings list.
type SortKey int

const (
	SortTime  SortKey = iota // newest first
	SortScore                // highest model percentile first, then newest
)

// List is the findings list state.
type List struct {
	sort  SortKey
	items []*doc.Finding
}

// Set replaces the list's findings.
func (l *List) Set(fs []*doc.Finding) {
	l.items = slices.DeleteFunc(slices.Clone(fs), func(f *doc.Finding) bool { return f == nil })
	l.order()
}

// Items is the sorted findings; the slice is the list's own.
func (l *List) Items() []*doc.Finding { return l.items }

// Sort is the current order.
func (l *List) Sort() SortKey { return l.sort }

// SetSort reorders the list.
func (l *List) SetSort(k SortKey) {
	l.sort = k
	l.order()
}

// Replace swaps in an updated copy of a listed finding (after a verdict); unknown ids are ignored.
func (l *List) Replace(f *doc.Finding) {
	for i, x := range l.items {
		if x.ID == f.ID {
			l.items[i] = f
			l.order()
			return
		}
	}
}

func (l *List) order() {
	byTime := func(a, b *doc.Finding) int {
		return cmp.Or(cmp.Compare(b.Episode.Start, a.Episode.Start), cmp.Compare(b.ID, a.ID))
	}
	slices.SortStableFunc(l.items, func(a, b *doc.Finding) int {
		if l.sort == SortScore {
			if c := cmp.Compare(b.Score, a.Score); c != 0 {
				return c
			}
		}
		return byTime(a, b)
	})
}

// ListRow is one findings-list line, every column display text.
type ListRow struct {
	ID       int64
	Time     string
	Severity string
	// Score is the model percentile ("p99.7"), "-" for rule-only findings: never a verdict.
	Score   string
	Sources string
	Title   string
	Verdict string
}

// ListRowOf formats f for the list.
func ListRowOf(f *doc.Finding) ListRow {
	srcs := make([]string, len(f.Sources))
	for i, s := range f.Sources {
		srcs[i] = string(s)
	}
	score := "-"
	if f.Score > 0 && slices.Contains(f.Sources, doc.SourceModel) {
		score = "p" + strconv.FormatFloat(f.Score*100, 'f', 1, 64)
	}
	row := ListRow{ID: f.ID, Severity: cmp.Or(string(f.Severity), "-"), Score: score,
		Sources: cmp.Or(strings.Join(srcs, "+"), "-"), Title: FindingTitle(f),
		Verdict: cmp.Or(string(f.Verdict), "unmarked")}
	if f.Episode.Start != 0 {
		row.Time = time.Unix(0, f.Episode.Start).Local().Format(time.DateTime)
	}
	return row
}

// FindingTitle is the title, else the first reason, else the first fact, led by the count of
// hits grouped into it (first, so a row cut to fit keeps it).
func FindingTitle(f *doc.Finding) string {
	var t string
	switch {
	case f.Title != "":
		t = f.Title
	case len(f.Reasons) > 0:
		t = f.Reasons[0].Text
	case len(f.Facts) > 0:
		t = f.Facts[0].Text
	}
	if f.Repeats > 0 {
		t = "(+" + strconv.Itoa(f.Repeats) + " similar) " + t
	}
	return t
}
