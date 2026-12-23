package view

import (
	"cmp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Virgula0/app-listener/internal/forensics/doc"
	"github.com/Virgula0/app-listener/internal/forensics/store"
)

// SortKey orders the findings list.
type SortKey int

const (
	SortTime  SortKey = iota // newest first
	SortScore                // highest model percentile first, then newest
)

// nextMargin is how close to the last loaded row the cursor asks for the next page.
const nextMargin = 50

// List is the findings list state: the findings loaded so far in the daemon's order, or the groups
// of repeats, or one opened group's findings. First and Next name the request to make
// (Session.List, off the UI thread); Take stores its answer.
type List struct {
	sort  SortKey
	items []*doc.Finding
	tally *store.Tally

	grouped    bool
	groups     []store.FindingGroup
	groupTotal int
	in         *store.FindingGroup

	more, loading bool
	latest        int
}

// Fetch is one request for the list; its zero value is the newest findings' first page.
type Fetch struct {
	n       int
	Sort    SortKey
	Before  int64
	Grouped bool
	Group   *store.GroupKey
}

// Appends reports whether the answer goes below what is listed.
func (f *Fetch) Appends() bool { return f.Before != 0 }

// First loads the list from its top; answers to earlier requests are dropped from here on.
func (l *List) First() Fetch {
	l.latest++
	l.loading = true
	return l.fetch()
}

func (l *List) fetch() Fetch {
	f := Fetch{n: l.latest, Sort: l.sort, Grouped: l.ShowsGroups()}
	if l.in != nil {
		f.Group = &l.in.Key
	}
	return f
}

// Next is the next page's request when row is near the last loaded finding and more exist.
func (l *List) Next(row int) (Fetch, bool) {
	if !l.more || l.loading || len(l.items) == 0 || row < len(l.items)-nextMargin {
		return Fetch{}, false
	}
	l.loading = true
	f := l.fetch()
	f.Before = l.items[len(l.items)-1].ID
	return f, true
}

// Take stores f's answer; false when a newer request replaced f. After an error the list keeps what
// it has and asks for no more until First.
func (l *List) Take(f Fetch, p *Page, err error) bool {
	if f.n != l.latest {
		return false
	}
	l.loading = false
	if err != nil {
		l.more = false
		return true
	}
	l.tally, l.more = p.Tally, p.More
	switch {
	case f.Grouped:
		l.groups, l.groupTotal, l.items, l.more = p.Groups, p.GroupTotal, nil, false
	case f.Appends():
		n := len(l.items)
		l.append(p.Findings)
		l.more = p.More && len(l.items) > n
	default:
		l.items, l.groups = nil, nil
		l.append(p.Findings)
	}
	return true
}

// append adds the findings not listed yet: one a model scored meanwhile can come up twice.
func (l *List) append(fs []*doc.Finding) {
	seen := make(map[int64]bool, len(l.items))
	for _, f := range l.items {
		seen[f.ID] = true
	}
	for _, f := range fs {
		if f != nil && !seen[f.ID] {
			seen[f.ID] = true
			l.items = append(l.items, f)
		}
	}
}

// Reset empties the list and drops any answer under way; its order and grouping stay.
func (l *List) Reset() {
	*l = List{sort: l.sort, grouped: l.grouped, latest: l.latest + 1}
}

// Items is the loaded findings, none while the groups are shown; the slice is the list's own.
func (l *List) Items() []*doc.Finding { return l.items }

// Groups is the groups shown, most severe then largest first.
func (l *List) Groups() []store.FindingGroup { return l.groups }

// Len is how many rows are listed: findings, or groups.
func (l *List) Len() int {
	if l.ShowsGroups() {
		return len(l.groups)
	}
	return len(l.items)
}

// Datasets are those of every finding the filters select.
func (l *List) Datasets() []string {
	if l.tally == nil {
		return nil
	}
	return l.tally.Datasets
}

// Sort is the findings' order; the groups have their own.
func (l *List) Sort() SortKey { return l.sort }

// SetSort changes the order First asks for.
func (l *List) SetSort(k SortKey) { l.sort = k }

// Grouped reports whether repeats are grouped, ShowsGroups whether the rows are the groups, and Group
// is the opened one (nil: none).
func (l *List) Grouped() bool              { return l.grouped }
func (l *List) ShowsGroups() bool          { return l.grouped && l.in == nil }
func (l *List) Group() *store.FindingGroup { return l.in }

// SetGrouped switches between the findings and their groups; load First after it.
func (l *List) SetGrouped(on bool) {
	l.Reset()
	l.grouped = on
}

// OpenGroup narrows the list to group i's findings; load First after it.
func (l *List) OpenGroup(i int) {
	g := l.groups[i]
	l.Reset()
	l.in = &g
}

// CloseGroup goes back to the groups; false when none is open. Load First after it.
func (l *List) CloseGroup() bool {
	if l.in == nil {
		return false
	}
	l.Reset()
	return true
}

// Replace swaps in an updated copy of a listed finding (after a verdict); unknown ids are ignored.
func (l *List) Replace(f *doc.Finding) {
	for i, x := range l.items {
		if x.ID == f.ID {
			l.items[i] = f
		}
	}
	for i := range l.groups {
		g := &l.groups[i]
		if g.Newest.ID != f.ID {
			continue
		}
		if was, is := g.Newest.Verdict == doc.VerdictNone, f.Verdict == doc.VerdictNone; was != is {
			g.Unmarked += map[bool]int{true: 1, false: -1}[is]
		}
		g.Newest = f
	}
}

// Summary says how much of what the filters select is listed.
func (l *List) Summary() string {
	if l.ShowsGroups() {
		return GroupSummary(len(l.groups), l.groupTotal, l.tally)
	}
	return FindingSummary(len(l.items), l.tally)
}

// FindingSummary is "100 of 1342 findings (12 high, 1330 low)", or "3 findings (3 low)" once all are
// shown.
func FindingSummary(shown int, t *store.Tally) string {
	if t == nil {
		return countOf(shown, shown, "finding")
	}
	return countOf(shown, t.Total, "finding") + severities(t)
}

// GroupSummary is "9 groups of 1342 findings (...)".
func GroupSummary(shown, total int, t *store.Tally) string {
	text := countOf(shown, total, "group")
	if t != nil {
		text += " of " + countOf(t.Total, t.Total, "finding") + severities(t)
	}
	return text
}

func countOf(shown, total int, what string) string {
	text := strconv.Itoa(total) + " " + what
	if total != 1 {
		text += "s"
	}
	if shown < total {
		text = strconv.Itoa(shown) + " of " + text
	}
	return text
}

func severities(t *store.Tally) string {
	var parts []string
	for _, s := range []doc.Severity{doc.SeverityCritical, doc.SeverityHigh, doc.SeverityMedium, doc.SeverityLow} {
		if n := t.Severities[s]; n > 0 {
			parts = append(parts, strconv.Itoa(n)+" "+string(s))
		}
	}
	if len(parts) == 0 {
		return ""
	}
	return " (" + strings.Join(parts, ", ") + ")"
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
	score := scoreText(0)
	if slices.Contains(f.Sources, doc.SourceModel) {
		score = scoreText(f.Score)
	}
	row := ListRow{ID: f.ID, Severity: cmp.Or(string(f.Severity), "-"), Score: score,
		Sources: cmp.Or(strings.Join(srcs, "+"), "-"), Title: FindingTitle(f),
		Verdict: cmp.Or(string(f.Verdict), "unmarked")}
	row.Time = timeText(f.Episode.Start)
	return row
}

func scoreText(x float64) string {
	if x <= 0 {
		return "-"
	}
	return doc.PercentileShort(x)
}

// timeText is wall in local time, "" when unknown.
func timeText(wall int64) string {
	if wall == 0 {
		return ""
	}
	return time.Unix(0, wall).Local().Format(time.DateTime)
}

// GroupRowOf formats g like a finding: its newest one's title led by the group's size, the highest
// severity and score, the last hit's time, and how many are unmarked.
func GroupRowOf(g *store.FindingGroup) ListRow {
	row := ListRowOf(g.Newest)
	row.Severity, row.Score, row.Time = cmp.Or(string(g.Severity), "-"), scoreText(g.Score), timeText(g.Last)
	n := len(g.IDs)
	if n < 2 {
		return row
	}
	row.Title = strconv.Itoa(n) + "x"
	if g.Similar > 0 {
		row.Title += " (+" + strconv.Itoa(g.Similar) + " similar)"
	}
	row.Title += " " + baseTitle(g.Newest)
	switch g.Unmarked {
	case 0:
		row.Verdict = "marked"
	case n:
		row.Verdict = "unmarked"
	default:
		row.Verdict = strconv.Itoa(g.Unmarked) + " unmarked"
	}
	return row
}

// FindingTitle is the title, else the first reason, else the first fact, led by the count of
// hits grouped into it (first, so a row cut to fit keeps it).
func FindingTitle(f *doc.Finding) string {
	if f.Repeats > 0 {
		return "(+" + strconv.Itoa(f.Repeats) + " similar) " + baseTitle(f)
	}
	return baseTitle(f)
}

func baseTitle(f *doc.Finding) string {
	switch {
	case f.Title != "":
		return f.Title
	case len(f.Reasons) > 0:
		return f.Reasons[0].Text
	case len(f.Facts) > 0:
		return f.Facts[0].Text
	}
	return ""
}
