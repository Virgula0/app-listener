package report

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"html/template"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/Virgula0/app-listener/internal/forensics"
	"github.com/Virgula0/app-listener/internal/forensics/doc"
	"github.com/Virgula0/app-listener/internal/forensics/report/embeds"
)

// collapseThreshold is the item count above which a non-table HTML list section becomes
// dynamically expandable/collapsible via <details>/<summary>.
const collapseThreshold = 5

// The page runs only the static embedded graph navigation script (pinned by exact SHA-256 CSP)
// and fetches nothing: html/template escapes every data value by context.
var (
	htmlTemplate    = template.Must(template.New("report").Parse(embeds.ReportHTML()))
	graphScriptCSP  = scriptHash(embeds.GraphJS())
	graphScriptBody = template.JS(embeds.GraphJS()) //nolint:gosec // static compile-time embedded script, CSP-hashed
)

func scriptHash(js string) string {
	sum := sha256.Sum256([]byte(js))
	return "sha256-" + base64.StdEncoding.EncodeToString(sum[:])
}

type htmlView struct {
	ID, Severity, Score, Sources, Dataset, Tags, Verdict, Title string
	// Repeats is "" without grouped hits.
	Repeats                                      string
	EpisodeID, Root, Start, End, Closed, Lineage string
	Facts                                        []factView
	FactsCollapsible                             bool
	Reasons                                      []reasonView
	ReasonsCollapsible                           bool
	Inferences                                   []inferenceView
	InferencesCollapsible                        bool
	SuggestedRule                                string
	Graph                                        graphView
	Timeline                                     timelineView
	Events                                       []eventView
	Edges                                        []edgeView
	// FeatureSchema is 0 without features.
	FeatureSchema int
	// Model is "" when no model judged the episode.
	Model     string
	Features  []featureView
	ScriptCSP string
	Script    template.JS
}

type featureView struct{ Name, Group, Raw, Value string }

type factView struct {
	Text, Outcome, Class, Time string
	Evidence                   []int64
}

type reasonView struct {
	Source, Detector, Text, Window string
	Evidence                       []int64
}

type inferenceView struct {
	Text, Unverifiable string
	Evidence           []int64
}

type eventView struct {
	ID                                                int64
	Time, Kind, Op, Outcome, Class, Proc, Exe, Object string
	Bytes, Hook, Reason, Count                        string
}

type edgeView struct {
	Src, Dst, Type, Outcome, Class, Hook, Reason, First, Last, Count, Bytes string
	Events                                                                  []int64
}

func renderHTML(f *doc.Finding) ([]byte, error) {
	v := htmlView{
		ID:            strconv.FormatInt(f.ID, 10),
		Severity:      shown(string(f.Severity)),
		Score:         scoreText(f.Sources, f.Score),
		Sources:       shownJoin(f.Sources, ", "),
		Dataset:       shown(f.Dataset),
		Tags:          shownJoin(f.Tags, ", "),
		Verdict:       verdictText(f.Verdict),
		Repeats:       repeatsText(f.Repeats, f.LastRepeat),
		Title:         shown(f.Title),
		EpisodeID:     shown(f.Episode.ID),
		Root:          procText(f.Episode.Root),
		Start:         wallUTC(f.Episode.Start),
		End:           wallUTC(f.Episode.End),
		Closed:        shown(f.Episode.Closed),
		Lineage:       shownJoin(f.Lineage, " > "),
		SuggestedRule: shown(f.SuggestedRule),
		Graph:         layoutGraph(f.Graph),
		Timeline:      layoutTimeline(f.Timeline),
		ScriptCSP:     graphScriptCSP,
		Script:        graphScriptBody,
	}
	for _, x := range f.Facts {
		v.Facts = append(v.Facts, factView{Text: shown(x.Text), Outcome: x.Outcome.Label(),
			Class: outcomeClass(x.Outcome), Time: wallUTC(x.Wall), Evidence: x.Evidence})
	}
	v.FactsCollapsible = len(v.Facts) > collapseThreshold
	for _, x := range f.Reasons {
		v.Reasons = append(v.Reasons, reasonView{Source: shown(string(x.Source)),
			Detector: shown(x.Detector), Text: shown(x.Text), Window: windowText(x.Window),
			Evidence: x.Evidence})
	}
	v.ReasonsCollapsible = len(v.Reasons) > collapseThreshold
	for _, x := range f.Inferences {
		v.Inferences = append(v.Inferences, inferenceView{Text: shown(x.Text),
			Unverifiable: shown(x.Unverifiable), Evidence: x.Evidence})
	}
	v.InferencesCollapsible = len(v.Inferences) > collapseThreshold
	for i := range f.Timeline {
		v.Events = append(v.Events, eventViewOf(&f.Timeline[i].Record))
	}
	for _, e := range f.Graph.Edges {
		v.Edges = append(v.Edges, edgeView{Src: shown(string(e.Src)), Dst: shown(string(e.Dst)),
			Type: shown(string(e.Type)), Outcome: e.Outcome.Label(), Class: outcomeClass(e.Outcome),
			Hook: shown(e.Hook), Reason: shown(e.Reason), First: wallUTC(e.FirstTS),
			Last: wallUTC(e.LastTS), Count: strconv.FormatUint(e.Count, 10),
			Bytes: bytesText(e.Bytes, e.BytesKnown), Events: e.Events})
	}
	if f.Model != nil {
		v.Model = shown(f.Model.String())
	}
	if f.Features != nil {
		v.FeatureSchema = f.Features.Schema
		for _, x := range f.Features.Values {
			v.Features = append(v.Features, featureView{Name: shown(x.Name), Group: shown(x.Group),
				Raw: strconv.FormatFloat(x.Raw, 'g', -1, 64), Value: strconv.FormatFloat(float64(x.Value), 'g', 6, 32)})
		}
	}
	var b bytes.Buffer
	if err := htmlTemplate.Execute(&b, v); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

func eventViewOf(r *forensics.Record) eventView {
	obj := r.Path
	if r.Dest != "" {
		obj += " -> " + r.Dest
	}
	for _, s := range []string{r.Endpoint, r.Domain, r.File.String()} {
		if obj == "" && s != "0:0" {
			obj = s
		}
	}
	if r.Resource != "" {
		obj += " [" + r.Resource + "]"
	}
	count := ""
	if r.Count > 1 {
		count = strconv.FormatUint(uint64(r.Count), 10)
	}
	b := ""
	if r.Bytes > 0 {
		b = strconv.FormatInt(r.Bytes, 10) + " B"
	}
	return eventView{ID: r.ID, Time: wallUTC(r.Wall), Kind: r.Kind.String(), Op: shown(r.Op),
		Outcome: r.Outcome.Label(), Class: outcomeClass(r.Outcome), Proc: procText(r.Proc),
		Exe:    shown(r.ExePath) + " (" + r.Exe.String() + ") " + shown(r.Comm),
		Object: shown(obj), Bytes: b, Hook: shown(r.Hook), Reason: shown(r.Reason), Count: count}
}

// shown makes attacker-named text safe to look at: control and format characters (bidi
// overrides, zero-width joiners) are written as [U+XXXX] instead of reordering or hiding text.
func shown(s string) string {
	var b strings.Builder
	for _, r := range s {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			fmt.Fprintf(&b, "[U+%04X]", r)
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

func shownJoin[S ~string](items []S, sep string) string {
	out := make([]string, len(items))
	for i, s := range items {
		out[i] = shown(string(s))
	}
	return strings.Join(out, sep)
}

// shownShort is shown truncated to n runes for an svg label; the full text goes in its title.
func shownShort(s string, n int) string {
	r := []rune(shown(s))
	if len(r) <= n {
		return string(r)
	}
	return string(r[:n-3]) + "..."
}

func wallUTC(ns int64) string {
	if ns == 0 {
		return "-"
	}
	return time.Unix(0, ns).UTC().Format("2006-01-02 15:04:05.000")
}

func procText(p forensics.ProcKey) string {
	return "pid " + strconv.FormatUint(uint64(p.PID), 10) +
		" (start " + strconv.FormatUint(p.StartTime, 10) + ", boot " + shown(p.BootID) + ")"
}

func outcomeClass(o forensics.Outcome) string {
	switch o {
	case forensics.OutcomeAllowed, forensics.OutcomeDenied, forensics.OutcomeFailed:
		return o.String()
	}
	return "unknown"
}

func bytesText(n int64, known bool) string {
	switch {
	case known:
		return strconv.FormatInt(n, 10) + " B"
	case n > 0:
		return ">=" + strconv.FormatInt(n, 10) + " B (some sizes unknown)"
	}
	return ""
}

func scoreText(sources []doc.Source, score float64) string {
	if !slices.Contains(sources, doc.SourceModel) {
		return "rule-only (no model score)"
	}
	if score == 0 {
		return "none (the model could not score it)"
	}
	return strconv.FormatFloat(score, 'f', -1, 64) + " (percentile, not a verdict)"
}

func repeatsText(n int, last int64) string {
	if n == 0 {
		return ""
	}
	return strconv.Itoa(n) + " similar hit(s) of the same detector and exe grouped here, the last at " + wallUTC(last)
}

func verdictText(v doc.Verdict) string {
	if v == doc.VerdictNone {
		return "not marked"
	}
	return shown(string(v))
}

func windowText(w doc.Window) string {
	if w == (doc.Window{}) {
		return ""
	}
	days := (w.To - w.From) / int64(24*time.Hour)
	return "history window " + wallUTC(w.From) + " to " + wallUTC(w.To) + " UTC (" +
		strconv.FormatInt(days, 10) + " days)"
}
