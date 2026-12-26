package report

import (
	"bytes"
	"encoding/csv"
	"errors"
	"fmt"
	"html/template"
	"strconv"
	"strings"
	"time"

	"github.com/Virgula0/app-listener/internal/forensics/doc"
	"github.com/Virgula0/app-listener/internal/forensics/report/embeds"
)

var datasetTemplate = template.Must(template.New("dataset").Parse(embeds.DatasetHTML()))

// RenderDataset renders r in format, stamping and checking its Schema like Render.
func RenderDataset(r *doc.DatasetReport, format Format) ([]byte, error) {
	if r == nil {
		return nil, errors.New("report: no dataset report")
	}
	if err := checkSchema("dataset report", r.Schema); err != nil {
		return nil, err
	}
	c := *r
	c.Schema = doc.SchemaVersion
	switch format {
	case FormatJSON:
		return renderJSON(&c)
	case FormatYAML:
		return renderYAML(&c, "# app-listener forensics dataset report\n")
	case FormatCSV:
		return renderDatasetCSV(&c)
	case FormatHTML:
		return renderDatasetHTML(&c)
	}
	return nil, fmt.Errorf("unknown report format %q", format)
}

// The dataset csv uses the finding csv's layout: a "table" row heads the rows after it. Lists of
// attacker-named text (lineage) get a row per item, so no separator can be forged inside a cell.
var (
	csvDatasetHeader = csvHeader("id", "name", "created", "created_utc", "retention_sec",
		"max_size", "alert_budget", "baseline_max_sec", "rows", "size", "hash", "phase",
		"baseline_sec", "baseline_size", "pruned", "open", "verified", "problem")
	csvSegmentHeader = csvHeader("id", "phase", "start", "start_utc", "end", "end_utc",
		"rows", "drops", "degraded", "hash", "sealed", "pruned", "first_id", "last_id")
	csvFindingHeader = csvHeader("id", "severity", "score", "sources", "title", "episode",
		"start", "start_utc", "end", "end_utc", "verdict", "repeats", "last_repeat")
	csvLineageHeader = csvHeader(colFinding, "step", "label")
	csvFactHeader    = csvHeader(colFinding, "text", colOutcome, "wall", "wall_utc", "evidence")
	csvReasonHeader  = csvHeader(colFinding, "source", "detector", "text", "window_from",
		"window_to", "evidence")
	csvNoteHeader = csvHeader("text")
)

func renderDatasetCSV(r *doc.DatasetReport) ([]byte, error) {
	var b bytes.Buffer
	w := csv.NewWriter(&b)
	write := func(row ...string) {
		for i, c := range row {
			row[i] = csvCell(c)
		}
		_ = w.Write(row) // a bytes.Buffer write can't fail; w.Error() below reports csv errors
	}
	i := func(v int64) string { return strconv.FormatInt(v, 10) }
	d := &r.Dataset
	write(csvDatasetHeader...)
	write("dataset", d.ID, d.Name, i(d.Created), wallUTC(d.Created), i(d.RetentionSec), i(d.MaxSize),
		strconv.Itoa(d.AlertBudget), i(d.BaselineMaxSec), i(d.Rows), i(d.Size), d.Hash, d.Phase,
		i(d.BaselineSec), i(d.BaselineSize), strconv.Itoa(d.Pruned), i(d.Open),
		strconv.FormatBool(r.Integrity.Verified), r.Integrity.Problem)
	write(csvSegmentHeader...)
	for _, g := range r.Segments {
		write("segment", i(g.ID), g.Phase, i(g.Start), wallUTC(g.Start), i(g.End), wallUTC(g.End),
			i(g.Rows), i(g.Drops), strings.Join(g.Degraded, "; "), g.Hash, strconv.FormatBool(g.Sealed),
			strconv.FormatBool(g.Pruned), i(g.FirstID), i(g.LastID))
	}
	write(csvFindingHeader...)
	for k := range r.Findings {
		f := &r.Findings[k]
		write(colFinding, i(f.ID), string(f.Severity), strconv.FormatFloat(f.Score, 'f', -1, 64),
			joinStrings(f.Sources, " "), f.Title, f.Episode, i(f.Start), wallUTC(f.Start), i(f.End),
			wallUTC(f.End), string(f.Verdict), strconv.Itoa(f.Repeats), i(f.LastRepeat))
	}
	write(csvLineageHeader...)
	for k := range r.Findings {
		for step, label := range r.Findings[k].Lineage {
			write("lineage", i(r.Findings[k].ID), strconv.Itoa(step), label)
		}
	}
	write(csvFactHeader...)
	for k := range r.Findings {
		for _, x := range r.Findings[k].Facts {
			write("fact", i(r.Findings[k].ID), x.Text, x.Outcome.String(), i(x.Wall), wallUTC(x.Wall),
				idList(x.Evidence))
		}
	}
	write(csvReasonHeader...)
	for k := range r.Findings {
		for _, x := range r.Findings[k].Reasons {
			write("reason", i(r.Findings[k].ID), string(x.Source), x.Detector, x.Text, i(x.Window.From),
				i(x.Window.To), idList(x.Evidence))
		}
	}
	write(csvNoteHeader...)
	for _, n := range r.Notes {
		write("note", n)
	}
	w.Flush()
	return b.Bytes(), w.Error()
}

func joinStrings[S ~string](items []S, sep string) string {
	out := make([]string, len(items))
	for i, s := range items {
		out[i] = string(s)
	}
	return strings.Join(out, sep)
}

func idList(ids []int64) string {
	out := make([]string, len(ids))
	for i, id := range ids {
		out[i] = strconv.FormatInt(id, 10)
	}
	return strings.Join(out, " ")
}

type datasetView struct {
	ID, Name, Created, Retention, MaxSize, AlertBudget, BaselineMax string
	Rows, Size, Hash, Phase, Baseline, Pruned, Open                 string
	Verified                                                        bool
	Problem                                                         string
	Segments                                                        []segmentView
	Findings                                                        []summaryView
	FindingsCollapsible                                             bool
	Notes                                                           []string
}

type segmentView struct {
	ID, Phase, Start, End, Rows, Drops, Degraded, Hash, State, IDs string
}

type summaryView struct {
	ID, Severity, Score, Sources, Title, Episode, Start, End, Lineage, Verdict, Repeats string
	Facts                                                                               []factView
	Reasons                                                                             []reasonView
	DetailsCount                                                                        int
	DetailsCollapsible                                                                  bool
}

func renderDatasetHTML(r *doc.DatasetReport) ([]byte, error) {
	d := &r.Dataset
	v := datasetView{
		ID: shown(d.ID), Name: shown(d.Name), Created: wallUTC(d.Created),
		Retention: secondsText(d.RetentionSec), MaxSize: sizeText(d.MaxSize),
		AlertBudget: strconv.Itoa(d.AlertBudget) + " findings/day", BaselineMax: secondsText(d.BaselineMaxSec),
		Rows: strconv.FormatInt(d.Rows, 10), Size: sizeText(d.Size), Hash: shown(d.Hash), Phase: shown(d.Phase),
		Baseline: secondsText(d.BaselineSec) + ", " + sizeText(d.BaselineSize),
		Pruned:   strconv.Itoa(d.Pruned), Open: "none",
		Verified: r.Integrity.Verified, Problem: shown(r.Integrity.Problem),
	}
	if d.Open != 0 {
		v.Open = "segment " + strconv.FormatInt(d.Open, 10) + " (collecting, not sealed yet: not covered by the check)"
	}
	for _, g := range r.Segments {
		v.Segments = append(v.Segments, segmentViewOf(&g))
	}
	for k := range r.Findings {
		v.Findings = append(v.Findings, summaryViewOf(&r.Findings[k]))
	}
	v.FindingsCollapsible = len(v.Findings) > collapseThreshold
	for _, n := range r.Notes {
		v.Notes = append(v.Notes, shown(n))
	}
	var b bytes.Buffer
	if err := datasetTemplate.Execute(&b, v); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

func segmentViewOf(g *doc.SegmentInfo) segmentView {
	state := "open"
	switch {
	case g.Pruned:
		state = "pruned (rows removed, metadata kept in the chain)"
	case g.Sealed:
		state = "sealed"
	}
	ids := ""
	if g.FirstID != 0 {
		ids = strconv.FormatInt(g.FirstID, 10) + "-" + strconv.FormatInt(g.LastID, 10)
	}
	return segmentView{ID: strconv.FormatInt(g.ID, 10), Phase: shown(g.Phase), Start: wallUTC(g.Start),
		End: wallUTC(g.End), Rows: strconv.FormatInt(g.Rows, 10), Drops: strconv.FormatInt(g.Drops, 10),
		Degraded: shownJoin(g.Degraded, "; "), Hash: shown(g.Hash), State: state, IDs: ids}
}

func summaryViewOf(f *doc.FindingSummary) summaryView {
	v := summaryView{ID: strconv.FormatInt(f.ID, 10), Severity: shown(string(f.Severity)),
		Score: scoreText(f.Sources, f.Score), Sources: shownJoin(f.Sources, ", "), Title: shown(f.Title),
		Episode: shown(f.Episode), Start: wallUTC(f.Start), End: wallUTC(f.End),
		Lineage: shownJoin(f.Lineage, " > "), Verdict: verdictText(f.Verdict),
		Repeats: repeatsText(f.Repeats, f.LastRepeat)}
	for _, x := range f.Facts {
		v.Facts = append(v.Facts, factView{Text: shown(x.Text), Outcome: x.Outcome.Label(),
			Class: outcomeClass(x.Outcome), Time: wallUTC(x.Wall), Evidence: x.Evidence})
	}
	for _, x := range f.Reasons {
		v.Reasons = append(v.Reasons, reasonView{Source: shown(string(x.Source)), Detector: shown(x.Detector),
			Text: shown(x.Text), Window: windowText(x.Window), Evidence: x.Evidence})
	}
	v.DetailsCount = len(v.Facts) + len(v.Reasons)
	v.DetailsCollapsible = v.DetailsCount > collapseThreshold
	return v
}

// secondsText is whole days when sec is a multiple of one, else a duration.
func secondsText(sec int64) string {
	const daySec = 24 * 3600
	switch {
	case sec == daySec:
		return "1 day"
	case sec > 0 && sec%daySec == 0:
		return strconv.FormatInt(sec/daySec, 10) + " days"
	}
	return (time.Duration(sec) * time.Second).String()
}

func sizeText(n int64) string {
	const unit = 1024
	if n < unit {
		return strconv.FormatInt(n, 10) + " B"
	}
	div, exp := int64(unit), 0
	for m := n / unit; m >= unit && exp < 4; m /= unit {
		div *= unit
		exp++
	}
	return strconv.FormatFloat(float64(n)/float64(div), 'f', 1, 64) + " " + string("KMGTP"[exp]) + "iB"
}
