package report

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert/yaml"
	"github.com/stretchr/testify/require"

	"github.com/Virgula0/app-listener/internal/forensics/doc"
)

const hexHash = "9b1f0c4e2d7a8b3c5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d"

func sampleDataset() *doc.DatasetReport {
	f := sampleFinding()
	second := doc.Summarize(f)
	second.ID, second.Repeats, second.LastRepeat, second.Verdict = 4822, 3, t0+3600_000*ms, doc.VerdictBenign
	second.Sources, second.Score = []doc.Source{doc.SourceRule}, 0
	return &doc.DatasetReport{
		Schema: doc.SchemaVersion,
		Dataset: doc.DatasetInfo{ID: "ds-2026-12", Name: "laptop", Created: t0 - 86400_000*ms,
			RetentionSec: 7 * 86400, MaxSize: 16 << 30, AlertBudget: 3, BaselineMaxSec: 14 * 86400,
			Rows: 154508, Size: 27 << 20, Hash: hexHash, Phase: "detection", BaselineSec: 86400,
			BaselineSize: 20 << 20, Pruned: 1, Open: 3},
		Segments: []doc.SegmentInfo{
			{ID: 1, Phase: "baseline", Start: t0 - 86400_000*ms, End: t0 - 1000*ms, Rows: 120000, Sealed: true,
				Hash: hexHash, FirstID: 1, LastID: 120000},
			{ID: 2, Phase: "detection", Start: t0, End: t0 + 3600_000*ms, Rows: 34508, Drops: 1259027,
				Degraded: []string{"network: exe unnamed", "monitor: vfs_read: no byte counts"}, Sealed: true,
				Pruned: true, Hash: hexHash, FirstID: 120001, LastID: 154508},
			{ID: 3, Phase: "detection", Start: t0 + 3601_000*ms},
		},
		Integrity: doc.Integrity{Verified: true},
		Findings:  []doc.FindingSummary{doc.Summarize(f), second},
		Notes:     []string{"truncated: showing the newest 2 findings"},
	}
}

func hostileDataset() *doc.DatasetReport {
	r := sampleDataset()
	h := hostileFinding()
	r.Findings[0] = doc.Summarize(h)
	r.Dataset.Name = hostileYAML
	r.Integrity = doc.Integrity{Problem: "forensics: integrity check failed: segment 2: " + hostileBidi}
	r.Notes = append(r.Notes, hostileComm)
	return r
}

func renderDS(t *testing.T, r *doc.DatasetReport, format Format) []byte {
	t.Helper()
	out, err := RenderDataset(r, format)
	require.NoError(t, err, format)
	return out
}

func TestReport_DatasetFormatsAgree(t *testing.T) {
	for name, mk := range map[string]func() *doc.DatasetReport{"sample": sampleDataset, "hostile": hostileDataset} {
		t.Run(name, func(t *testing.T) {
			in := mk()
			var fromJSON doc.DatasetReport
			require.NoError(t, json.Unmarshal(renderDS(t, in, FormatJSON), &fromJSON))
			require.Equal(t, *in, fromJSON, "json")

			var tree any
			require.NoError(t, yaml.Unmarshal(renderDS(t, in, FormatYAML), &tree))
			viaJSON, err := json.Marshal(tree)
			require.NoError(t, err)
			var fromYAML doc.DatasetReport
			require.NoError(t, json.Unmarshal(viaJSON, &fromYAML))
			require.Equal(t, fromJSON, fromYAML, "json and yaml disagree")

			require.Equal(t, fromJSON, parseDatasetCSV(t, renderDS(t, in, FormatCSV)), "json and csv disagree")
		})
	}
}

func TestReport_DatasetSchemaStampedAndChecked(t *testing.T) {
	r := sampleDataset()
	r.Schema = 0
	var got doc.DatasetReport
	require.NoError(t, json.Unmarshal(renderDS(t, r, FormatJSON), &got))
	require.Equal(t, doc.SchemaVersion, got.Schema)
	require.Equal(t, 0, r.Schema, "RenderDataset must not mutate its input")
	r.Schema = doc.SchemaVersion + 1
	for _, format := range allFormats {
		_, err := RenderDataset(r, format)
		require.Error(t, err, format)
	}
	_, err := RenderDataset(nil, FormatJSON)
	require.Error(t, err)
	_, err = RenderDataset(sampleDataset(), "xml")
	require.Error(t, err)
}

func TestReport_DatasetGolden(t *testing.T) {
	for _, format := range allFormats {
		t.Run(string(format), func(t *testing.T) {
			got := renderDS(t, sampleDataset(), format)
			path := filepath.Join("testdata", "dataset."+string(format))
			if *update {
				require.NoError(t, os.WriteFile(path, got, 0o644))
			}
			want, err := os.ReadFile(path)
			require.NoError(t, err)
			require.Equal(t, string(want), string(got))
		})
	}
}

func TestReport_DatasetHTMLEscapesHostileStrings(t *testing.T) {
	out := string(renderDS(t, hostileDataset(), FormatHTML))
	lower := strings.ToLower(out)
	allowed := map[string]bool{}
	for n := range strings.FieldsSeq("!doctype html head meta title style body h1 h2 h3 p span code div details summary ul li table tr th td") {
		allowed[n] = true
	}
	for _, tag := range htmlTag.FindAllStringSubmatch(lower, -1) {
		require.True(t, allowed[tag[1]], "injected element %q", tag[0])
		require.NotRegexp(t, `\son[a-z]+\s*=`, tag[0], "event handler attribute")
	}
	require.Equal(t, 1, strings.Count(lower, "</style>"), "only the stylesheet's own close")
	require.Contains(t, out, `default-src 'none'`)
	require.NotContains(t, out, "\u202e", "bidi overrides are shown, never applied")
	require.Contains(t, out, "NOT VERIFIED", "a failed check is stated")
}

func TestReport_DatasetHTMLDynamicCollapse(t *testing.T) {
	few := sampleDataset()
	for i := range few.Findings {
		few.Findings[i].Reasons = few.Findings[i].Reasons[:1]
	}
	small := string(renderDS(t, few, FormatHTML))
	require.NotContains(t, small, `<details class="collapse">`)

	big := sampleDataset()
	// Add > collapseThreshold facts/reasons on finding 0 AND > collapseThreshold findings overall.
	for i := range 5 {
		big.Findings[0].Facts = append(big.Findings[0].Facts, doc.Fact{Text: "extra fact " + strconv.Itoa(i)})
	}
	for i := range 5 {
		f := big.Findings[1]
		f.ID += int64(i + 1)
		big.Findings = append(big.Findings, f)
	}
	out := string(renderDS(t, big, FormatHTML))
	require.Contains(t, out, "Show all 7 findings")
	require.Contains(t, out, "Show 11 observed facts and reasons")
	// Dataset and Segments tables are rendered completely without collapsing.
	segmentsIdx := strings.Index(out, "<h2>Segments</h2>")
	findingsIdx := strings.Index(out, "<h2>Findings")
	require.Greater(t, findingsIdx, segmentsIdx)
	require.NotContains(t, out[:findingsIdx], `<details class="collapse">`)
}

func TestReport_DatasetCSVNeutralizesFormulas(t *testing.T) {
	r := csv.NewReader(bytes.NewReader(renderDS(t, hostileDataset(), FormatCSV)))
	r.FieldsPerRecord = -1
	rows, err := r.ReadAll()
	require.NoError(t, err)
	var sawComm bool
	for _, row := range rows {
		for _, cell := range row {
			if cell != "" {
				require.NotContains(t, "=+-@\t\r", cell[:1], "cell %q starts a formula", cell)
			}
			sawComm = sawComm || cell == "'"+hostileComm
		}
	}
	require.True(t, sawComm, "lineage comm kept, prefixed")
}

// parseDatasetCSV reads every table back, undoing the formula guard.
func parseDatasetCSV(t *testing.T, data []byte) doc.DatasetReport {
	t.Helper()
	r := csv.NewReader(bytes.NewReader(data))
	r.FieldsPerRecord = -1
	rows, err := r.ReadAll()
	require.NoError(t, err)
	var (
		out    doc.DatasetReport
		header []string
		byID   = map[int64]int{}
	)
	out.Schema = doc.SchemaVersion
	for _, row := range rows {
		for i, c := range row {
			row[i] = strings.TrimPrefix(c, "'")
		}
		if row[0] == "table" {
			header = row
			continue
		}
		require.Len(t, row, len(header))
		c := map[string]string{}
		for i, h := range header {
			c[h] = row[i]
		}
		p := csvParser{t: t, c: c}
		switch row[0] {
		case "dataset":
			out.Dataset, out.Integrity = p.dataset()
		case "segment":
			out.Segments = append(out.Segments, p.segment())
		case "finding":
			byID[p.i64("id")] = len(out.Findings)
			out.Findings = append(out.Findings, p.finding())
		case "lineage":
			f := &out.Findings[byID[p.i64("finding")]]
			require.Equal(t, len(f.Lineage), int(p.i64("step")))
			f.Lineage = append(f.Lineage, c["label"])
		case "fact":
			f := &out.Findings[byID[p.i64("finding")]]
			f.Facts = append(f.Facts, doc.Fact{Text: c["text"], Outcome: outcomeByName(t, c["outcome"]),
				Wall: p.i64("wall"), Evidence: p.ids("evidence")})
		case "reason":
			f := &out.Findings[byID[p.i64("finding")]]
			f.Reasons = append(f.Reasons, doc.Reason{Source: doc.Source(c["source"]), Detector: c["detector"],
				Text: c["text"], Window: doc.Window{From: p.i64("window_from"), To: p.i64("window_to")},
				Evidence: p.ids("evidence")})
		case "note":
			out.Notes = append(out.Notes, c["text"])
		default:
			t.Fatalf("unknown table %q", row[0])
		}
	}
	return out
}

type csvParser struct {
	t *testing.T
	c map[string]string
}

func (p csvParser) i64(k string) int64 {
	v, err := strconv.ParseInt(p.c[k], 10, 64)
	require.NoError(p.t, err, k)
	return v
}

func (p csvParser) bool(k string) bool {
	v, err := strconv.ParseBool(p.c[k])
	require.NoError(p.t, err, k)
	return v
}

func (p csvParser) ids(k string) []int64 {
	var out []int64
	for f := range strings.FieldsSeq(p.c[k]) {
		v, err := strconv.ParseInt(f, 10, 64)
		require.NoError(p.t, err, k)
		out = append(out, v)
	}
	return out
}

func (p csvParser) dataset() (doc.DatasetInfo, doc.Integrity) {
	c := p.c
	return doc.DatasetInfo{ID: c["id"], Name: c["name"], Created: p.i64("created"),
			RetentionSec: p.i64("retention_sec"), MaxSize: p.i64("max_size"), AlertBudget: int(p.i64("alert_budget")),
			BaselineMaxSec: p.i64("baseline_max_sec"), Rows: p.i64("rows"), Size: p.i64("size"), Hash: c["hash"],
			Phase: c["phase"], BaselineSec: p.i64("baseline_sec"), BaselineSize: p.i64("baseline_size"),
			Pruned: int(p.i64("pruned")), Open: p.i64("open")},
		doc.Integrity{Verified: p.bool("verified"), Problem: c["problem"]}
}

func (p csvParser) segment() doc.SegmentInfo {
	var degraded []string
	if d := p.c["degraded"]; d != "" {
		degraded = strings.Split(d, "; ")
	}
	return doc.SegmentInfo{ID: p.i64("id"), Phase: p.c["phase"], Start: p.i64("start"), End: p.i64("end"),
		Rows: p.i64("rows"), Drops: p.i64("drops"), Degraded: degraded, Hash: p.c["hash"],
		Sealed: p.bool("sealed"), Pruned: p.bool("pruned"), FirstID: p.i64("first_id"), LastID: p.i64("last_id")}
}

func (p csvParser) finding() doc.FindingSummary {
	var sources []doc.Source
	for s := range strings.FieldsSeq(p.c["sources"]) {
		sources = append(sources, doc.Source(s))
	}
	score, err := strconv.ParseFloat(p.c["score"], 64)
	require.NoError(p.t, err)
	return doc.FindingSummary{ID: p.i64("id"), Severity: doc.Severity(p.c["severity"]), Score: score,
		Sources: sources, Title: p.c["title"], Episode: p.c["episode"], Start: p.i64("start"), End: p.i64("end"),
		Verdict: doc.Verdict(p.c["verdict"]), Repeats: int(p.i64("repeats")), LastRepeat: p.i64("last_repeat")}
}
