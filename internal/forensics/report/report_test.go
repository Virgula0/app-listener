package report

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert/yaml"
	"github.com/stretchr/testify/require"

	"github.com/Virgula0/app-listener/internal/forensics"
	"github.com/Virgula0/app-listener/internal/forensics/doc"
	"github.com/Virgula0/app-listener/internal/forensics/graph"
	"github.com/Virgula0/app-listener/internal/safeio"
)

// htmlTag matches every real tag: data never carries a raw '<' past html/template.
var htmlTag = regexp.MustCompile(`</?([a-z0-9!]+)[^>]*>`)

var update = flag.Bool("update", false, "rewrite testdata golden files")

var allFormats = []Format{FormatHTML, FormatCSV, FormatJSON, FormatYAML}

func render(t *testing.T, f *doc.Finding, format Format) []byte {
	t.Helper()
	out, err := Render(f, format)
	require.NoError(t, err, format)
	return out
}

// TestReport_FormatsAgree parses json, yaml and csv back: each must state exactly what json does,
// and json what the finding does (except non-UTF-8 bytes, which every format writes as U+FFFD).
func TestReport_FormatsAgree(t *testing.T) {
	cases := map[string]func() *doc.Finding{"sample": sampleFinding, "hostile": hostileFinding, "non-utf8": nonUTF8Finding}
	for name, mk := range cases {
		t.Run(name, func(t *testing.T) {
			in := mk()

			var fromJSON doc.Finding
			require.NoError(t, json.Unmarshal(render(t, in, FormatJSON), &fromJSON))
			if name != "non-utf8" {
				require.Equal(t, *in, fromJSON, "json")
			}

			var tree any
			require.NoError(t, yaml.Unmarshal(render(t, in, FormatYAML), &tree))
			viaJSON, err := json.Marshal(tree)
			require.NoError(t, err)
			var fromYAML doc.Finding
			require.NoError(t, json.Unmarshal(viaJSON, &fromYAML))
			require.Equal(t, fromJSON, fromYAML, "json and yaml disagree")

			recs, edges, feats, scored := parseCSV(t, render(t, in, FormatCSV))
			wantRecs := make([]forensics.Record, len(fromJSON.Timeline))
			for i, e := range fromJSON.Timeline {
				wantRecs[i] = e.Record
			}
			require.Equal(t, wantRecs, recs, "json and csv events disagree")
			wantEdges := make([]graph.Edge, len(fromJSON.Graph.Edges))
			for i, e := range fromJSON.Graph.Edges {
				wantEdges[i] = *e
			}
			require.Equal(t, wantEdges, edges, "json and csv edges disagree")
			var wantFeats []doc.FeatureValue
			if fromJSON.Features != nil {
				wantFeats = fromJSON.Features.Values
			}
			require.Equal(t, wantFeats, feats, "json and csv features disagree")
			require.Equal(t, fromJSON.Model, scored, "json and csv model scores disagree")
		})
	}
}

func TestReport_SchemaStampedAndChecked(t *testing.T) {
	f := sampleFinding()
	f.Schema = 0
	var got doc.Finding
	require.NoError(t, json.Unmarshal(render(t, f, FormatJSON), &got))
	require.Equal(t, doc.SchemaVersion, got.Schema)
	require.Equal(t, 0, f.Schema, "Render must not mutate its input")

	f.Schema = doc.SchemaVersion + 1
	for _, format := range allFormats {
		_, err := Render(f, format)
		require.Error(t, err, format)
	}
	_, err := Render(nil, FormatJSON)
	require.Error(t, err)
	_, err = Render(sampleFinding(), "xml")
	require.Error(t, err)
}

func TestReport_Golden(t *testing.T) {
	for _, format := range allFormats {
		t.Run(string(format), func(t *testing.T) {
			got := render(t, sampleFinding(), format)
			path := filepath.Join("testdata", "finding."+string(format))
			if *update {
				require.NoError(t, os.WriteFile(path, got, 0o644))
			}
			want, err := os.ReadFile(path)
			require.NoError(t, err)
			require.Equal(t, string(want), string(got))
		})
	}
}

func TestReport_HTMLEscapesHostileStrings(t *testing.T) {
	out := string(render(t, hostileFinding(), FormatHTML))
	lower := strings.ToLower(out)

	allowed := map[string]bool{}
	for n := range strings.FieldsSeq("!doctype html head meta title style body h1 h2 p span code " +
		"ul li a pre div button details summary svg defs marker polygon g path text rect line circle " +
		"table tr th td script") {
		allowed[n] = true
	}
	for _, tag := range htmlTag.FindAllStringSubmatch(lower, -1) {
		require.True(t, allowed[tag[1]], "injected element %q", tag[0])
		require.NotRegexp(t, `\son[a-z]+\s*=`, tag[0], "event handler attribute")
	}
	require.Equal(t, 2, strings.Count(lower, "<svg"), "only the graph and timeline svgs")
	require.Equal(t, 1, strings.Count(lower, "<script"), "only the static graph script")
	require.Equal(t, 1, strings.Count(lower, "</script>"), "only the static graph script close")
	require.Equal(t, 1, strings.Count(lower, "</style>"), "only the stylesheet's own close")
	require.Equal(t, strings.Count(lower, "<title>"), strings.Count(lower, "</title>"), "no injected close tag")
	require.Contains(t, out, `default-src 'none'`, "CSP forbids fetches")
	require.Contains(t, out, "script-src 'sha256-", "CSP pins script by exact SHA-256 hash")
	require.NotContains(t, out, "\u202e", "bidi overrides are shown, never applied")
	require.Contains(t, out, `[U&#43;202E]`, "shown as a visible code point")
	require.Contains(t, out, "&lt;script&gt;alert(1)&lt;/script&gt;")
}

func TestReport_CSVNeutralizesFormulas(t *testing.T) {
	r := csv.NewReader(bytes.NewReader(render(t, hostileFinding(), FormatCSV)))
	r.FieldsPerRecord = -1
	rows, err := r.ReadAll()
	require.NoError(t, err)
	var sawComm bool
	for _, row := range rows {
		for _, cell := range row {
			if cell == "" {
				continue
			}
			require.NotContains(t, "=+-@\t\r", cell[:1], "cell %q starts a formula", cell)
			sawComm = sawComm || cell == "'"+hostileComm
		}
	}
	require.True(t, sawComm, "comm cell is kept, prefixed")
}

func TestParseFormat(t *testing.T) {
	for _, f := range allFormats {
		got, err := ParseFormat(string(f))
		require.NoError(t, err)
		require.Equal(t, f, got)
	}
	_, err := ParseFormat("xml")
	require.Error(t, err)
}

func TestWriteFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "finding.json")
	require.NoError(t, WriteFile(path, sampleFinding(), FormatJSON, -1, -1))
	got, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Equal(t, render(t, sampleFinding(), FormatJSON), got)
	st, err := os.Stat(path)
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0o600), st.Mode().Perm(), "reports disclose protected paths")

	real := filepath.Join(dir, "real")
	require.NoError(t, os.Mkdir(real, 0o700))
	link := filepath.Join(dir, "link")
	require.NoError(t, os.Symlink(real, link))
	err = WriteFile(filepath.Join(link, "out.html"), sampleFinding(), FormatHTML, -1, -1)
	require.True(t, errors.Is(err, safeio.ErrSymlink), "symlinked parent refused, got %v", err)
	_, err = os.Stat(filepath.Join(real, "out.html"))
	require.True(t, os.IsNotExist(err))
}

// parseCSV reads the events and edges tables back, undoing the formula guard.
func parseCSV(t *testing.T, data []byte) (recs []forensics.Record, edges []graph.Edge, feats []doc.FeatureValue,
	scored *doc.ModelScore,
) {
	t.Helper()
	r := csv.NewReader(bytes.NewReader(data))
	r.FieldsPerRecord = -1
	rows, err := r.ReadAll()
	require.NoError(t, err)
	var header []string
	for _, row := range rows {
		for i, c := range row {
			if strings.HasPrefix(c, "'") {
				row[i] = c[1:]
			}
		}
		if row[0] == "table" {
			header = row
			continue
		}
		cell := map[string]string{}
		require.Len(t, row, len(header))
		for i, h := range header {
			cell[h] = row[i]
		}
		switch row[0] {
		case "event":
			recs = append(recs, csvRecord(t, cell))
		case "edge":
			edges = append(edges, csvEdge(t, cell))
		case "feature":
			raw, err := strconv.ParseFloat(cell["raw"], 64)
			require.NoError(t, err)
			val, err := strconv.ParseFloat(cell["value"], 32)
			require.NoError(t, err)
			feats = append(feats, doc.FeatureValue{Name: cell["name"], Group: cell["group"], Raw: raw,
				Value: float32(val)})
		case "model":
			num := func(k string) float64 {
				v, err := strconv.ParseFloat(cell[k], 64)
				require.NoError(t, err, k)
				return v
			}
			if scored == nil {
				scored = &doc.ModelScore{Name: cell["name"], Hash: cell["hash"], Threshold: num("threshold"),
					Unscored: cell["unscored"]}
			}
			if cell["kind"] != "" {
				scored.Scores = append(scored.Scores, doc.KindScore{Kind: cell["kind"], Raw: num("raw"),
					Percentile: num("percentile")})
			}
		default:
			t.Fatalf("unknown table %q", row[0])
		}
	}
	return recs, edges, feats, scored
}

func csvRecord(t *testing.T, c map[string]string) forensics.Record {
	i64 := func(k string) int64 { v, err := strconv.ParseInt(c[k], 10, 64); require.NoError(t, err, k); return v }
	u64 := func(k string) uint64 { v, err := strconv.ParseUint(c[k], 10, 64); require.NoError(t, err, k); return v }
	return forensics.Record{
		ID: i64("id"), Kind: kindByName(t, c["kind"]), Op: c["op"], Wall: i64("wall"), KTime: u64("ktime"),
		Proc:    forensics.ProcKey{BootID: c["boot_id"], PID: uint32(u64("pid")), StartTime: u64("start_time")},
		Parent:  forensics.ProcKey{BootID: c["parent_boot_id"], PID: uint32(u64("parent_pid")), StartTime: u64("parent_start_time")},
		UID:     uint32(u64("uid")),
		Exe:     forensics.InodeKey{Dev: u64("exe_dev"), Ino: u64("exe_ino")},
		ExePath: c["exe_path"], Comm: c["comm"],
		File: forensics.InodeKey{Dev: u64("file_dev"), Ino: u64("file_ino")},
		Path: c["path"], Dest: c["dest"], Resource: c["resource"],
		Endpoint: c["endpoint"], Proto: uint32(u64("proto")), Domain: c["domain"],
		Bytes: i64("bytes"), Outcome: outcomeByName(t, c["outcome"]),
		Hook: c["hook"], Reason: c["reason"], Count: uint32(u64("count")),
	}
}

func csvEdge(t *testing.T, c map[string]string) graph.Edge {
	i64 := func(s string) int64 { v, err := strconv.ParseInt(s, 10, 64); require.NoError(t, err, s); return v }
	var events []int64
	for f := range strings.FieldsSeq(c["events"]) {
		events = append(events, i64(f))
	}
	count, err := strconv.ParseUint(c["count"], 10, 64)
	require.NoError(t, err)
	known, err := strconv.ParseBool(c["bytes_known"])
	require.NoError(t, err)
	return graph.Edge{
		Src: graph.NodeID(c["src"]), Dst: graph.NodeID(c["dst"]), Type: graph.EdgeType(c["type"]),
		Outcome: outcomeByName(t, c["outcome"]), Hook: c["hook"], Reason: c["reason"],
		FirstTS: i64(c["first_ts"]), LastTS: i64(c["last_ts"]), Count: count,
		Bytes: i64(c["bytes"]), BytesKnown: known, Events: events,
	}
}

func kindByName(t *testing.T, s string) forensics.Kind {
	for k := forensics.KindFile; k <= forensics.KindLineage; k++ {
		if k.String() == s {
			return k
		}
	}
	t.Fatalf("unknown kind %q", s)
	return 0
}

func outcomeByName(t *testing.T, s string) forensics.Outcome {
	for o := forensics.OutcomeUnknown; o <= forensics.OutcomeFailed; o++ {
		if o.String() == s {
			return o
		}
	}
	t.Fatalf("unknown outcome %q", s)
	return 0
}

func TestReport_HTMLShowsTitle(t *testing.T) {
	out := string(render(t, sampleFinding(), FormatHTML))
	require.Contains(t, out, `<p class="title">node: read 411 B of /home/alice/.ssh/id_ed25519, then sent 4100 B to 1.2.3.4:443</p>`)
}

func TestReport_RepeatsShownInEveryFormat(t *testing.T) {
	f := sampleFinding()
	require.NotContains(t, string(render(t, f, FormatHTML)), "grouped here")
	f.Repeats, f.LastRepeat = 7, 1_800_000_000_000_000_000
	require.Contains(t, string(render(t, f, FormatHTML)), "7 similar hit(s) of the same detector and exe grouped here")
	require.Contains(t, string(render(t, f, FormatJSON)), `"repeats": 7`)
	require.Contains(t, string(render(t, f, FormatYAML)), "repeats: 7")
}

func TestReport_FeaturesInEveryFormat(t *testing.T) {
	f := sampleFinding()
	html := string(render(t, f, FormatHTML))
	require.Contains(t, html, "<h2>Features (schema v1)</h2>")
	require.Contains(t, html, "<td>secret_bytes_read</td><td>file</td><td>411</td>")
	_, _, feats, _ := parseCSV(t, render(t, f, FormatCSV))
	require.Equal(t, f.Features.Values, feats)

	f.Features = nil
	require.NotContains(t, string(render(t, f, FormatHTML)), "Features (schema")
	_, _, feats, _ = parseCSV(t, render(t, f, FormatCSV))
	require.Empty(t, feats)
}

func TestReport_HTMLDynamicCollapse(t *testing.T) {
	// Small sections (<= collapseThreshold) stay directly expanded without <details>.
	small := string(render(t, sampleFinding(), FormatHTML))
	require.NotContains(t, small, `<details class="collapse">`)

	// Large non-table sections (> collapseThreshold) get <details>; tables remain uncollapsed.
	big := sampleFinding()
	for i := range 7 {
		big.Facts = append(big.Facts, doc.Fact{
			Text: fmt.Sprintf("extra fact %d", i), Outcome: forensics.OutcomeAllowed,
			Wall: t0 + int64(i)*ms, Evidence: []int64{105},
		})
	}
	for i := range 4 {
		big.Reasons = append(big.Reasons, doc.Reason{
			Source: doc.SourceRule, Detector: fmt.Sprintf("det-%d", i), Text: fmt.Sprintf("reason %d", i),
		})
	}
	for i := range 6 {
		big.Inferences = append(big.Inferences, doc.Inference{Text: fmt.Sprintf("inference %d", i)})
	}
	out := string(render(t, big, FormatHTML))
	require.Equal(t, 3, strings.Count(out, `<details class="collapse">`))
	require.Contains(t, out, "Show all 10 observed facts")
	require.Contains(t, out, "Show all 7 reasons")
	require.Contains(t, out, "Show all 7 inferences")

	// Tables remain outside <details> so they are entirely rendered.
	eventsIdx := strings.Index(out, "<h2>Events</h2>")
	require.Greater(t, eventsIdx, 0)
	require.NotContains(t, out[eventsIdx:], `<details class="collapse">`)
}

func TestReport_HTMLGraphLayoutAvoidsLabelCollisionsAndClips(t *testing.T) {
	nProc := graph.NodeID("proc/" + boot + "/121204/9000000000")
	nodes := map[graph.NodeID]*graph.Node{
		nProc: {ID: nProc, Kind: graph.NodeProc, Label: "python[121204]"},
	}
	var edges []*graph.Edge
	for i := range 20 {
		nid := graph.NodeID(fmt.Sprintf("file/259:%03d", i))
		nodes[nid] = &graph.Node{ID: nid, Kind: graph.NodeFile, Label: fmt.Sprintf("/home/u/app/file_%02d.go", i)}
		edges = append(edges, &graph.Edge{
			Src: nProc, Dst: nid, Type: graph.EdgeRead, Outcome: forensics.OutcomeAllowed,
			FirstTS: t0, LastTS: t0 + int64(i)*int64(time.Millisecond), Count: uint64(i + 1),
			Bytes: int64((i + 1) * 1024), BytesKnown: true, Events: []int64{int64(100 + i)},
		})
	}
	// Parallel edges on the first file (like READ + STAT + WRITE + DENIED).
	firstFile := graph.NodeID("file/259:000")
	for _, et := range []graph.EdgeType{graph.EdgeWrite, graph.EdgeStat, graph.EdgeAttr} {
		edges = append(edges, &graph.Edge{
			Src: nProc, Dst: firstFile, Type: et, Outcome: forensics.OutcomeAllowed,
			FirstTS: t0, LastTS: t0, Count: 1, Events: []int64{200},
		})
	}
	// Skip-column edge from proc -> endpoint over the 20 files.
	nEP := graph.NodeID("endpoint/1.2.3.4:443/6")
	nodes[nEP] = &graph.Node{ID: nEP, Kind: graph.NodeEndpoint, Label: "1.2.3.4:443/tcp"}
	edges = append(edges, &graph.Edge{
		Src: nProc, Dst: nEP, Type: graph.EdgeConnect, Outcome: forensics.OutcomeAllowed,
		FirstTS: t0, LastTS: t0, Count: 1, Events: []int64{300},
	})

	gv := layoutGraph(graph.Graph{Nodes: nodes, Edges: edges})
	require.Greater(t, gv.W, 0)
	require.Greater(t, gv.H, 0)
	require.Len(t, gv.Edges, len(edges))

	// All labels and nodes stay strictly inside the SVG bounds (no negative/cropped coords).
	for _, n := range gv.Nodes {
		require.GreaterOrEqual(t, n.X, 0)
		require.GreaterOrEqual(t, n.Y, 0)
		require.LessOrEqual(t, n.X+gv.NodeW, gv.W)
		require.LessOrEqual(t, n.Y+gv.NodeH, gv.H)
	}
	for i, e := range gv.Edges {
		require.Greater(t, e.LX, 0, "edge %d X", i)
		require.Greater(t, e.LY, 0, "edge %d Y", i)
		require.Less(t, e.LX, gv.W, "edge %d X", i)
		require.Less(t, e.LY, gv.H, "edge %d Y", i)
		ob := makeOBB(float64(e.LX), float64(e.LY), float64(e.PillW), float64(e.PillH), e.Angle)
		for j := 0; j < i; j++ {
			ej := gv.Edges[j]
			obj := makeOBB(float64(ej.LX), float64(ej.LY), float64(ej.PillW), float64(ej.PillH), ej.Angle)
			require.Zero(t, obbOverlapDepth(ob, obj), "edge labels %d (%q) and %d (%q) overlap", i, e.Label, j, ej.Label)
		}
		for _, n := range gv.Nodes {
			nob := makeOBB(float64(n.X)+float64(gv.NodeW)/2, float64(n.Y)+float64(gv.NodeH)/2, float64(gv.NodeW), float64(gv.NodeH), 0)
			require.Zero(t, obbOverlapDepth(ob, nob), "edge label %d (%q) overlaps node %q", i, e.Label, n.ID)
		}
	}
}
