package forensics

import (
	"bytes"
	"fmt"
	"regexp"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/stretchr/testify/require"

	"github.com/Virgula0/app-listener/internal/forensics"
	"github.com/Virgula0/app-listener/internal/forensics/doc"
	"github.com/Virgula0/app-listener/internal/forensics/graph"
	"github.com/Virgula0/app-listener/internal/forensics/store"
	"github.com/Virgula0/app-listener/internal/forensics/wire"
)

func TestForensicsCmd_Verbs(t *testing.T) {
	created := time.Date(2026, 12, 1, 9, 30, 0, 0, time.Local)
	createdText := created.Format("2006-01-02 15:04")
	episodeStart := time.Date(2026, 12, 18, 22, 5, 1, 0, time.Local)
	base := &store.Dataset{ID: "d1", Config: store.DatasetConfig{Name: "base"}}
	cases := []struct {
		name   string
		args   []string
		want   wire.Request
		resp   wire.Response
		stdout string
		// table: stdout compared column-wise (see columns) instead.
		table  []string
		stderr string
	}{
		{
			name:   "start named with retention in days",
			args:   []string{"dataset", "start", "--name", "base", "--retention", "30d"},
			want:   wire.Request{Op: wire.OpDatasetStart, Name: "base", RetentionSec: 30 * 86400, Progress: true},
			resp:   wire.Response{Dataset: base, Segment: &store.Segment{ID: 4, Dataset: "d1"}},
			stdout: "collecting dataset base (d1), baseline segment 4\n",
		},
		{
			name:   "start with a baseline cap",
			args:   []string{"dataset", "start", "--baseline-max", "3d"},
			want:   wire.Request{Op: wire.OpDatasetStart, BaselineMaxSec: 3 * 86400, Progress: true},
			resp:   wire.Response{Dataset: &store.Dataset{ID: "d9"}, Segment: &store.Segment{ID: 1}},
			stdout: "collecting dataset d9, baseline segment 1\n",
		},
		{
			name:   "start defaults",
			args:   []string{"dataset", "start"},
			want:   wire.Request{Op: wire.OpDatasetStart, Progress: true},
			resp:   wire.Response{Dataset: &store.Dataset{ID: "d9"}, Segment: &store.Segment{ID: 1}},
			stdout: "collecting dataset d9, baseline segment 1\n",
		},
		{
			name:   "start with a go duration",
			args:   []string{"dataset", "start", "--retention", "36h"},
			want:   wire.Request{Op: wire.OpDatasetStart, RetentionSec: 36 * 3600, Progress: true},
			resp:   wire.Response{Dataset: &store.Dataset{ID: "d9"}, Segment: &store.Segment{ID: 1}},
			stdout: "collecting dataset d9, baseline segment 1\n",
		},
		{
			name: "baseline stop",
			args: []string{"dataset", "baseline", "stop"},
			want: wire.Request{Op: wire.OpDatasetBaselineStop, Progress: true},
			resp: wire.Response{Dataset: base, Segment: &store.Segment{ID: 6, Phase: store.PhaseDetection},
				Notes: []string{"the baseline is 5m0s"}},
			stdout: "collecting dataset base (d1), detection segment 6\n",
			stderr: "note: the baseline is 5m0s\n",
		},
		{
			name:   "baseline restart",
			args:   []string{"dataset", "baseline", "restart"},
			want:   wire.Request{Op: wire.OpDatasetBaselineRestart, Progress: true},
			resp:   wire.Response{Dataset: base, Segment: &store.Segment{ID: 7}},
			stdout: "collecting dataset base (d1), baseline segment 7\n",
		},
		{
			name: "stop",
			args: []string{"dataset", "stop"},
			want: wire.Request{Op: wire.OpDatasetStop, Progress: true},
			resp: wire.Response{
				Segment: &store.Segment{
					ID: 4, Dataset: "d1", Rows: 120, Drops: 2, Hash: "abc", Sealed: true,
					Degraded: []string{"fexit/vfs_read", "bad\x1bprobe"},
				},
				Notes: []string{"pruned 1 segment\x1b[2J"},
			},
			stdout: "sealed segment 4 of dataset d1: 120 rows, 2 dropped, hash abc\n" +
				"degraded probes: fexit/vfs_read, bad?probe\n",
			stderr: "note: pruned 1 segment?[2J\n",
		},
		{
			name: "resume",
			args: []string{"dataset", "resume", "d1"},
			want: wire.Request{Op: wire.OpDatasetResume, Dataset: "d1", Progress: true},
			resp: wire.Response{Dataset: base, Segment: &store.Segment{ID: 5, Dataset: "d1", Phase: store.PhaseDetection},
				Notes: []string{"the baseline reached its cap (336h0m0s): collecting in detection"}},
			stdout: "collecting dataset base (d1), detection segment 5\n",
			stderr: "note: the baseline reached its cap (336h0m0s): collecting in detection\n",
		},
		{
			name: "ls",
			args: []string{"dataset", "ls"},
			want: wire.Request{Op: wire.OpDatasetLs},
			resp: wire.Response{Datasets: []store.Dataset{
				{
					ID: "d1", Config: store.DatasetConfig{Name: "base", BaselineMaxSec: 14 * 86400}, Created: created,
					Segments: 3, Rows: 1200, Size: 1536, Hash: "h1", Open: 7, BaselineSec: 2*3600 + 5*60 + 9,
				},
				{
					ID: "d2", Config: store.DatasetConfig{Name: "ev\x1b[31mil\tx", BaselineMaxSec: 36 * 3600},
					Created: created, Segments: 1, Size: 5 << 30, Pruned: 2, Phase: store.PhaseDetection,
					BaselineSec: 3 * 86400,
				},
				{ID: "d3", Created: created, Segments: 2, Open: 9, BaselineSec: 60},
			}, Active: &wire.Activity{Dataset: "d1", State: wire.StateStopping,
				Progress: &forensics.Progress{Stage: "sealing segment 7", Done: 600, Total: 1200}}},
			table: []string{
				"NAME|ID|STATUS|CREATED|PHASE|BASELINE|SEGMENTS|ROWS|SIZE|HASH|OPEN|PRUNED",
				"base|d1|stopping: sealing segment 7 50%|" + createdText + "|baseline|2h5m/14d|3|1200|1.5 KiB|h1|7|0",
				"ev?[31mil?x|d2|stopped|" + createdText + "|detection|3d/1d12h|1|0|5.0 GiB|-|-|2",
				"-|d3|interrupted|" + createdText + "|baseline|1m/7d|2|0|0 B|-|9|0",
			},
		},
		{
			name: "ls collecting",
			args: []string{"dataset", "ls"},
			want: wire.Request{Op: wire.OpDatasetLs},
			resp: wire.Response{Datasets: []store.Dataset{{ID: "d1", Created: created, Open: 4}},
				Active: &wire.Activity{Dataset: "d1", State: wire.StateCollecting}},
			table: []string{
				"NAME|ID|STATUS|CREATED|PHASE|BASELINE|SEGMENTS|ROWS|SIZE|HASH|OPEN|PRUNED",
				"-|d1|collecting|" + createdText + "|baseline|0m/7d|0|0|0 B|-|4|0",
			},
		},
		{
			name: "stats",
			args: []string{"dataset", "stats", "d1", "--top", "5"},
			want: wire.Request{Op: wire.OpDatasetStats, Dataset: "d1", Limit: 5},
			resp: wire.Response{Volume: &store.Volume{Rows: 200,
				ByOp: []store.VolumeGroup{{Kind: forensics.KindNet, Op: "RECV", Rows: 150}},
				ByExe: []store.VolumeGroup{{Kind: forensics.KindNet, Op: "RECV", Exe: forensics.InodeKey{Dev: 2049, Ino: 7},
					Comm: "fire\x1bfox", Rows: 100}},
				ByResource: []store.VolumeGroup{{Kind: forensics.KindGuard, Op: "READ", Resource: "firefox", Rows: 50}}}},
			table: []string{
				"dataset d1: 200 rows", "", "by op", "KIND|OP|ROWS|SHARE", "net|RECV|150|75.0%",
				"", "by program", "KIND|OP|EXE|COMM|DEV:INO|ROWS|SHARE", "net|RECV|-|fire?fox|2049:7|100|50.0%",
				"", "by resource", "KIND|OP|RESOURCE|ROWS|SHARE", "guard|READ|firefox|50|25.0%",
			},
		},
		{
			name:   "ls empty",
			args:   []string{"dataset", "ls"},
			want:   wire.Request{Op: wire.OpDatasetLs},
			stdout: "no datasets\n",
		},
		{
			name:   "rm",
			args:   []string{"dataset", "rm", "d1"},
			want:   wire.Request{Op: wire.OpDatasetRm, Dataset: "d1", Progress: true},
			stdout: "removed dataset d1\n",
		},
		{
			name: "findings ls filtered",
			args: []string{"findings", "ls", "--since", "2026-12-01", "--severity", "high"},
			want: wire.Request{
				Op: wire.OpFindingsLs, Severity: doc.SeverityHigh,
				Since: time.Date(2026, 12, 1, 0, 0, 0, 0, time.Local).UTC(),
			},
			resp: wire.Response{Findings: []*doc.Finding{
				{
					ID: 13, Severity: doc.SeverityHigh, Sources: []doc.Source{doc.SourceRule},
					Episode: graph.Episode{Start: episodeStart.UnixNano()},
					Title:   "node: read 411 B of /home/u/.ssh/id_ed25519",
					Reasons: []doc.Reason{{Text: "not the title either"}},
				},
				{
					ID: 12, Severity: doc.SeverityCritical, Sources: []doc.Source{doc.SourceRule},
					Verdict: doc.VerdictBenign,
					Episode: graph.Episode{Start: episodeStart.UnixNano()},
					Reasons: []doc.Reason{{Text: "read ~/.ssh/id_ed25519\x1b]0;x\x07 then connected out"}},
					Facts:   []doc.Fact{{Text: "not the title"}},
				},
				{
					ID: 11, Severity: doc.SeverityHigh, Sources: []doc.Source{doc.SourceRule, doc.SourceModel},
					Verdict: doc.VerdictMalicious, Score: 0.997,
					Episode: graph.Episode{Start: episodeStart.UnixNano()},
					Facts:   []doc.Fact{{Text: "npm opened ~/.npmrc"}},
				},
				{
					ID: 10, Severity: doc.SeverityHigh, Verdict: doc.VerdictIgnoreExe,
					Episode: graph.Episode{Start: episodeStart.UnixNano()},
				},
			}},
			table: []string{
				"ID|TIME|SEVERITY|SOURCE|SCORE|VERDICT|TITLE",
				"13|" + episodeStart.Format(time.DateTime) + "|high|rule|-|unmarked|node: read 411 B of /home/u/.ssh/id_ed25519",
				"12|" + episodeStart.Format(time.DateTime) + "|critical|rule|-|benign|read ~/.ssh/id_ed25519?]0;x? then connected out",
				"11|" + episodeStart.Format(time.DateTime) + "|high|rule,model|p99.7|malicious|npm opened ~/.npmrc",
				"10|" + episodeStart.Format(time.DateTime) + "|high|-|-|ignore-exe|-",
			},
		},
		{
			name:   "findings since a span ago",
			args:   []string{"findings", "ls", "--since", "7d"},
			want:   wire.Request{Op: wire.OpFindingsLs, Since: testNow.Add(-7 * 24 * time.Hour)},
			stdout: "no findings\n",
		},
		{
			name:   "findings since RFC 3339",
			args:   []string{"findings", "ls", "--since", "2026-12-18T10:00:00+02:00"},
			want:   wire.Request{Op: wire.OpFindingsLs, Since: time.Date(2026, 12, 18, 8, 0, 0, 0, time.UTC)},
			stdout: "no findings\n",
		},
		{
			name:   "verdict",
			args:   []string{"verdict", "7", "ignore-exe"},
			want:   wire.Request{Op: wire.OpVerdict, Finding: 7, Verdict: doc.VerdictIgnoreExe},
			stdout: "finding 7 marked ignore-exe\n",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d := stubSystem(t, func(*wire.Request) (*wire.Response, string) { return &tc.resp, "" })
			stdout, stderr, err := runCmd(tc.args...)
			require.NoError(t, err)
			require.Equal(t, []*wire.Request{&tc.want}, d.wait())
			require.True(t, d.ended, "END sent")
			require.Equal(t, 1, d.prompts)
			if tc.table != nil {
				require.Equal(t, tc.table, columns(stdout))
			} else {
				require.Equal(t, tc.stdout, stdout)
			}
			require.Equal(t, tc.stderr, stderr)
		})
	}
}

func TestRenderProgress(t *testing.T) {
	if got := renderProgress("sealing segment 3", 600, 1200, 0, 3*time.Second); got !=
		"sealing segment 3  [############            ]  50%  600/1200  3s" {
		t.Fatalf("bar: %q", got)
	}
	if got := renderProgress("stopping the probes", 0, 0, 1, 0); got != "/ stopping the probes  0s" {
		t.Fatalf("spinner: %q", got)
	}
}

var ansiEscape = regexp.MustCompile(`\x1b\[[0-9;]*m`)

func TestFindingsLs_ColorsAndAlignment(t *testing.T) {
	ts := time.Date(2026, 12, 22, 13, 7, 39, 0, time.Local).UnixNano()
	longTitle := "steam: read 1024 B of " + strings.Repeat("a/b/c/", 25)
	fs := []*doc.Finding{
		{ID: 218, Severity: doc.SeverityMedium, Sources: []doc.Source{doc.SourceRule}, Verdict: doc.VerdictBenign,
			Episode: graph.Episode{Start: ts}, Title: "TAG_0 " + longTitle},
		{ID: 217, Severity: doc.SeverityMedium, Sources: []doc.Source{doc.SourceRule}, Verdict: doc.VerdictMalicious,
			Episode: graph.Episode{Start: ts}, Title: "TAG_1 short"},
		{ID: 216, Severity: doc.SeverityMedium, Sources: []doc.Source{doc.SourceRule}, Verdict: doc.VerdictIgnoreExe,
			Episode: graph.Episode{Start: ts}, Title: "TAG_2 ignored"},
		{ID: 215, Severity: doc.SeverityMedium, Sources: []doc.Source{doc.SourceRule}, Verdict: doc.VerdictNone,
			Episode: graph.Episode{Start: ts}, Title: "TAG_3 pending"},
	}
	var buf bytes.Buffer
	require.NoError(t, renderFindingsTable(&buf, fs, true))
	out := buf.String()
	require.Contains(t, out, ansiGreen+"benign"+ansiReset)
	require.Contains(t, out, ansiRed+"malicious"+ansiReset)
	require.Contains(t, out, ansiGrey+"ignore-exe"+ansiReset)
	require.Contains(t, out, ansiYellow+"unmarked"+ansiReset)

	lines := strings.Split(strings.TrimSuffix(out, "\n"), "\n")
	require.Len(t, lines, 5)
	headerPlain := ansiEscape.ReplaceAllString(lines[0], "")
	titleCol := utf8.RuneCountInString(headerPlain[:strings.Index(headerPlain, "TITLE")])
	for i := 1; i < len(lines); i++ {
		plain := ansiEscape.ReplaceAllString(lines[i], "")
		tag := fmt.Sprintf("TAG_%d", i-1)
		idx := strings.Index(plain, tag)
		require.Greater(t, idx, 0)
		require.Equal(t, titleCol, utf8.RuneCountInString(plain[:idx]), "row %d misaligned: %q", i, plain)
	}
}

func TestVerdict_MultipleIDs(t *testing.T) {
	cases := []struct {
		name    string
		arg     string
		verdict string
		want    []int64
		stdout  string
	}{
		{
			name:    "inclusive range",
			arg:     "211..214",
			verdict: "benign",
			want:    []int64{211, 212, 213, 214},
			stdout: "finding 211 marked benign\nfinding 212 marked benign\n" +
				"finding 213 marked benign\nfinding 214 marked benign\n",
		},
		{
			name:    "comma separated",
			arg:     "211,213,214",
			verdict: "malicious",
			want:    []int64{211, 213, 214},
			stdout:  "finding 211 marked malicious\nfinding 213 marked malicious\nfinding 214 marked malicious\n",
		},
		{
			name:    "mixed deduplicated",
			arg:     "211,212..213,212",
			verdict: "ignore-exe",
			want:    []int64{211, 212, 213},
			stdout:  "finding 211 marked ignore-exe\nfinding 212 marked ignore-exe\nfinding 213 marked ignore-exe\n",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d := stubSystem(t, func(*wire.Request) (*wire.Response, string) { return &wire.Response{}, "" })
			stdout, stderr, err := runCmd("verdict", tc.arg, tc.verdict)
			require.NoError(t, err)
			reqs := d.wait()
			require.Len(t, reqs, len(tc.want))
			for i, id := range tc.want {
				require.Equal(t, &wire.Request{Op: wire.OpVerdict, Finding: id, Verdict: doc.Verdict(tc.verdict)}, reqs[i])
			}
			require.Equal(t, 1, d.prompts)
			require.Equal(t, 1, d.dials)
			require.True(t, d.ended)
			require.Equal(t, tc.stdout, stdout)
			require.Empty(t, stderr)
		})
	}
}

func TestParseFindingIDs_Errors(t *testing.T) {
	for _, bad := range []string{"", "0", "-3", "x", "218..211", "211..", "..218", "211..212..213", "211,", ",211", "211,,212", "1..10001"} {
		_, err := parseFindingIDs(bad)
		require.Error(t, err, bad)
	}
}
