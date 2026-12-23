package report

import (
	"github.com/Virgula0/app-listener/internal/forensics"
	"github.com/Virgula0/app-listener/internal/forensics/doc"
	"github.com/Virgula0/app-listener/internal/forensics/graph"
)

const (
	boot = "6f1c2a4e-0d1b-4c35-9a7e-2b8f0c1d3e4f"
	t0   = int64(1797076986000000000) // 2026-12-12 12:03:06 UTC
	ms   = int64(1_000_000)
)

var (
	exeNpm  = forensics.InodeKey{Dev: 259, Ino: 1700}
	exeSh   = forensics.InodeKey{Dev: 259, Ino: 1201}
	exeNode = forensics.InodeKey{Dev: 259, Ino: 1838}
	keyFile = forensics.InodeKey{Dev: 259, Ino: 52011}

	procNpm  = forensics.ProcKey{BootID: boot, PID: 4100, StartTime: 9_000_000_000}
	procSh   = forensics.ProcKey{BootID: boot, PID: 4101, StartTime: 9_100_000_000}
	procNode = forensics.ProcKey{BootID: boot, PID: 4102, StartTime: 9_200_000_000}
)

// sampleFinding is the issue #139 example finding: npm postinstall -> sh -> node reads an SSH key,
// is denied three bypass classes, then sends 4.1 KB out.
func sampleFinding() *doc.Finding {
	recs := []forensics.Record{
		{ID: 101, Kind: forensics.KindLineage, Op: "EXEC", Wall: t0, KTime: 9_000_000_000,
			Proc: procNpm, UID: 1000, Exe: exeNpm, ExePath: "/usr/bin/npm", Comm: "npm",
			Outcome: forensics.OutcomeAllowed},
		{ID: 102, Kind: forensics.KindLineage, Op: "FORK", Wall: t0 + 100*ms, KTime: 9_100_000_000,
			Proc: procSh, Parent: procNpm, UID: 1000, Exe: exeNpm, ExePath: "/usr/bin/npm",
			Comm: "npm", Outcome: forensics.OutcomeAllowed},
		{ID: 103, Kind: forensics.KindLineage, Op: "EXEC", Wall: t0 + 101*ms, KTime: 9_101_000_000,
			Proc: procSh, Parent: procNpm, UID: 1000, Exe: exeSh, ExePath: "/usr/bin/sh",
			Comm: "sh", Outcome: forensics.OutcomeAllowed},
		{ID: 104, Kind: forensics.KindLineage, Op: "EXEC", Wall: t0 + 200*ms, KTime: 9_200_000_000,
			Proc: procNode, Parent: procSh, UID: 1000, Exe: exeNode, ExePath: "/usr/bin/node",
			Comm: "node", Outcome: forensics.OutcomeAllowed},
		{ID: 105, Kind: forensics.KindFile, Op: "READ", Wall: t0 + 1120*ms, KTime: 10_120_000_000,
			Proc: procNode, UID: 1000, Exe: exeNode, ExePath: "/usr/bin/node", Comm: "node",
			File: keyFile, Path: "/home/alice/.ssh/id_ed25519", Resource: "ssh", Bytes: 411,
			Outcome: forensics.OutcomeAllowed, Hook: "vfs_read"},
		{ID: 106, Kind: forensics.KindGuard, Op: "OPEN", Wall: t0 + 1180*ms, KTime: 10_180_000_000,
			Proc: procNode, UID: 1000, Exe: exeNode, ExePath: "/usr/bin/node", Comm: "node",
			File: keyFile, Path: "/home/alice/.ssh/id_ed25519", Resource: "ssh",
			Outcome: forensics.OutcomeDenied, Hook: "file_open", Reason: "open_by_handle_at"},
		{ID: 107, Kind: forensics.KindGuard, Op: "READ", Wall: t0 + 1190*ms, KTime: 10_190_000_000,
			Proc: procNode, UID: 1000, Exe: exeNode, ExePath: "/usr/bin/node", Comm: "node",
			File: keyFile, Path: "/home/alice/.ssh/id_ed25519", Resource: "ssh",
			Outcome: forensics.OutcomeDenied, Hook: "file_permission", Reason: "io_uring", Count: 2},
		{ID: 108, Kind: forensics.KindGuard, Op: "READ", Wall: t0 + 1195*ms, KTime: 10_195_000_000,
			Proc: procNode, UID: 1000, Exe: exeNode, ExePath: "/usr/bin/node", Comm: "node",
			File: keyFile, Path: "/home/alice/.ssh/id_ed25519", Resource: "ssh",
			Outcome: forensics.OutcomeDenied, Hook: "file_permission", Reason: "copy_file_range"},
		{ID: 109, Kind: forensics.KindNet, Op: "CONNECT", Wall: t0 + 1390*ms, KTime: 10_390_000_000,
			Proc: procNode, UID: 1000, Exe: exeNode, ExePath: "/usr/bin/node", Comm: "node",
			Endpoint: "1.2.3.4:443", Proto: 6, Outcome: forensics.OutcomeAllowed, Hook: "tcp_connect"},
		{ID: 110, Kind: forensics.KindNet, Op: "SEND", Wall: t0 + 1402*ms, KTime: 10_402_000_000,
			Proc: procNode, UID: 1000, Exe: exeNode, ExePath: "/usr/bin/node", Comm: "node",
			Endpoint: "1.2.3.4:443", Proto: 6, Bytes: 4100, Outcome: forensics.OutcomeAllowed,
			Hook: "tcp_sendmsg"},
		{ID: 111, Kind: forensics.KindLineage, Op: "EXIT", Wall: t0 + 3000*ms, KTime: 12_000_000_000,
			Proc: procNode, Parent: procSh, UID: 1000, Exe: exeNode, ExePath: "/usr/bin/node",
			Comm: "node", Outcome: forensics.OutcomeAllowed},
	}
	timeline := make([]doc.TimelineEntry, len(recs))
	ids := make([]int64, len(recs))
	for i, r := range recs {
		timeline[i] = doc.TimelineEntry{Record: r}
		ids[i] = r.ID
	}

	nExeNode := graph.NodeID("exe/259:1838")
	nExeSh := graph.NodeID("exe/259:1201")
	nExeNpm := graph.NodeID("exe/259:1700")
	nNpm := graph.NodeID("proc/" + boot + "/4100/9000000000")
	nSh := graph.NodeID("proc/" + boot + "/4101/9100000000")
	nNode := graph.NodeID("proc/" + boot + "/4102/9200000000")
	nKey := graph.NodeID("file/259:52011")
	nSSH := graph.NodeID("resource/ssh")
	nEP := graph.NodeID("endpoint/1.2.3.4:443/6")

	nodes := map[graph.NodeID]*graph.Node{
		nExeNpm:  {ID: nExeNpm, Kind: graph.NodeExe, Label: "/usr/bin/npm", FirstSeen: t0, LastSeen: t0 + 100*ms},
		nExeSh:   {ID: nExeSh, Kind: graph.NodeExe, Label: "/usr/bin/sh", FirstSeen: t0 + 101*ms, LastSeen: t0 + 101*ms},
		nExeNode: {ID: nExeNode, Kind: graph.NodeExe, Label: "/usr/bin/node", Attrs: map[string]string{"trust": "whitelisted"}, FirstSeen: t0 + 200*ms, LastSeen: t0 + 3000*ms},
		nNpm:     {ID: nNpm, Kind: graph.NodeProc, Label: "npm (4100)", Attrs: map[string]string{"uid": "1000"}, FirstSeen: t0, LastSeen: t0 + 100*ms},
		nSh:      {ID: nSh, Kind: graph.NodeProc, Label: "sh (4101)", FirstSeen: t0 + 100*ms, LastSeen: t0 + 200*ms},
		nNode:    {ID: nNode, Kind: graph.NodeProc, Label: "node (4102)", FirstSeen: t0 + 200*ms, LastSeen: t0 + 3000*ms},
		nKey:     {ID: nKey, Kind: graph.NodeFile, Label: "/home/alice/.ssh/id_ed25519", Attrs: map[string]string{"class": "secret", "resource": "ssh"}, FirstSeen: t0 + 1120*ms, LastSeen: t0 + 1195*ms},
		nSSH:     {ID: nSSH, Kind: graph.NodeResource, Label: "ssh", FirstSeen: t0 + 1120*ms, LastSeen: t0 + 1195*ms},
		nEP:      {ID: nEP, Kind: graph.NodeEndpoint, Label: "1.2.3.4:443/tcp", FirstSeen: t0 + 1390*ms, LastSeen: t0 + 1402*ms},
	}
	edges := []*graph.Edge{
		{Src: nNpm, Dst: nExeNpm, Type: graph.EdgeExec, Outcome: forensics.OutcomeAllowed, FirstTS: t0, LastTS: t0, Count: 1, Events: []int64{101}},
		{Src: nNpm, Dst: nSh, Type: graph.EdgeFork, Outcome: forensics.OutcomeAllowed, FirstTS: t0 + 100*ms, LastTS: t0 + 100*ms, Count: 1, Events: []int64{102}},
		{Src: nSh, Dst: nExeSh, Type: graph.EdgeExec, Outcome: forensics.OutcomeAllowed, FirstTS: t0 + 101*ms, LastTS: t0 + 101*ms, Count: 1, Events: []int64{103}},
		{Src: nNode, Dst: nExeNode, Type: graph.EdgeExec, Outcome: forensics.OutcomeAllowed, FirstTS: t0 + 200*ms, LastTS: t0 + 200*ms, Count: 1, Events: []int64{104}},
		{Src: nNode, Dst: nKey, Type: graph.EdgeRead, Outcome: forensics.OutcomeAllowed, FirstTS: t0 + 1120*ms, LastTS: t0 + 1120*ms, Count: 1, Bytes: 411, BytesKnown: true, Events: []int64{105}},
		{Src: nNode, Dst: nKey, Type: graph.EdgeDenied, Outcome: forensics.OutcomeDenied, Hook: "file_open", Reason: "open_by_handle_at", FirstTS: t0 + 1180*ms, LastTS: t0 + 1180*ms, Count: 1, Events: []int64{106}},
		{Src: nNode, Dst: nKey, Type: graph.EdgeDenied, Outcome: forensics.OutcomeDenied, Hook: "file_permission", Reason: "io_uring", FirstTS: t0 + 1190*ms, LastTS: t0 + 1190*ms, Count: 2, Events: []int64{107}},
		{Src: nNode, Dst: nKey, Type: graph.EdgeDenied, Outcome: forensics.OutcomeDenied, Hook: "file_permission", Reason: "copy_file_range", FirstTS: t0 + 1195*ms, LastTS: t0 + 1195*ms, Count: 1, Events: []int64{108}},
		{Src: nKey, Dst: nSSH, Type: graph.EdgeRead, Outcome: forensics.OutcomeAllowed, FirstTS: t0 + 1120*ms, LastTS: t0 + 1120*ms, Count: 1, Bytes: 411, BytesKnown: true, Events: []int64{105}},
		{Src: nNode, Dst: nEP, Type: graph.EdgeConnect, Outcome: forensics.OutcomeAllowed, FirstTS: t0 + 1390*ms, LastTS: t0 + 1390*ms, Count: 1, Events: []int64{109}},
		{Src: nNode, Dst: nEP, Type: graph.EdgeSend, Outcome: forensics.OutcomeAllowed, FirstTS: t0 + 1402*ms, LastTS: t0 + 1402*ms, Count: 1, Bytes: 4100, BytesKnown: true, Events: []int64{110}},
	}

	return &doc.Finding{
		Schema:   doc.SchemaVersion,
		ID:       4821,
		Dataset:  "ds-2026-12",
		Severity: doc.SeverityHigh,
		Score:    0.997,
		Sources:  []doc.Source{doc.SourceRule, doc.SourceModel},
		Tags:     []string{"credential-access", "exfiltration", "defense-evasion"},
		Title:    "node: read 411 B of /home/alice/.ssh/id_ed25519, then sent 4100 B to 1.2.3.4:443",
		Episode: graph.Episode{
			ID: "ep-" + boot + "-4100", Root: procNpm,
			Procs: []forensics.ProcKey{procNpm, procSh, procNode},
			Start: t0, End: t0 + 3000*ms, Closed: "trigger", Records: ids,
		},
		Lineage: []string{"npm", "sh", "node"},
		Facts: []doc.Fact{
			{Text: "read 411 B of /home/alice/.ssh/id_ed25519", Outcome: forensics.OutcomeAllowed, Wall: t0 + 1120*ms, Evidence: []int64{105}},
			{Text: "open_by_handle_at, io_uring read, copy_file_range on /home/alice/.ssh/id_ed25519 denied (3 bypass classes)", Outcome: forensics.OutcomeDenied, Wall: t0 + 1180*ms, Evidence: []int64{106, 107, 108}},
			{Text: "sent 4100 B to 1.2.3.4:443 (no prior DNS), 282 ms after the read", Outcome: forensics.OutcomeAllowed, Wall: t0 + 1402*ms, Evidence: []int64{105, 109, 110}},
		},
		Reasons: []doc.Reason{
			{Source: doc.SourceRule, Detector: "secret-read-then-new-endpoint", Text: "secret read then a connection to an endpoint never seen for this exe", Window: doc.Window{From: t0 - 41*24*3600*1000*ms, To: t0}, Evidence: []int64{105, 109}},
			{Source: doc.SourceRule, Detector: "three-bypass-classes", Text: "3 distinct bypass-class hooks denied", Evidence: []int64{106, 107, 108}},
			{Source: doc.SourceModel, Detector: "rarity", Text: "/usr/bin/node CONNECT 1.2.3.0/24:443: never in the model's 1200 training episodes", Window: doc.Window{From: t0 - 41*24*3600*1000*ms, To: t0}, Evidence: []int64{109}},
		},
		Model: &doc.ModelScore{Name: "base", Hash: "5f0c1d2e3a4b5c6d", Threshold: 0.99, Scores: []doc.KindScore{
			{Kind: "rarity", Raw: 12.5, Percentile: 0.997}, {Kind: "ae", Raw: 0.31, Percentile: 0.62}}},
		Inferences: []doc.Inference{
			{Text: "likely credential exfiltration", Unverifiable: "payload content: TLS", Evidence: []int64{105, 110}},
		},
		SuggestedRule: "deny resource ssh for /usr/bin/node (259:1838)",
		Graph:         graph.Graph{Nodes: nodes, Edges: edges},
		Timeline:      timeline,
		Features: &doc.EpisodeFeatures{Schema: 1, Hash: "aeece30a", Values: []doc.FeatureValue{
			{Name: "secret_bytes_read", Group: "file", Raw: 411, Value: 6.0210233},
			{Name: "read_to_send_ms", Group: "causal", Raw: 282, Value: 5.645447},
			{Name: "exe_unseen", Group: "identity", Raw: 0, Value: 0},
		}},
	}
}

// Hostile strings an attacker controls: file and socket names, comm, DNS answers.
const (
	hostilePath = "/home/alice/.ssh/\"><script>alert(1)</script><img src=x onerror=alert(1)>/=cmd|' /C calc'!A0"
	hostileComm = "=HYPERLINK(\"http://evil.example\",\"x\")"
	hostileBidi = "invoice\u202egpj.sh"
	hostileYAML = "a\nb: c # d\n- e: [f]\n\"quoted\" 'single' \\back"
)

// hostileFinding is sampleFinding with attacker-named strings in every display field.
func hostileFinding() *doc.Finding {
	f := sampleFinding()
	for i := range f.Timeline {
		r := &f.Timeline[i].Record
		r.Comm = hostileComm
		r.ExePath = "\t=1+1"
		if r.Path != "" {
			r.Path = hostilePath
			r.Dest = "-2+3 " + hostileBidi
			r.Resource = "+SUM(A1)"
		}
		if r.Endpoint != "" {
			r.Domain = "@evil</title><script>x</script>." + hostileYAML
		}
		r.Reason = "\r=cmd" + r.Reason
	}
	f.Dataset = hostileYAML
	f.Lineage = []string{"npm", hostileComm, "<svg onload=alert(1)>"}
	f.Tags = append(f.Tags, "</style><script>alert(1)</script>")
	f.SuggestedRule = "deny resource ssh for " + hostilePath
	f.Title = "node: read 411 B of " + hostileBidi + hostilePath
	f.Model.Name, f.Model.Unscored = "=<script>alert(1)</script>", "@"+hostileBidi
	f.Facts[0].Text = "read 411 B of " + hostilePath
	f.Reasons[0].Text = hostileBidi
	f.Inferences[0].Unverifiable = "</textarea>" + hostileYAML
	for _, n := range f.Graph.Nodes {
		if n.Kind == graph.NodeFile {
			n.Label = hostilePath
			n.Attrs["path"] = hostileYAML
		}
	}
	f.Graph.Edges[5].Reason = "=" + hostileComm
	return f
}

// nonUTF8Finding has file names that are not UTF-8: Linux names are bytes, json can't carry them.
func nonUTF8Finding() *doc.Finding {
	f := sampleFinding()
	for i := range f.Timeline {
		if r := &f.Timeline[i].Record; r.Path != "" {
			r.Path = "/home/alice/.ssh/\xff\xfeid\xc3"
			r.Comm = "\x80node"
		}
	}
	f.Graph.Edges[5].Reason = "\xe2\x80"
	return f
}
