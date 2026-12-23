package graph

import (
	"slices"
	"testing"

	"github.com/Virgula0/app-listener/internal/forensics"
)

const (
	boot   = "b1"
	secret = "/home/u/.ssh/id_ed25519"
)

var (
	nodeExe = forensics.InodeKey{Dev: 259, Ino: 1838}
	keyFile = forensics.InodeKey{Dev: 259, Ino: 77}
)

func lineage(id int64, op string, wall int64, pid uint32, start uint64) forensics.Record {
	return forensics.Record{
		ID: id, Kind: forensics.KindLineage, Op: op, Wall: wall,
		Proc: forensics.ProcKey{BootID: boot, PID: pid, StartTime: start},
		Exe:  nodeExe, ExePath: "/usr/bin/node", Outcome: forensics.OutcomeAllowed,
	}
}

// guardRead has no StartTime, like every guard event, and no KTime, like those of older datasets.
func guardRead(id, wall int64, pid uint32, outcome forensics.Outcome) forensics.Record {
	return forensics.Record{
		ID: id, Kind: forensics.KindGuard, Op: "READ", Wall: wall,
		Proc: forensics.ProcKey{BootID: boot, PID: pid},
		Exe:  nodeExe, File: keyFile, Path: secret, Resource: "ssh",
		Bytes: 411, Outcome: outcome, Hook: "file_permission",
	}
}

func netSend(id, wall int64, pid uint32, start uint64, bytes int64) forensics.Record {
	return forensics.Record{
		ID: id, Kind: forensics.KindNet, Op: "SEND", Wall: wall,
		Proc: forensics.ProcKey{BootID: boot, PID: pid, StartTime: start},
		Exe:  nodeExe, Endpoint: "1.2.3.4:443", Proto: 6, Bytes: bytes,
		Outcome: forensics.OutcomeAllowed,
	}
}

func edgesOf(g *Graph, typ EdgeType) []*Edge {
	var out []*Edge
	for _, e := range g.Edges {
		if e.Type == typ {
			out = append(out, e)
		}
	}
	return out
}

func TestGraph_ReadThenSendSameProc(t *testing.T) {
	recs := []forensics.Record{
		lineage(1, "EXEC", 1000, 100, 5000),
		guardRead(2, 2000, 100, forensics.OutcomeAllowed),
		netSend(3, 3000, 100, 5000, 4100),
		netSend(4, 3100, 100, 5000, 0),
	}
	g := Build(recs, nil)

	proc := ProcID(forensics.ProcKey{BootID: boot, PID: 100, StartTime: 5000})
	if _, ok := g.Nodes[proc]; !ok {
		t.Fatalf("no node %s in %v", proc, g.Nodes)
	}
	reads, sends := edgesOf(g, EdgeRead), edgesOf(g, EdgeSend)
	if len(reads) != 1 || len(sends) != 1 {
		t.Fatalf("reads=%d sends=%d, want 1 and 1", len(reads), len(sends))
	}
	if reads[0].Src != proc || sends[0].Src != proc {
		t.Fatalf("read src %s, send src %s: want both %s", reads[0].Src, sends[0].Src, proc)
	}
	if reads[0].Dst != FileID(keyFile) || sends[0].Dst != EndpointID("1.2.3.4:443", 6) {
		t.Fatalf("dst read=%s send=%s", reads[0].Dst, sends[0].Dst)
	}
	if !reads[0].BytesKnown || reads[0].Bytes != 411 {
		t.Fatalf("read bytes=%d known=%v, want 411 true", reads[0].Bytes, reads[0].BytesKnown)
	}
	if s := sends[0]; s.Count != 2 || s.BytesKnown || s.Bytes != 4100 || !slices.Equal(s.Events, []int64{3, 4}) {
		t.Fatalf("send edge %+v: want count 2, bytes 4100 not known (one size unknown), events [3 4]", *s)
	}
	if e := edgesOf(g, EdgeExec); len(e) != 1 || e[0].Src != proc || e[0].Dst != ExeID(nodeExe) {
		t.Fatalf("exec edges %v", e)
	}
}

func TestGraph_DeniedEdgeNeverMarkedAllowed(t *testing.T) {
	denied := guardRead(3, 2100, 100, forensics.OutcomeDenied)
	denied.Hook, denied.Reason = "file_open", "PRELOADED"
	recs := []forensics.Record{
		lineage(1, "EXEC", 1000, 100, 5000),
		guardRead(2, 2000, 100, forensics.OutcomeAllowed),
		denied,
		guardRead(4, 2200, 100, forensics.OutcomeAllowed),
	}
	g := Build(recs, nil)

	for _, e := range g.Edges {
		for _, id := range e.Events {
			want := forensics.OutcomeAllowed
			if id == 3 {
				want = forensics.OutcomeDenied
			}
			if e.Outcome != want {
				t.Fatalf("record %d on a %s %s edge, want %s", id, e.Outcome, e.Type, want)
			}
		}
	}
	d := edgesOf(g, EdgeDenied)
	if len(d) != 1 || d[0].Hook != "file_open" || d[0].Reason != "PRELOADED" || !slices.Equal(d[0].Events, []int64{3}) {
		t.Fatalf("denied edges %v", d)
	}
	if r := edgesOf(g, EdgeRead); len(r) != 1 || !slices.Equal(r[0].Events, []int64{2, 4}) {
		t.Fatalf("read edges %v", r)
	}
}

func TestGraph_PidReuseSplitsProcs(t *testing.T) {
	exitA := lineage(3, "EXIT", 3000, 100, 5000)
	recs := []forensics.Record{
		lineage(1, "EXEC", 1000, 100, 5000),
		guardRead(2, 2000, 100, forensics.OutcomeAllowed),
		exitA,
		lineage(4, "EXEC", 4000, 100, 9000),
		guardRead(5, 5000, 100, forensics.OutcomeAllowed),
		// Before any lineage: an instance the dataset never saw start, distinct from both.
		guardRead(6, 500, 100, forensics.OutcomeAllowed),
	}
	g := Build(recs, nil)

	a := ProcID(forensics.ProcKey{BootID: boot, PID: 100, StartTime: 5000})
	b := ProcID(forensics.ProcKey{BootID: boot, PID: 100, StartTime: 9000})
	unknown := ProcID(forensics.ProcKey{BootID: boot, PID: 100})
	bySrc := map[NodeID][]int64{}
	for _, e := range edgesOf(g, EdgeRead) {
		bySrc[e.Src] = append(bySrc[e.Src], e.Events...)
	}
	if !slices.Equal(bySrc[a], []int64{2}) || !slices.Equal(bySrc[b], []int64{5}) || !slices.Equal(bySrc[unknown], []int64{6}) {
		t.Fatalf("reads by proc %v: want %s=[2] %s=[5] %s=[6]", bySrc, a, b, unknown)
	}
	procs := 0
	for _, n := range g.Nodes {
		if n.Kind == NodeProc {
			procs++
		}
	}
	if procs != 3 {
		t.Fatalf("%d proc nodes, want 3", procs)
	}
}

// A monitor READ or WRITE reported by an in-kernel copy probe is a COPY edge; a plain read is not.
func TestGraph_CopyProbesMakeCopyEdges(t *testing.T) {
	for _, hook := range []string{"do_splice", "__do_splice", "do_splice_direct", "splice_file_range",
		"do_sendfile", "splice_file_to_pipe", "vfs_copy_file_range"} {
		r := guardRead(1, 1000, 100, forensics.OutcomeAllowed)
		r.Kind, r.Hook = forensics.KindFile, hook
		if c := edgesOf(Build([]forensics.Record{r}, nil), EdgeCopy); len(c) != 1 {
			t.Fatalf("hook %s: %d COPY edges, want 1", hook, len(c))
		}
	}
	r := guardRead(1, 1000, 100, forensics.OutcomeAllowed)
	r.Kind, r.Hook = forensics.KindFile, "vfs_read"
	if c := edgesOf(Build([]forensics.Record{r}, nil), EdgeCopy); len(c) != 0 {
		t.Fatal("a vfs_read is a COPY edge")
	}
}

// A guard record without KTime (an older dataset) has its receive time, so it can trail its
// process's kernel-stamped EXIT: within ReceiveLag it still resolves to that process, past it it stays
// unresolved.
func TestResolve_GuardRecordTrailingExit(t *testing.T) {
	const ms = int64(1_000_000)
	exit := lineage(2, "EXIT", 10*ms, 11, 200)
	exit.KTime = 1
	recs := []forensics.Record{lineage(1, "EXEC", 0, 11, 200), exit,
		guardRead(3, 13*ms, 11, forensics.OutcomeDenied), guardRead(4, 10*ms+int64(2*ReceiveLag), 11, forensics.OutcomeDenied)}
	rs := ResolveProcs(recs)
	if rs[2].Proc.StartTime != 200 {
		t.Fatalf("a guard record 3ms after the exit resolved to %+v, want start 200", rs[2].Proc)
	}
	if rs[3].Proc.StartTime != 0 {
		t.Fatalf("a guard record past ReceiveLag resolved to %+v, want it unresolved", rs[3].Proc)
	}
}

// With a KTime the process is the one alive at that instant, whatever the wall times say.
func TestResolve_GuardRecordByKTimeAcrossPidReuse(t *testing.T) {
	const pid, startA, exitA, startB = 11, 200, 1000, 2000
	exit := lineage(2, "EXIT", 20, pid, startA)
	exit.KTime = exitA
	recs := []forensics.Record{lineage(1, "EXEC", 10, pid, startA), exit, lineage(3, "EXEC", 30, pid, startB)}
	cases := []struct{ ktime, start uint64 }{{exitA - 1, startA}, {exitA + 1, 0}, {startB + 1, startB}}
	for i, c := range cases {
		r := guardRead(int64(4+i), 40, pid, forensics.OutcomeDenied)
		r.KTime = c.ktime
		recs = append(recs, r)
	}
	for i, r := range ResolveProcs(recs)[3:] {
		if r.Proc.StartTime != cases[i].start {
			t.Errorf("KTime %d resolved to start %d, want %d", cases[i].ktime, r.Proc.StartTime, cases[i].start)
		}
	}
}

func TestEdgeTypeOf_MatchesBuilder(t *testing.T) {
	fork := lineage(1, "FORK", 10, 200, 5)
	fork.Parent = forensics.ProcKey{BootID: boot, PID: 100, StartTime: 1}
	denied := guardRead(5, 50, 200, forensics.OutcomeDenied)
	gate := guardRead(6, 60, 200, forensics.OutcomeDenied)
	gate.Op, gate.Reason, gate.File, gate.Path = "PTRACE", "PTRACE", forensics.InodeKey{}, ""
	splice := guardRead(7, 70, 200, forensics.OutcomeAllowed)
	splice.Kind, splice.Hook = forensics.KindFile, "do_splice"
	recs := []forensics.Record{fork, lineage(2, "EXEC", 20, 200, 5), guardRead(3, 30, 200, forensics.OutcomeAllowed),
		netSend(4, 40, 200, 5, 9), denied, gate, splice}
	g := Build(recs, DefaultClassify)
	byID := map[int64]*forensics.Record{}
	for i := range recs {
		byID[recs[i].ID] = &recs[i]
	}
	seen := 0
	for _, e := range g.Edges {
		for _, id := range e.Events {
			seen++
			if got := EdgeTypeOf(byID[id]); got != e.Type {
				t.Errorf("record %d: EdgeTypeOf = %q, builder edge %q", id, got, e.Type)
			}
		}
	}
	if seen != len(recs) {
		t.Fatalf("edges cite %d records, want %d", seen, len(recs))
	}
}
