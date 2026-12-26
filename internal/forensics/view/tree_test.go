package view

import (
	"strings"
	"testing"

	"github.com/Virgula0/app-listener/internal/forensics"
	"github.com/Virgula0/app-listener/internal/forensics/graph"
)

func rowTexts(rows []Row) []string {
	out := make([]string, len(rows))
	for i, r := range rows {
		out[i] = strings.Repeat("  ", r.Depth) + r.Text
	}
	return out
}

func TestTree_LineageNestsChildren(t *testing.T) {
	f := stealerFinding()
	tr := NewTree(&f.Graph, f.Episode.Root)
	rows := tr.Rows()
	var procs []string
	for _, r := range rows {
		if r.Kind == RowProc {
			procs = append(procs, strings.Repeat(">", r.Depth)+string(r.Node))
		}
	}
	want := []string{string(graph.ProcID(procNpm)), ">" + string(graph.ProcID(procSh)), ">>" + string(graph.ProcID(procNode))}
	if strings.Join(procs, ",") != strings.Join(want, ",") {
		t.Fatalf("proc rows %v, want %v\n%s", procs, want, strings.Join(rowTexts(rows), "\n"))
	}
	var edges int
	for _, r := range rows {
		if r.Kind == RowEdge && r.Edge.Src == graph.ProcID(procNode) {
			edges++
			if r.Depth != 3 {
				t.Fatalf("node's edge %q at depth %d, want 3", r.Text, r.Depth)
			}
		}
	}
	if edges < 3 {
		t.Fatalf("%d edge rows under node, want its exec, read, denied open and send:\n%s", edges, strings.Join(rowTexts(rows), "\n"))
	}
	if !strings.Contains(rows[2].Text, "/usr/bin/node") {
		t.Fatalf("node row %q lacks its exe path", rows[2].Text)
	}
}

func TestTree_CollapseHidesSubtree(t *testing.T) {
	f := stealerFinding()
	tr := NewTree(&f.Graph, f.Episode.Root)
	all := len(tr.Rows())
	sh := graph.ProcID(procSh)
	tr.Toggle(sh)
	rows := tr.Rows()
	if len(rows) >= all {
		t.Fatalf("collapse kept %d of %d rows", len(rows), all)
	}
	for _, r := range rows {
		if r.Node == graph.ProcID(procNode) {
			t.Fatal("collapsed sh still shows node")
		}
		if r.Node == sh && (r.Expanded || !r.Expandable) {
			t.Fatalf("sh row %+v, want expandable and collapsed", r)
		}
	}
	tr.Toggle(sh)
	if len(tr.Rows()) != all {
		t.Fatal("expand did not restore the subtree")
	}
	tr.CollapseAll()
	if len(tr.Rows()) != 1 {
		t.Fatalf("collapse all left %d rows", len(tr.Rows()))
	}
	tr.ExpandAll()
	if len(tr.Rows()) != all {
		t.Fatal("expand all did not restore every row")
	}
}

func TestTree_DeniedNeverShownAllowed(t *testing.T) {
	f := stealerFinding()
	rows := NewTree(&f.Graph, f.Episode.Root).Rows()
	var denied bool
	for _, r := range rows {
		if r.Kind == RowEdge && r.Edge.Outcome == forensics.OutcomeDenied {
			denied = true
			if r.Outcome != forensics.OutcomeDenied || !strings.Contains(r.Text, "DENIED") {
				t.Fatalf("denied edge row %+v", r)
			}
		}
		if r.Kind == RowProc && r.Node == graph.ProcID(procNpm) && r.Outcome != forensics.OutcomeDenied {
			t.Fatalf("npm row outcome %v: a denied descendant must mark the subtree denied", r.Outcome)
		}
	}
	if !denied {
		t.Fatal("no denied edge row")
	}
}

func TestEdgeText_UnknownBytes(t *testing.T) {
	dst := &graph.Node{Label: "/k"}
	known := EdgeText(&graph.Edge{Type: graph.EdgeRead, Count: 2, Bytes: 822, BytesKnown: true}, dst)
	if known != "READ /k x2, 822 B" {
		t.Fatalf("known: %q", known)
	}
	unknown := EdgeText(&graph.Edge{Type: graph.EdgeRead, Count: 1, Bytes: 411}, dst)
	if unknown != "READ /k, at least 411 B (size not reported for every event)" {
		t.Fatalf("unknown: %q", unknown)
	}
	none := EdgeText(&graph.Edge{Type: graph.EdgeStat, Count: 1}, dst)
	if none != "STAT /k" {
		t.Fatalf("no bytes: %q", none)
	}
	denied := EdgeText(&graph.Edge{Type: graph.EdgeDenied, Count: 3, Hook: "io_uring", Reason: "OPEN",
		Outcome: forensics.OutcomeDenied}, dst)
	if denied != "DENIED OPEN /k x3 (hook io_uring)" {
		t.Fatalf("denied: %q", denied)
	}
}
