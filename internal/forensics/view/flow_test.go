package view

import (
	"strings"
	"testing"

	"github.com/Virgula0/app-listener/internal/forensics"
	"github.com/Virgula0/app-listener/internal/forensics/graph"
	"github.com/Virgula0/app-listener/internal/forensics/viewtest"
)

func largeFlow(t *testing.T) (*Flow, *graph.Graph) {
	t.Helper()
	f := viewtest.LargeFinding()
	return NewFlow(&f.Graph, f.Episode.Root, CitedBy(f)), &f.Graph
}

func TestFlow_EveryEdgeShownOnce(t *testing.T) {
	fl, g := largeFlow(t)
	shown := map[*graph.Edge]int{}
	procs := 0
	for i := range fl.Nodes() {
		n := &fl.Nodes()[i]
		if n.Kind == RowProc {
			procs++
		}
		for _, e := range n.Edges {
			shown[e]++
			if owner := fl.Nodes()[n.Parent].Node; e.Src != owner || e.Dst != n.Node {
				t.Fatalf("edge %s -> %s under %s", e.Src, e.Dst, owner)
			}
		}
	}
	for _, e := range g.Edges {
		want := 1
		if e.Type == graph.EdgeFork { // the line between two processes
			want = 0
		}
		if shown[e] != want {
			t.Fatalf("edge %s %s -> %s shown %d times", e.Type, e.Src, e.Dst, shown[e])
		}
	}
	if procs != viewtest.LargeProcs {
		t.Fatalf("%d processes, want %d", procs, viewtest.LargeProcs)
	}
}

func TestFlow_DeniedNeverMerged(t *testing.T) {
	fl, _ := largeFlow(t)
	var denied, allowed int
	for _, i := range fl.Find(viewtest.SecretPath) {
		n := &fl.Nodes()[i]
		for _, e := range n.Edges {
			if e.Outcome != n.Outcome {
				t.Fatalf("box %q (%v) holds a %v edge", n.Label, n.Outcome, e.Outcome)
			}
		}
		if !n.Cited {
			t.Errorf("box %q %q is not marked as cited", n.Label, n.Detail)
		}
		if n.Outcome == forensics.OutcomeDenied {
			denied++
		} else {
			allowed++
		}
	}
	if denied != 1 || allowed != 1 {
		t.Fatalf("the secret has %d denied and %d allowed boxes, want 1 and 1", denied, allowed)
	}
	if root := fl.Nodes()[0]; root.Outcome != forensics.OutcomeDenied {
		t.Fatalf("root outcome %v hides the denial below it", root.Outcome)
	}
}

func TestFlow_NoOverlap(t *testing.T) {
	fl, _ := largeFlow(t)
	cols, rows := fl.Size()
	taken := map[[2]int]string{}
	for i := range fl.Nodes() {
		n := &fl.Nodes()[i]
		// A process owns its column for its whole span: its box follows the view down it.
		for r := n.Row; r < n.Row+n.Span; r++ {
			at := [2]int{n.Depth, r}
			if other, ok := taken[at]; ok {
				t.Fatalf("%q and %q overlap at %v", n.Label, other, at)
			}
			taken[at] = n.Label
		}
		if n.Depth >= cols || n.Row+n.Span > rows {
			t.Fatalf("%q at %d,%d+%d is outside %dx%d", n.Label, n.Depth, n.Row, n.Span, cols, rows)
		}
		if n.Parent >= 0 {
			p := &fl.Nodes()[n.Parent]
			if p.Depth != n.Depth-1 || n.Row < p.Row || n.Row+n.Span > p.Row+p.Span {
				t.Fatalf("%q lies outside its parent %q", n.Label, p.Label)
			}
		}
	}
}

func TestFlow_FoldFindAndSame(t *testing.T) {
	fl, _ := largeFlow(t)
	shared := fl.Find("lc_ctype")
	if len(shared) != viewtest.LargeProcs {
		t.Fatalf("the shared file has %d boxes, want one per process", len(shared))
	}
	if same := fl.Same(fl.Nodes()[shared[0]].Node); len(same) != len(shared) {
		t.Fatalf("Same found %d of %d boxes", len(same), len(shared))
	}
	if fl.Find("  ") != nil {
		t.Fatal("a blank search matches")
	}
	all := len(fl.Nodes())
	root := fl.Nodes()[0].Node
	fl.Toggle(root)
	if n := fl.Nodes(); len(n) != 1 || !n[0].Folded || !n[0].Expandable {
		t.Fatalf("folding the root left %d boxes", len(n))
	}
	fl.Toggle(root)
	if len(fl.Nodes()) != all {
		t.Fatalf("unfolding shows %d of %d boxes", len(fl.Nodes()), all)
	}
}

func TestFlow_Texts(t *testing.T) {
	f := stealerFinding()
	fl := NewFlow(&f.Graph, f.Episode.Root, CitedBy(f))
	var got []string
	for i := range fl.Nodes() {
		n := &fl.Nodes()[i]
		got = append(got, strings.Repeat("  ", n.Depth)+n.Label+" | "+n.Detail)
	}
	want := []string{
		"npm[10] | /usr/bin/npm", "  /usr/bin/npm | EXEC", "  sh[11] | /usr/bin/sh", "    /usr/bin/sh | EXEC",
		"    node[12] | /usr/bin/node", "      /usr/bin/node | EXEC", "      /home/u/.ssh/id_ed25519 | READ (411 B)",
		"      /home/u/.ssh/id_ed25519 | DENIED OPEN", "      1.2.3.4:443 | SEND (4.0 KiB)",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if empty := NewFlow(nil, forensics.ProcKey{}, nil); len(empty.Nodes()) != 0 {
		t.Fatal("a nil graph has boxes")
	}
}
