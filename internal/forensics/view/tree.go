package view

import (
	"cmp"
	"slices"
	"strconv"
	"strings"

	"github.com/Virgula0/app-listener/internal/forensics"
	"github.com/Virgula0/app-listener/internal/forensics/graph"
)

// RowKind tells a process row from an activity (edge) row.
type RowKind int

const (
	RowProc RowKind = iota
	RowEdge
)

// Row is one visible line of the lineage tree. Text is display only, never identity.
type Row struct {
	Kind  RowKind
	Depth int
	// Node is the process (RowProc) or the edge's target (RowEdge): what a pivot acts on.
	Node graph.NodeID
	// Edge is set on RowEdge: what a drill-down acts on.
	Edge *graph.Edge
	Text string
	// Outcome colors the row. A process row is Denied when anything under it was denied.
	Outcome    forensics.Outcome
	Expandable bool
	Expanded   bool
}

// Tree is the lineage tree of one graph: processes nested by FORK, each with its activity.
// Everything starts expanded.
type Tree struct {
	g         *graph.Graph
	roots     []graph.NodeID
	children  map[graph.NodeID][]graph.NodeID
	edges     map[graph.NodeID][]*graph.Edge
	outcome   map[graph.NodeID]forensics.Outcome
	collapsed map[graph.NodeID]bool
}

// NewTree builds the tree of g; root (the episode root) comes first when it is in g.
func NewTree(g *graph.Graph, root forensics.ProcKey) *Tree {
	t := &Tree{g: g, children: map[graph.NodeID][]graph.NodeID{}, edges: map[graph.NodeID][]*graph.Edge{},
		outcome: map[graph.NodeID]forensics.Outcome{}, collapsed: map[graph.NodeID]bool{}}
	if g == nil {
		return t
	}
	hasParent := map[graph.NodeID]bool{}
	for _, e := range g.Edges {
		if e.Type == graph.EdgeFork {
			if !slices.Contains(t.children[e.Src], e.Dst) {
				t.children[e.Src] = append(t.children[e.Src], e.Dst)
			}
			hasParent[e.Dst] = true
			continue
		}
		t.edges[e.Src] = append(t.edges[e.Src], e)
	}
	for _, kids := range t.children {
		slices.SortFunc(kids, t.byFirstSeen)
	}
	for _, es := range t.edges {
		slices.SortStableFunc(es, func(a, b *graph.Edge) int { return cmp.Compare(a.FirstTS, b.FirstTS) })
	}
	for id, n := range g.Nodes {
		if n.Kind == graph.NodeProc && !hasParent[id] {
			t.roots = append(t.roots, id)
		}
	}
	rootID := graph.ProcID(root)
	slices.SortFunc(t.roots, func(a, b graph.NodeID) int {
		switch {
		case a == rootID:
			return -1
		case b == rootID:
			return 1
		}
		return t.byFirstSeen(a, b)
	})
	seen := map[graph.NodeID]bool{}
	for _, r := range t.roots {
		t.fold(r, seen)
	}
	return t
}

func (t *Tree) byFirstSeen(a, b graph.NodeID) int {
	var fa, fb int64
	if n := t.g.Nodes[a]; n != nil {
		fa = n.FirstSeen
	}
	if n := t.g.Nodes[b]; n != nil {
		fb = n.FirstSeen
	}
	return cmp.Or(cmp.Compare(fa, fb), cmp.Compare(a, b))
}

// fold computes each process's subtree outcome: denied > failed > allowed.
func (t *Tree) fold(id graph.NodeID, seen map[graph.NodeID]bool) forensics.Outcome {
	if seen[id] {
		return t.outcome[id]
	}
	seen[id] = true
	o := forensics.OutcomeAllowed
	for _, e := range t.edges[id] {
		o = worse(o, e.Outcome)
	}
	for _, c := range t.children[id] {
		o = worse(o, t.fold(c, seen))
	}
	t.outcome[id] = o
	return o
}

func worse(a, b forensics.Outcome) forensics.Outcome {
	rank := func(o forensics.Outcome) int {
		switch o {
		case forensics.OutcomeDenied:
			return 2
		case forensics.OutcomeFailed:
			return 1
		}
		return 0
	}
	if rank(b) > rank(a) {
		return b
	}
	return a
}

// Rows is the visible rows, depth first.
func (t *Tree) Rows() []Row {
	var out []Row
	seen := map[graph.NodeID]bool{}
	var walk func(id graph.NodeID, depth int)
	walk = func(id graph.NodeID, depth int) {
		if seen[id] {
			return
		}
		seen[id] = true
		expandable := len(t.children[id])+len(t.edges[id]) > 0
		out = append(out, Row{Kind: RowProc, Depth: depth, Node: id, Text: t.procText(id),
			Outcome: t.outcome[id], Expandable: expandable, Expanded: expandable && !t.collapsed[id]})
		if t.collapsed[id] {
			return
		}
		for _, c := range t.children[id] {
			walk(c, depth+1)
		}
		for _, e := range t.edges[id] {
			out = append(out, Row{Kind: RowEdge, Depth: depth + 1, Node: e.Dst, Edge: e,
				Text: EdgeText(e, t.g.Nodes[e.Dst]), Outcome: e.Outcome})
		}
	}
	for _, r := range t.roots {
		walk(r, 0)
	}
	return out
}

// procText: the process label, then the exe it ran (path and dev:ino) when the graph knows it.
func (t *Tree) procText(id graph.NodeID) string {
	n := t.g.Nodes[id]
	if n == nil {
		return string(id)
	}
	parts := []string{n.Label}
	for _, e := range t.edges[id] {
		if e.Type == graph.EdgeExec {
			if x := t.g.Nodes[e.Dst]; x != nil {
				parts = append(parts, x.Label)
			}
		}
	}
	if k := n.Attrs["exe"]; k != "" {
		parts = append(parts, "("+k+")")
	}
	return strings.Join(parts, " ")
}

// Toggle expands or collapses a process row.
func (t *Tree) Toggle(id graph.NodeID) { t.collapsed[id] = !t.collapsed[id] }

// CollapseAll leaves only the root rows.
func (t *Tree) CollapseAll() {
	for id, n := range t.g.Nodes {
		if n.Kind == graph.NodeProc {
			t.collapsed[id] = true
		}
	}
}

// ExpandAll shows every row.
func (t *Tree) ExpandAll() { clear(t.collapsed) }

// EdgeText labels an edge: type, target, count and bytes. A sum with an unreported size is a
// lower bound and says so; "0 B" is never shown for "not reported".
func EdgeText(e *graph.Edge, dst *graph.Node) string {
	text := string(e.Type)
	switch e.Type {
	case graph.EdgeDenied, graph.EdgeGate:
		if e.Reason != "" {
			text += " " + e.Reason
		}
	}
	if dst != nil && dst.Label != "" {
		text += " " + dst.Label
	}
	if e.Count > 1 {
		text += " x" + strconv.FormatUint(e.Count, 10)
	}
	switch {
	case e.Bytes > 0 && e.BytesKnown:
		text += ", " + strconv.FormatInt(e.Bytes, 10) + " B"
	case e.Bytes > 0:
		text += ", at least " + strconv.FormatInt(e.Bytes, 10) + " B (size not reported for every event)"
	}
	if e.Hook != "" {
		text += " (hook " + e.Hook + ")"
	}
	return text
}
