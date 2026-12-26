package view

import (
	"cmp"
	"fmt"
	"path"
	"slices"
	"strconv"
	"strings"

	"github.com/Virgula0/app-listener/internal/forensics"
	"github.com/Virgula0/app-listener/internal/forensics/doc"
	"github.com/Virgula0/app-listener/internal/forensics/graph"
)

// FlowNode is one box of a Flow: a process, or one thing it touched with one outcome. The box stands
// at column Depth, row Row; it and everything under it fill the rows Row to Row+Span-1.
type FlowNode struct {
	Kind RowKind
	// Node is the process or the target: what a pivot acts on.
	Node graph.NodeID
	// Parent is the owning process's index in Flow.Nodes, -1 for a root.
	Parent           int
	Depth, Row, Span int
	// Label names the box (a path, an endpoint, a comm), Detail says what happened: display only.
	Label, Detail string
	// Outcome of a process is the worst in its subtree.
	Outcome forensics.Outcome
	// Edges are what a target's box stands for, oldest first; empty for a process.
	Edges []*graph.Edge
	// Cited: the finding rests on one of these events.
	Cited      bool
	Expandable bool
	Folded     bool
}

// Events are the record ids behind the box, for a drill-down.
func (n *FlowNode) Events() []int64 {
	var ids []int64
	for _, e := range n.Edges {
		ids = append(ids, e.Events...)
	}
	return ids
}

// Flow lays a graph out as a left-to-right process tree: each process, then in time order what it
// touched and the processes it started, one column further. Being a tree with a row per leaf, no two
// boxes overlap and no lines cross. A target several processes touched has a box under each.
type Flow struct {
	t     *Tree
	cited map[int64]bool
	nodes []FlowNode
	rows  int
	cols  int
}

// NewFlow lays out g, everything shown; root (the episode root) comes first. cited are the record ids
// to mark (CitedBy).
func NewFlow(g *graph.Graph, root forensics.ProcKey, cited map[int64]bool) *Flow {
	f := &Flow{t: NewTree(g, root), cited: cited}
	f.layout()
	return f
}

// CitedBy is every record id f's facts, reasons and inferences rest on.
func CitedBy(f *doc.Finding) map[int64]bool {
	out := map[int64]bool{}
	mark := func(ids []int64) {
		for _, id := range ids {
			out[id] = true
		}
	}
	for i := range f.Facts {
		mark(f.Facts[i].Evidence)
	}
	for i := range f.Reasons {
		mark(f.Reasons[i].Evidence)
	}
	for i := range f.Inferences {
		mark(f.Inferences[i].Evidence)
	}
	return out
}

// Nodes are the visible boxes, depth first (so by row, then column); the slice is the flow's own.
func (f *Flow) Nodes() []FlowNode { return f.nodes }

// Size is the grid's extent.
func (f *Flow) Size() (cols, rows int) { return f.cols, f.rows }

// Target is the graph node n stands for; nil when the graph lacks it.
func (f *Flow) Target(n *FlowNode) *graph.Node { return f.t.g.Nodes[n.Node] }

// EdgeWith is the edge that holds record id, nil when none does.
func EdgeWith(g *graph.Graph, id int64) *graph.Edge {
	if g == nil {
		return nil
	}
	for _, e := range g.Edges {
		if e.Type != graph.EdgeFork && slices.Contains(e.Events, id) {
			return e
		}
	}
	return nil
}

// Locate is e's box, unfolding everything when a folded process hides it; -1 when e has none.
func (f *Flow) Locate(e *graph.Edge) int {
	holds := func(n FlowNode) bool { return slices.Contains(n.Edges, e) }
	i := slices.IndexFunc(f.nodes, holds)
	if i < 0 {
		f.t.ExpandAll()
		f.layout()
		i = slices.IndexFunc(f.nodes, holds)
	}
	return i
}

// Toggle folds or unfolds a process.
func (f *Flow) Toggle(id graph.NodeID) {
	f.t.Toggle(id)
	f.layout()
}

// Find lists the boxes whose label or detail contains text, ignoring case.
func (f *Flow) Find(text string) []int {
	text = strings.ToLower(strings.TrimSpace(text))
	if text == "" {
		return nil
	}
	return f.where(func(n *FlowNode) bool {
		return strings.Contains(strings.ToLower(n.Label), text) || strings.Contains(strings.ToLower(n.Detail), text)
	})
}

// Cited lists the boxes the finding rests on. A folded process hides its own.
func (f *Flow) Cited() []int { return f.where(func(n *FlowNode) bool { return n.Cited }) }

// Same lists every box of one node: a target has one under each process that touched it.
func (f *Flow) Same(id graph.NodeID) []int {
	return f.where(func(n *FlowNode) bool { return n.Node == id })
}

func (f *Flow) where(match func(*FlowNode) bool) []int {
	var out []int
	for i := range f.nodes {
		if match(&f.nodes[i]) {
			out = append(out, i)
		}
	}
	return out
}

func (f *Flow) layout() {
	f.nodes, f.rows, f.cols = nil, 0, 0
	seen := map[graph.NodeID]bool{}
	for _, r := range f.t.roots {
		f.place(r, -1, 0, seen)
	}
}

// flowChild is one thing under a process, in time order: a child process, or a target's edges.
type flowChild struct {
	at    int64
	proc  graph.NodeID
	edges []*graph.Edge
}

func (f *Flow) children(id graph.NodeID) []flowChild {
	var out []flowChild
	for _, c := range f.t.children[id] {
		at := int64(0)
		if n := f.t.g.Nodes[c]; n != nil {
			at = n.FirstSeen
		}
		out = append(out, flowChild{at: at, proc: c})
	}
	type key struct {
		dst     graph.NodeID
		outcome forensics.Outcome
	}
	// One box per outcome: a denied event is never folded into an allowed one.
	byTarget := map[key]int{}
	for _, e := range f.t.edges[id] {
		k := key{e.Dst, e.Outcome}
		i, ok := byTarget[k]
		if !ok {
			i = len(out)
			byTarget[k] = i
			out = append(out, flowChild{at: e.FirstTS})
		}
		out[i].edges = append(out[i].edges, e)
	}
	slices.SortStableFunc(out, func(a, b flowChild) int { return cmp.Compare(a.at, b.at) })
	return out
}

func (f *Flow) place(id graph.NodeID, parent, depth int, seen map[graph.NodeID]bool) {
	if seen[id] {
		return
	}
	seen[id] = true
	kids := f.children(id)
	me, first := len(f.nodes), f.rows
	label, detail := f.procTexts(id)
	f.nodes = append(f.nodes, FlowNode{Kind: RowProc, Node: id, Parent: parent, Depth: depth, Row: first,
		Label: label, Detail: detail, Outcome: f.t.outcome[id], Expandable: len(kids) > 0, Folded: f.t.collapsed[id]})
	f.cols = max(f.cols, depth+1)
	if !f.t.collapsed[id] {
		for i := range kids {
			if kids[i].proc != "" {
				f.place(kids[i].proc, me, depth+1, seen)
				continue
			}
			f.nodes = append(f.nodes, f.target(id, kids[i].edges, me, depth+1))
			f.rows++
			f.cols = max(f.cols, depth+2)
		}
	}
	f.rows = max(f.rows, first+1)
	f.nodes[me].Span = f.rows - first
}

func (f *Flow) target(owner graph.NodeID, edges []*graph.Edge, parent, depth int) FlowNode {
	e := edges[0]
	n := FlowNode{Kind: RowEdge, Node: e.Dst, Parent: parent, Depth: depth, Row: f.rows, Span: 1, Label: string(e.Dst),
		Detail: opsText(edges), Outcome: e.Outcome, Edges: edges}
	if t := f.t.g.Nodes[e.Dst]; t != nil && t.Label != "" {
		n.Label = t.Label
	}
	if e.Dst == owner {
		n.Label = "the process itself"
	}
	n.Cited = slices.ContainsFunc(n.Events(), func(id int64) bool { return f.cited[id] })
	return n
}

// procTexts: the name and path of the executable it last ran. The node's own label holds the comm of
// its first record, which at a fork is still the parent's.
func (f *Flow) procTexts(id graph.NodeID) (label, detail string) {
	n := f.t.g.Nodes[id]
	if n == nil {
		return string(id), ""
	}
	if key, err := ParseInodeKey(n.Attrs["exe"]); err == nil && !key.IsZero() {
		if x := f.t.g.Nodes[graph.ExeID(key)]; x != nil {
			detail = x.Label
		}
	}
	if i := strings.LastIndexByte(n.Label, '['); i >= 0 && strings.HasPrefix(detail, "/") {
		return path.Base(detail) + n.Label[i:], detail
	}
	return n.Label, detail
}

// opsText is "OPEN, READ x17 (at least 142.3 KiB)": what happened to one target with one outcome.
func opsText(edges []*graph.Edge) string {
	parts := make([]string, len(edges))
	for i, e := range edges {
		text := string(e.Type)
		if e.Reason != "" && (e.Type == graph.EdgeDenied || e.Type == graph.EdgeGate) {
			text += " " + e.Reason
		}
		if e.Count > 1 {
			text += " x" + strconv.FormatUint(e.Count, 10)
		}
		switch {
		case e.Bytes > 0 && e.BytesKnown:
			text += " (" + SizeText(e.Bytes) + ")"
		case e.Bytes > 0:
			text += " (at least " + SizeText(e.Bytes) + ")"
		}
		parts[i] = text
	}
	return strings.Join(parts, ", ")
}

// SizeText is n bytes in the largest IEC unit that fits.
func SizeText(n int64) string {
	const unit = 1024
	if n < unit {
		return strconv.FormatInt(n, 10) + " B"
	}
	v, i := float64(n)/unit, 0
	for v >= unit && i < len("KMGTPE")-1 {
		v /= unit
		i++
	}
	return fmt.Sprintf("%.1f %ciB", v, "KMGTPE"[i])
}
