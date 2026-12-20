package graph

import (
	"cmp"
	"slices"
	"strconv"

	"github.com/Virgula0/app-listener/internal/forensics"
)

var fileEdges = map[string]EdgeType{
	"OPEN": EdgeOpen, "READ": EdgeRead, "WRITE": EdgeWrite, "MMAP": EdgeMmap, "STAT": EdgeStat,
	"DELETE": EdgeUnlink, "RENAME": EdgeRename, "SYMLINK": EdgeSymlink, "HARDLINK": EdgeLink,
	"MKDIR": EdgeMkdir, "ATTR": EdgeAttr, "CONNECT": EdgeUnixConnect,
}

var netEdges = map[string]EdgeType{
	"CONNECT": EdgeConnect, "SEND": EdgeSend, "RECV": EdgeRecv, "ACCEPT": EdgeAccept,
	"BIND": EdgeBind, "LISTEN": EdgeListen, "DNS": EdgeResolve,
}

// copyHooks are the monitor probes (FileEvent.Hook) whose read/write is an in-kernel copy (COPY
// edges): splice, sendfile and copy_file_range.
var copyHooks = map[string]bool{
	"do_splice": true, "__do_splice": true, "do_splice_direct": true, "splice_file_range": true,
	"do_sendfile": true, "splice_file_to_pipe": true, "vfs_copy_file_range": true,
}

// EdgeTypeOf is the edge type r makes in a graph ("" when none), ignoring its endpoints.
func EdgeTypeOf(r *forensics.Record) EdgeType {
	switch {
	case r.Kind == forensics.KindLineage:
		switch {
		case r.Op == "EXEC" && !r.Exe.IsZero():
			return EdgeExec
		case r.Op == "FORK" && r.Parent.PID != 0:
			return EdgeFork
		}
		return ""
	case r.Outcome == forensics.OutcomeDenied:
		if GateOf(r) != "" {
			return EdgeGate
		}
		return EdgeDenied
	case r.Kind == forensics.KindNet:
		return netEdges[r.Op]
	}
	return fileEdgeType(r)
}

// fileEdgeType: unmapped ops (MKNOD, ...) keep their op as the edge type.
func fileEdgeType(r *forensics.Record) EdgeType {
	typ, ok := fileEdges[r.Op]
	if !ok {
		typ = EdgeType(r.Op)
	}
	if copyHooks[r.Hook] && (typ == EdgeRead || typ == EdgeWrite) {
		typ = EdgeCopy
	}
	return typ
}

type edgeKey struct {
	src, dst     NodeID
	typ          EdgeType
	outcome      forensics.Outcome
	hook, reason string
}

type builder struct {
	g        *Graph
	edges    map[edgeKey]*Edge
	classify ClassifyFunc
}

// SortRecords orders recs by wall time, then ID, in place.
func SortRecords(recs []forensics.Record) {
	slices.SortStableFunc(recs, func(a, b forensics.Record) int {
		return cmp.Or(cmp.Compare(a.Wall, b.Wall), cmp.Compare(a.ID, b.ID))
	})
}

// Build resolves recs' process keys (ResolveProcs) and aggregates them into a graph. Edges are
// keyed by (src, dst, type, outcome, hook, reason), so a denied event never lands on an allowed
// edge. nil classify = DefaultClassify.
func Build(recs []forensics.Record, classify ClassifyFunc) *Graph {
	if classify == nil {
		classify = DefaultClassify
	}
	rs := ResolveProcs(recs)
	SortRecords(rs)
	b := &builder{g: &Graph{Nodes: map[NodeID]*Node{}}, edges: map[edgeKey]*Edge{}, classify: classify}
	for i := range rs {
		b.add(&rs[i])
	}
	b.countResourceFiles()
	return b.g
}

func (b *builder) add(r *forensics.Record) {
	src := b.proc(r)
	if !r.Exe.IsZero() {
		b.node(ExeID(r.Exe), NodeExe, cmp.Or(r.ExePath, r.Exe.String()), r.Wall, "path", r.ExePath)
	}
	if r.Resource != "" && !r.File.IsZero() {
		b.node(ResourceID(r.Resource), NodeResource, r.Resource, r.Wall)
	}
	k := edgeKey{src: src, outcome: r.Outcome}
	if !b.edgeFor(r, &k) {
		return
	}
	e := b.edges[k]
	if e == nil {
		e = &Edge{Src: k.src, Dst: k.dst, Type: k.typ, Outcome: k.outcome, Hook: k.hook,
			Reason: k.reason, FirstTS: r.Wall, BytesKnown: true}
		b.edges[k] = e
		b.g.Edges = append(b.g.Edges, e)
	}
	e.LastTS = r.Wall
	e.Count += uint64(max(r.Count, 1))
	if r.Bytes > 0 {
		e.Bytes += r.Bytes
	} else {
		e.BytesKnown = false
	}
	e.Events = append(e.Events, r.ID)
}

func (b *builder) proc(r *forensics.Record) NodeID {
	id := ProcID(r.Proc)
	label := cmp.Or(r.Comm, "pid") + "[" + strconv.FormatUint(uint64(r.Proc.PID), 10) + "]"
	n := b.node(id, NodeProc, label, r.Wall, "uid", strconv.FormatUint(uint64(r.UID), 10))
	if !r.Exe.IsZero() && (n.Attrs["exe"] == "" || r.Op == "EXEC") {
		n.Attrs["exe"] = r.Exe.String()
	}
	if r.Kind == forensics.KindLineage && r.Parent.PID != 0 && n.Attrs["parent"] == "" {
		n.Attrs["parent"] = string(ProcID(r.Parent))
	}
	return id
}

// node returns the node id, creating it with label and attrs (key, value pairs; empty values
// skipped) on first sight, and widens its seen span.
func (b *builder) node(id NodeID, kind NodeKind, label string, wall int64, attrs ...string) *Node {
	n := b.g.Nodes[id]
	if n == nil {
		n = &Node{ID: id, Kind: kind, Label: label, Attrs: map[string]string{}, FirstSeen: wall}
		for i := 0; i+1 < len(attrs); i += 2 {
			if attrs[i+1] != "" {
				n.Attrs[attrs[i]] = attrs[i+1]
			}
		}
		b.g.Nodes[id] = n
	}
	n.FirstSeen, n.LastSeen = min(n.FirstSeen, wall), max(n.LastSeen, wall)
	return n
}

// edgeFor completes k (src and outcome set) for r; false when r makes no edge.
func (b *builder) edgeFor(r *forensics.Record, k *edgeKey) bool {
	switch {
	case r.Kind == forensics.KindLineage:
		return b.lineageEdge(r, k)
	case r.Outcome == forensics.OutcomeDenied:
		b.deniedEdge(r, k)
		return true
	case r.Kind == forensics.KindNet:
		return b.netEdge(r, k)
	}
	return b.fileEdge(r, k)
}

func (b *builder) lineageEdge(r *forensics.Record, k *edgeKey) bool {
	switch EdgeTypeOf(r) {
	case EdgeExec:
		k.typ, k.dst = EdgeExec, ExeID(r.Exe)
	case EdgeFork:
		parent := ProcID(r.Parent)
		b.node(parent, NodeProc, "pid["+strconv.FormatUint(uint64(r.Parent.PID), 10)+"]", r.Wall)
		k.typ, k.src, k.dst = EdgeFork, parent, k.src
	default:
		return false
	}
	return true
}

// deniedEdge points at the denied object (file, else gate resource, else the process itself:
// a process gate's target is named only by an attacker-chosen comm).
func (b *builder) deniedEdge(r *forensics.Record, k *edgeKey) {
	k.typ, k.hook, k.reason = EdgeDenied, r.Hook, cmp.Or(r.Reason, r.Op)
	if g := GateOf(r); g != "" {
		k.typ, k.reason = EdgeGate, g
	}
	switch {
	case !r.File.IsZero():
		k.dst = b.file(r)
	case r.Resource != "":
		k.dst = ResourceID(r.Resource)
		b.node(k.dst, NodeResource, r.Resource, r.Wall)
	default:
		k.dst = k.src
	}
}

func (b *builder) netEdge(r *forensics.Record, k *edgeKey) bool {
	typ, ok := netEdges[r.Op]
	if !ok {
		return false
	}
	k.typ = typ
	switch {
	case typ == EdgeResolve && r.Domain != "":
		k.dst = DomainID(r.Domain)
		b.node(k.dst, NodeDomain, r.Domain, r.Wall)
	case typ != EdgeResolve && r.Endpoint != "":
		k.dst = EndpointID(r.Endpoint, r.Proto)
		b.node(k.dst, NodeEndpoint, r.Endpoint, r.Wall, "proto", strconv.FormatUint(uint64(r.Proto), 10))
	default:
		return false
	}
	return true
}

func (b *builder) fileEdge(r *forensics.Record, k *edgeKey) bool {
	typ := fileEdgeType(r)
	k.typ = typ
	switch {
	case typ == EdgeUnixConnect && r.Path != "":
		k.dst = UnixPeerID(r.Path)
		b.node(k.dst, NodeUnixPeer, r.Path, r.Wall)
	case !r.File.IsZero():
		k.dst = b.file(r)
	default:
		return false
	}
	return true
}

func (b *builder) file(r *forensics.Record) NodeID {
	id := FileID(r.File)
	b.node(id, NodeFile, cmp.Or(r.Path, r.File.String()), r.Wall,
		"path", r.Path, "resource", r.Resource, "class", string(b.classify(r)))
	return id
}

func (b *builder) countResourceFiles() {
	files := map[string]int{}
	for _, n := range b.g.Nodes {
		if n.Kind == NodeFile && n.Attrs["resource"] != "" {
			files[n.Attrs["resource"]]++
		}
	}
	for name, c := range files {
		if n := b.g.Nodes[ResourceID(name)]; n != nil {
			n.Attrs["files"] = strconv.Itoa(c)
		}
	}
}

// Select is ep's records from recs, process keys resolved against all of recs, in time order.
func Select(ep *Episode, recs []forensics.Record) []forensics.Record {
	return NewSelector(recs).Select(ep)
}

// Selector is Select over one record set for many episodes: it resolves the set once. Per-episode
// Select over a whole window was quadratic in its size.
type Selector struct {
	recs []forensics.Record
	byID map[int64][]int
}

// NewSelector resolves recs' process keys (ResolveProcs) and indexes them by ID.
func NewSelector(recs []forensics.Record) *Selector {
	s := &Selector{recs: ResolveProcs(recs), byID: make(map[int64][]int, len(recs))}
	for i := range s.recs {
		s.byID[s.recs[i].ID] = append(s.byID[s.recs[i].ID], i)
	}
	return s
}

// Select is ep's records, in time order.
func (s *Selector) Select(ep *Episode) []forensics.Record {
	seen := make(map[int64]bool, len(ep.Records))
	var idx []int
	for _, id := range ep.Records {
		if !seen[id] {
			seen[id] = true
			idx = append(idx, s.byID[id]...)
		}
	}
	slices.Sort(idx)
	out := make([]forensics.Record, len(idx))
	for i, j := range idx {
		out[i] = s.recs[j]
	}
	SortRecords(out)
	return out
}
