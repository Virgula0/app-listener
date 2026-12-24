// Package graph rebuilds forensics Records into a provenance graph: entity nodes, raw events, and
// edges aggregated per (src, dst, type, outcome). Denied and allowed activity never share an edge.
package graph

import "github.com/Virgula0/app-listener/internal/forensics"

// NodeKind is an entity type.
type NodeKind uint8

const (
	NodeExe      NodeKind = 1 + iota // key: exe dev:ino
	NodeProc                         // key: ProcKey
	NodeFile                         // key: file dev:ino
	NodeResource                     // key: catalog resource name
	NodeEndpoint                     // key: ip:port/proto
	NodeDomain                       // key: DNS name
	NodeUnixPeer                     // key: socket path or abstract name
)

func (k NodeKind) String() string {
	switch k {
	case NodeExe:
		return "exe"
	case NodeProc:
		return "proc"
	case NodeFile:
		return "file"
	case NodeResource:
		return "resource"
	case NodeEndpoint:
		return "endpoint"
	case NodeDomain:
		return "domain"
	case NodeUnixPeer:
		return "unix"
	default:
		return "unknown"
	}
}

// NodeID is "<kind>/<key>", unique within a graph; built only by this package.
type NodeID string

// Node is one entity. Label is display only (a path or comm), never identity.
type Node struct {
	ID    NodeID            `json:"id"`
	Kind  NodeKind          `json:"kind"`
	Label string            `json:"label"`
	Attrs map[string]string `json:"attrs,omitempty"`
	// FirstSeen / LastSeen are wall ns of the node's first and last event in the graph.
	FirstSeen int64 `json:"first_seen"`
	LastSeen  int64 `json:"last_seen"`
}

// EdgeType is a relationship, one per issue #139's edge list.
type EdgeType string

const (
	EdgeFork        EdgeType = "FORK"
	EdgeExec        EdgeType = "EXEC"
	EdgeOpen        EdgeType = "OPEN"
	EdgeRead        EdgeType = "READ"
	EdgeWrite       EdgeType = "WRITE"
	EdgeMmap        EdgeType = "MMAP"
	EdgeStat        EdgeType = "STAT"
	EdgeReaddir     EdgeType = "READDIR"
	EdgeRename      EdgeType = "RENAME"
	EdgeUnlink      EdgeType = "UNLINK"
	EdgeLink        EdgeType = "LINK"
	EdgeSymlink     EdgeType = "SYMLINK"
	EdgeMkdir       EdgeType = "MKDIR"
	EdgeAttr        EdgeType = "ATTR"
	EdgeXattr       EdgeType = "XATTR"
	EdgeCopy        EdgeType = "COPY" // splice / sendfile / copy_file_range
	EdgeDenied      EdgeType = "DENIED"
	EdgeConnect     EdgeType = "CONNECT"
	EdgeSend        EdgeType = "SEND"
	EdgeRecv        EdgeType = "RECV"
	EdgeAccept      EdgeType = "ACCEPT"
	EdgeBind        EdgeType = "BIND"
	EdgeListen      EdgeType = "LISTEN"
	EdgeResolve     EdgeType = "RESOLVE"
	EdgeFdPass      EdgeType = "FD_PASS"
	EdgeUnixConnect EdgeType = "UNIX_CONNECT"
	EdgeGate        EdgeType = "GATE" // ptrace, proc_mem, traced_exec, raw_device, btrfs_ioctl, coredump
)

// Edge aggregates every event of one type between two nodes with one outcome.
type Edge struct {
	Src     NodeID            `json:"src"`
	Dst     NodeID            `json:"dst"`
	Type    EdgeType          `json:"type"`
	Outcome forensics.Outcome `json:"outcome"`
	// Hook / Reason: set on DENIED and GATE edges (one edge per distinct pair).
	Hook    string `json:"hook,omitempty"`
	Reason  string `json:"reason,omitempty"`
	FirstTS int64  `json:"first_ts"`
	LastTS  int64  `json:"last_ts"`
	Count   uint64 `json:"count"`
	// Bytes sums the events' known sizes; BytesKnown is false when any event's size was unknown.
	Bytes      int64 `json:"bytes"`
	BytesKnown bool  `json:"bytes_known"`
	// Events are the Record IDs behind this edge, oldest first: drill-down and fact citations.
	Events []int64 `json:"events"`
}

// Graph is the nodes and edges built from one set of Records.
type Graph struct {
	Nodes map[NodeID]*Node `json:"nodes"`
	Edges []*Edge          `json:"edges"`
}

// Episode is the unit findings are about: a process subtree rooted at an exec, closed on tree
// exit, a max window, or early on a trigger (secret read followed by a network event or exec).
type Episode struct {
	ID    string              `json:"id"`
	Root  forensics.ProcKey   `json:"root"`
	Procs []forensics.ProcKey `json:"procs"`
	Start int64               `json:"start"`
	End   int64               `json:"end"`
	// Closed names why the episode ended: "exit", "window", "trigger", or "" while open.
	Closed string `json:"closed,omitempty"`
	// Trigger is when a network event or exec first followed a secret read (0: none did), from which
	// the episode ends early (episode.TriggerGrace).
	Trigger int64 `json:"-"`
	// Records are the IDs of every record in the episode, in time order; an episode opened after a
	// trigger or window close starts with the tree's carried secret reads, which precede Start.
	Records []int64 `json:"records"`
}
