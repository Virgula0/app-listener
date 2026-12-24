package model

import (
	"cmp"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/Virgula0/app-listener/internal/forensics"
	"github.com/Virgula0/app-listener/internal/forensics/features"
	"github.com/Virgula0/app-listener/internal/forensics/graph"
)

// SampleVersion versions Token, Tuple and their hashing. The container carries it: a model fitted
// on another encoding refuses to load (ErrSchema). Append to edgeOrder; never reorder it.
const SampleVersion = 2

// edgeOrder fixes each edge type's Token index; unknown types share the last slot.
var edgeOrder = [...]graph.EdgeType{
	graph.EdgeFork, graph.EdgeExec, graph.EdgeOpen, graph.EdgeRead, graph.EdgeWrite, graph.EdgeMmap,
	graph.EdgeStat, graph.EdgeReaddir, graph.EdgeRename, graph.EdgeUnlink, graph.EdgeLink,
	graph.EdgeSymlink, graph.EdgeMkdir, graph.EdgeAttr, graph.EdgeXattr, graph.EdgeCopy,
	graph.EdgeDenied, graph.EdgeConnect, graph.EdgeSend, graph.EdgeRecv, graph.EdgeAccept,
	graph.EdgeBind, graph.EdgeListen, graph.EdgeResolve, graph.EdgeFdPass, graph.EdgeUnixConnect,
	graph.EdgeGate, "",
}

var edgeIndex = func() map[graph.EdgeType]int {
	m := make(map[graph.EdgeType]int, len(edgeOrder))
	for i, e := range edgeOrder {
		m[e] = i
	}
	return m
}()

// Object class bits of a Token.
const (
	_ uint16 = iota // net and lineage
	classSecret
	classResource // in a resource, not secret-class
	classOutside
)

const deniedBit = 1 << 2

// Token is one event as Markov sees it: edge type, outcome and object class, never an id.
type Token uint16

// SeqStart and SeqEnd frame a sequence in Markov's transitions; tokenOf's stay below 1<<8.
const (
	SeqStart Token = 0xFFFE
	SeqEnd   Token = 0xFFFF
)

func tokenOf(r *forensics.Record, classify graph.ClassifyFunc) Token {
	i, ok := edgeIndex[graph.EdgeTypeOf(r)]
	if !ok {
		i = len(edgeOrder) - 1
	}
	t := uint16(i) << 3
	if r.Outcome == forensics.OutcomeDenied {
		t |= deniedBit
	}
	if r.Kind == forensics.KindNet || r.Kind == forensics.KindLineage {
		return Token(t) // no object class
	}
	switch {
	case classify(r) == graph.ClassSecret:
		t |= classSecret
	case r.Resource != "":
		t |= classResource
	default:
		t |= classOutside
	}
	return Token(t)
}

// Edge is the token's edge type.
func (t Token) Edge() graph.EdgeType {
	if i := int(t >> 3); i < len(edgeOrder) {
		return edgeOrder[i]
	}
	return ""
}

func (t Token) String() string {
	switch t {
	case SeqStart:
		return "start"
	case SeqEnd:
		return "end"
	}
	s := cmp.Or(string(t.Edge()), "OTHER")
	if t&deniedBit != 0 && t.Edge() != graph.EdgeDenied && t.Edge() != graph.EdgeGate {
		s += "(denied)"
	}
	switch uint16(t) & 3 {
	case classSecret:
		s += ":secret"
	case classResource:
		s += ":resource"
	case classOutside:
		s += ":outside"
	}
	return s
}

// Seq is one process's events in time order, consecutive repeats collapsed (coalescing makes
// repeat counts depend on collection, not behavior).
type Seq struct {
	Exe    uint64  `json:"exe"`
	Tokens []Token `json:"tokens"`
}

// Tuple is what an exe did to what (rarity): Edge is the edgeOrder index, Object the hash of a
// coarse object (resource, file class, endpoint /24 or /48 plus port, domain, child exe).
type Tuple struct {
	Exe    uint64 `json:"exe"`
	Edge   uint8  `json:"edge"`
	Object uint64 `json:"object"`
	Count  uint32 `json:"count"`
}

// Op names t's edge.
func (t Tuple) Op() string { return Token(uint16(t.Edge) << 3).String() }

// Sample is one episode as every model sees it. Names maps the hashes back to display strings;
// it never reaches a model or the scorer helper.
type Sample struct {
	Episode string            `json:"episode"`
	Start   int64             `json:"start"`
	End     int64             `json:"end"`
	Vector  features.Vector   `json:"vector"`
	Seqs    []Seq             `json:"seqs"`
	Tuples  []Tuple           `json:"tuples"`
	Names   map[uint64]string `json:"-"`
	// Label marks an example for the classifier; no other model learns from it. nil: an episode.
	Label *Label `json:"label,omitempty"`
}

// Label is what an example is. Group puts variants of one attack, or one finding's episodes, together;
// Own: a verdict of the user, not a scripted one.
type Label struct {
	Malicious bool `json:"malicious,omitempty"`
	Group     int  `json:"group"`
	Own       bool `json:"own,omitempty"`
}

func exeTag(k forensics.InodeKey) string { return "exe:" + k.String() }

// SampleOf builds in's sample: the only builder, shared by the trainer and the scorer.
func SampleOf(in *features.Input, h *Hasher) Sample {
	s := sampleOf(in, h, nil)
	s.Vector = features.Extract(in)
	return s
}

// sampleOf is in's sample without its vector; c may be nil.
func sampleOf(in *features.Input, h *Hasher, c *citer) Sample {
	classify := in.Classify
	if classify == nil {
		classify = graph.DefaultClassify
	}
	s := Sample{Episode: in.Episode.ID, Start: in.Episode.Start, End: in.Episode.End, Names: map[uint64]string{}}
	b := sampler{s: &s, cite: c, in: in, hash: h, classify: classify, exeOf: map[forensics.ProcKey]forensics.InodeKey{},
		pathOf: map[forensics.InodeKey]string{}, seq: map[procExe]int{}, tuples: map[Tuple]uint32{}}
	for i := range in.Records {
		if r := &in.Records[i]; r.ExePath != "" && b.pathOf[r.Exe] == "" {
			b.pathOf[r.Exe] = r.ExePath
		}
	}
	for i := range in.Records {
		b.add(&in.Records[i])
	}
	for t, n := range b.tuples {
		t.Count = n
		s.Tuples = append(s.Tuples, t)
	}
	slices.SortFunc(s.Tuples, func(a, b Tuple) int {
		return cmp.Or(cmp.Compare(a.Exe, b.Exe), cmp.Compare(a.Edge, b.Edge), cmp.Compare(a.Object, b.Object))
	})
	return s
}

type sampler struct {
	s        *Sample
	cite     *citer
	in       *features.Input
	hash     *Hasher
	classify graph.ClassifyFunc
	exeOf    map[forensics.ProcKey]forensics.InodeKey
	pathOf   map[forensics.InodeKey]string
	seq      map[procExe]int
	tuples   map[Tuple]uint32
}

// procExe keys a sequence: an exec starts the process's next one (another program).
type procExe struct {
	proc forensics.ProcKey
	exe  uint64
}

func (b *sampler) name(tagged, display string) uint64 {
	h := b.hash.ID(tagged)
	if _, ok := b.s.Names[h]; !ok {
		b.s.Names[h] = display
	}
	return h
}

func (b *sampler) exeHash(k forensics.InodeKey) uint64 {
	return b.name(exeTag(k), cmp.Or(b.pathOf[k], k.String()))
}

func (b *sampler) add(r *forensics.Record) {
	edge := graph.EdgeTypeOf(r)
	// The parent acted on a fork or exec; r's exe is the object (and r's process's new exe).
	actorProc := r.Proc
	if edge == graph.EdgeExec || edge == graph.EdgeFork {
		actorProc = r.Parent
	}
	actor, ok := b.exeOf[actorProc]
	if !ok && b.in.ProcExe != nil {
		actor = b.in.ProcExe(actorProc)
	}
	if !r.Exe.IsZero() {
		b.exeOf[r.Proc] = r.Exe
	}
	if edge == "" || actor.IsZero() {
		return
	}
	exe := b.exeHash(actor)
	b.token(r, actorProc, exe)
	if edge == graph.EdgeFork {
		return // a fork's object is the same exe: no information
	}
	obj, ok := b.object(r, edge)
	if !ok {
		return
	}
	t := Tuple{Exe: exe, Edge: uint8(edgeIndex[edge]), Object: obj} //nolint:gosec // < len(edgeOrder)
	b.cite.tuple(t, r.ID)
	b.tuples[t] += max(1, r.Count)
}

func (b *sampler) token(r *forensics.Record, p forensics.ProcKey, exe uint64) {
	tok := tokenOf(r, b.classify)
	k := procExe{p, exe}
	i, ok := b.seq[k]
	if !ok {
		i = len(b.s.Seqs)
		b.seq[k] = i
		b.s.Seqs = append(b.s.Seqs, Seq{Exe: exe})
	}
	sq := &b.s.Seqs[i]
	b.cite.token(i, sq, tok, r.ID)
	if n := len(sq.Tokens); n == 0 || sq.Tokens[n-1] != tok {
		sq.Tokens = append(sq.Tokens, tok)
	}
}

// object is r's coarse object hash; false when r has none worth counting.
func (b *sampler) object(r *forensics.Record, edge graph.EdgeType) (uint64, bool) {
	switch {
	case edge == graph.EdgeExec:
		return b.exeHash(r.Exe), true
	case edge == graph.EdgeGate:
		g := graph.GateOf(r)
		return b.name("gate:"+g, g), true
	case edge == graph.EdgeResolve:
		d := strings.ToLower(strings.TrimSuffix(r.Domain, "."))
		return b.name("dns:"+d, d), d != ""
	case r.Kind == forensics.KindNet:
		p := EndpointPrefix(r.Endpoint)
		return b.name("net:"+p, p), true
	case edge == graph.EdgeUnixConnect:
		return b.name("unix:"+r.Path, r.Path), r.Path != ""
	case r.Resource != "":
		return b.name("res:"+r.Resource, r.Resource), true
	}
	c := string(b.classify(r))
	return b.name("class:"+c, c+" file"), true
}

// UnknownEndpoint is EndpointPrefix's of an address it can't parse.
const UnknownEndpoint = "?"

// EndpointPrefix is "a.b.c.0/24:port" (IPv6: /48).
func EndpointPrefix(ep string) string {
	ap, err := netip.ParseAddrPort(ep)
	if err != nil {
		return UnknownEndpoint
	}
	bits := 24
	if ap.Addr().Unmap().Is6() {
		bits = 48
	}
	pfx, err := ap.Addr().Unmap().Prefix(bits)
	if err != nil {
		return UnknownEndpoint
	}
	return pfx.String() + ":" + strconv.Itoa(int(ap.Port()))
}
