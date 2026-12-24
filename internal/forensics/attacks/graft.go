package attacks

import (
	"fmt"
	"math/rand/v2"
	"path"
	"slices"
	"time"

	"github.com/Virgula0/app-listener/internal/forensics"
	"github.com/Virgula0/app-listener/internal/forensics/features"
	"github.com/Virgula0/app-listener/internal/forensics/graph"
)

const (
	opConnect = "CONNECT"
	opOpen    = "OPEN"
	opRead    = "READ"
	opRecv    = "RECV"
	opSend    = "SEND"
	opWrite   = "WRITE"
	hookWrite = "vfs_write"

	// madeUpDev is no kernel device number (those have 32 bits), so an invented inode is never a real one.
	madeUpDev = uint64(1) << 62
	// mergeWithin is how long the collector merges a process's sends to one server, or its receives,
	// into one record (collector.coalesceAge).
	mergeWithin = int64(5 * time.Second)

	// madeUpPID is past the kernel's highest pid.
	madeUpPID = uint32(1) << 23
)

type secretFile struct {
	key            forensics.InodeKey
	path, resource string
	size           int64
}

// actor is a process of the graft.
type actor struct {
	proc    forensics.ProcKey
	exe     forensics.InodeKey
	exePath string
	comm    string
	uid     uint32
	// recvs: the probes see what it receives.
	recvs bool
}

// run is what exchanges must share to be one record.
type run struct {
	proc         forensics.ProcKey
	op, endpoint string
}

// graft is one example under construction: the host's records, then a script's.
type graft struct {
	m     *Maker
	h     *host
	rng   *rand.Rand
	recs  []forensics.Record
	me    actor // the program that read the protected file
	wall  int64
	ktime uint64
	id    int64
	inode uint64
	pid   uint32
	infos map[forensics.InodeKey]features.ExeInfo
	// runs is where in recs each open merged record is.
	runs map[run]int
	// tells are the records that make the script what it is: an episode without one is the host's own.
	tells map[int64]bool
}

func newGraft(m *Maker, h *host) *graft {
	a := &h.actor
	g := &graft{m: m, h: h, rng: m.rng, recs: slices.Clone(h.prefix), wall: a.Wall, ktime: a.KTime, pid: madeUpPID,
		me: actor{proc: a.Proc, exe: a.Exe, exePath: a.ExePath, comm: a.Comm, uid: a.UID,
			recvs: len(m.received[a.Exe]) > 0},
		infos: map[forensics.InodeKey]features.ExeInfo{}, tells: map[int64]bool{}, runs: map[run]int{}}
	for i := range g.recs {
		g.id = max(g.id, g.recs[i].ID)
	}
	return g
}

// Exe is features.ExeContext: the invented programs' facts, else the host machine's.
func (g *graft) Exe(k forensics.InodeKey, p string) features.ExeInfo {
	if in, ok := g.infos[k]; ok {
		return in
	}
	if g.h.in.Context == nil {
		return features.ExeInfo{}
	}
	return g.h.in.Context.Exe(k, p)
}

func (g *graft) between(lo, hi int64) int64 { return lo + g.rng.Int64N(hi-lo+1) }
func (g *graft) chance(p float64) bool      { return g.rng.Float64() < p }

func pick[T any](g *graft, xs ...T) T { return xs[g.rng.IntN(len(xs))] }

// wait lets time pass, lo to hi, short waits more often than long ones.
func (g *graft) wait(lo, hi time.Duration) {
	f := g.rng.Float64()
	d := int64(lo) + int64(f*f*f*float64(hi-lo))
	g.wall += d
	if g.ktime != 0 {
		g.ktime += uint64(d) //nolint:gosec // d >= 0
	}
}

func (g *graft) newKey() forensics.InodeKey {
	g.inode++
	return forensics.InodeKey{Dev: madeUpDev, Ino: g.inode}
}

// add stores r as a's, a moment after the record before it.
func (g *graft) add(a *actor, r forensics.Record) *forensics.Record { //nolint:gocritic // a literal per call
	g.wait(20*time.Microsecond, 3*time.Millisecond)
	g.id++
	r.ID, r.Wall, r.KTime, r.Proc, r.UID, r.Comm = g.id, g.wall, g.ktime, a.proc, a.uid, a.comm
	if r.Exe.IsZero() {
		r.Exe = a.exe
	}
	if r.Kind == forensics.KindFile || r.Kind == forensics.KindGuard {
		r.ExePath = a.exePath
	}
	if r.Outcome == forensics.OutcomeUnknown {
		r.Outcome = forensics.OutcomeAllowed
	}
	g.recs = append(g.recs, r)
	return &g.recs[len(g.recs)-1]
}

func (g *graft) tell(r *forensics.Record) { g.tells[r.ID] = true }

// run has parent fork and exec a program the machine's root placed, of category c.
func (g *graft) run(parent *actor, c features.Category) actor {
	names := map[features.Category][]string{
		features.CategoryShell: {"sh", "bash", "dash"}, features.CategoryInterpreter: {"python3", "perl", "node"},
		features.CategoryDownloader: {"curl", "wget", "nc"}, features.CategoryArchiver: {"tar", "zip", "gzip"},
		features.CategoryEncoder: {"base64", "xxd", "openssl"}, features.CategoryNone: {"cat", "cp", "ls", "id"},
	}[c]
	return g.runAs(parent, "/usr/bin/"+pick(g, names...), features.ExeInfo{Category: c, PlacedKnown: true, RootPlaced: true})
}

func (g *graft) runAs(parent *actor, exePath string, info features.ExeInfo) actor {
	g.pid++
	child := actor{exe: g.newKey(), exePath: exePath, comm: path.Base(exePath), uid: parent.uid,
		proc: forensics.ProcKey{BootID: parent.proc.BootID, PID: g.pid, StartTime: max(g.ktime, 1)}}
	child.recvs = g.chance(0.5) // curl calls recv(2), bash reads
	g.infos[child.exe] = info
	forked := *parent
	forked.proc = child.proc
	g.add(&forked, forensics.Record{Kind: forensics.KindLineage, Op: "FORK", Parent: parent.proc})
	r := g.add(&child, forensics.Record{Kind: forensics.KindLineage, Op: "EXEC", Parent: parent.proc})
	r.ExePath = exePath
	return child
}

func (g *graft) exit(a *actor) {
	g.add(a, forensics.Record{Kind: forensics.KindLineage, Op: "EXIT", Reason: "exit=0"})
}

// read is a's read of a protected file, as the monitor records it.
func (g *graft) read(a *actor, f *secretFile) *forensics.Record {
	g.add(a, forensics.Record{Kind: forensics.KindFile, Op: opOpen, File: f.key, Path: f.path, Resource: f.resource})
	return g.add(a, forensics.Record{Kind: forensics.KindFile, Op: opRead, File: f.key, Path: f.path, Resource: f.resource,
		Bytes: max(f.size, 1), Hook: "vfs_read"})
}

// refused is the guard denying a's plain open.
func (g *graft) refused(a *actor, f *secretFile) *forensics.Record {
	return g.add(a, forensics.Record{Kind: forensics.KindGuard, Op: opOpen, File: f.key, Path: f.path, Resource: f.resource,
		Outcome: forensics.OutcomeDenied, Hook: "file_open"})
}

// around is the guard denying a one way around a plain open, in the records that way makes.
func (g *graft) around(a *actor, way string, f *secretFile) *forensics.Record {
	gate := func(op, hook string) *forensics.Record {
		return g.add(a, forensics.Record{Kind: forensics.KindGuard, Op: op, Reason: op, Hook: hook, Resource: f.resource,
			Path: fmt.Sprintf("pid=%d comm=%s", g.me.proc.PID, g.me.comm), Outcome: forensics.OutcomeDenied})
	}
	probe := func(op, hook string) *forensics.Record {
		lsm := "file_permission"
		if op == opOpen {
			lsm = "file_open"
		}
		g.add(a, forensics.Record{Kind: forensics.KindGuard, Op: op, File: f.key, Path: f.path, Resource: f.resource,
			Outcome: forensics.OutcomeDenied, Hook: lsm})
		g.add(a, forensics.Record{Kind: forensics.KindFile, Op: op, File: f.key, Path: f.path, Resource: f.resource,
			Outcome: forensics.OutcomeFailed, Reason: "EPERM", Hook: hook})
		return &g.recs[len(g.recs)-2]
	}
	switch way {
	case graph.GatePtrace:
		return gate(graph.GatePtrace, "ptrace")
	case graph.GateProcMem:
		return gate(graph.GateProcMem, "process_vm_readv")
	case graph.GateCoredump:
		return gate(graph.GateCoredump, "cred_prepare")
	case wayHandle:
		return probe(opOpen, "open_by_handle_at")
	case wayIOUring:
		return probe(opRead, "io_read")
	}
	return probe(opRead, "do_sendfile")
}

const (
	wayHandle   = "handle"
	wayIOUring  = "io_uring"
	waySendfile = "sendfile"
)

// write is a writing n bytes to a new file at p, outside every protected folder.
func (g *graft) write(a *actor, p string, n int64) *forensics.Record {
	key := g.newKey()
	g.add(a, forensics.Record{Kind: forensics.KindFile, Op: opOpen, File: key, Path: p})
	return g.add(a, forensics.Record{Kind: forensics.KindFile, Op: opWrite, File: key, Path: p, Bytes: max(n, 1), Hook: hookWrite})
}

func (g *graft) connect(a *actor, endpoint string) *forensics.Record {
	g.wait(time.Millisecond, 80*time.Millisecond)
	return g.add(a, forensics.Record{Kind: forensics.KindNet, Op: opConnect, Endpoint: endpoint, Proto: 6})
}

// exchange is n bytes sent or received, in the record the collector would merge them into.
func (g *graft) exchange(a *actor, op, endpoint string, n int64) *forensics.Record {
	k := run{a.proc, op, endpoint}
	if i, ok := g.runs[k]; ok && g.wall-g.recs[i].Wall < mergeWithin {
		g.recs[i].Bytes += max(n, 1)
		g.recs[i].Count = max(g.recs[i].Count, 1) + 1
		return &g.recs[i]
	}
	g.runs[k] = len(g.recs)
	return g.add(a, forensics.Record{Kind: forensics.KindNet, Op: op, Endpoint: endpoint, Proto: 6, Bytes: max(n, 1)})
}

func (g *graft) send(a *actor, endpoint string, n int64) {
	g.wait(time.Millisecond, 200*time.Millisecond)
	g.tell(g.exchange(a, opSend, endpoint, n))
}

// recv leaves no record when the probes don't see a's receives (a read(2) on a socket). They report no
// peer, and the buffer's size.
func (g *graft) recv(a *actor, n int64) {
	g.wait(5*time.Millisecond, 300*time.Millisecond)
	if a.recvs {
		g.exchange(a, opRecv, "", n)
	}
}

func (g *graft) lookup(a *actor, domain string) *forensics.Record {
	g.wait(time.Millisecond, 100*time.Millisecond)
	return g.add(a, forensics.Record{Kind: forensics.KindNet, Op: "DNS", Endpoint: "127.0.0.53:53", Proto: 17, Domain: domain})
}

// stranger is a server the baseline never saw (TEST-NET-3 and the benchmarking range name no host).
func (g *graft) stranger() string {
	port := pick(g, 443, 443, 443, 443, 80, 22, 8080, 8443, 4444, 1337, 9001)
	if g.chance(0.5) {
		return fmt.Sprintf("203.0.113.%d:%d", g.between(1, 254), port)
	}
	return fmt.Sprintf("198.18.%d.%d:%d", g.between(0, 255), g.between(1, 254), port)
}

// known is a server the program contacted in the baseline.
func (g *graft) known() (string, bool) { return g.oneOf(g.m.endpoints[g.me.exe]) }

// friend is one it never contacted after it read the same folder.
func (g *graft) friend() (string, bool) {
	usual := g.m.usual[pair{g.me.exe, g.h.actor.Resource}]
	return g.oneOf(slices.DeleteFunc(slices.Clone(g.m.endpoints[g.me.exe]),
		func(ep string) bool { return slices.Contains(usual, ep) }))
}

// usual is one it contacted after it read the same folder.
func (g *graft) usual() (string, bool) {
	return g.oneOf(g.m.usual[pair{g.me.exe, g.h.actor.Resource}])
}

func (g *graft) oneOf(eps []string) (string, bool) {
	if len(eps) == 0 {
		return "", false
	}
	return pick(g, eps...), true
}

func (g *graft) domain() string {
	const letters = "abcdefghijklmnopqrstuvwxyz0123456789"
	b := make([]byte, g.between(6, 14))
	for i := range b {
		b[i] = letters[g.rng.IntN(len(letters))]
	}
	return string(b) + pick(g, ".com", ".net", ".io", ".top", ".xyz")
}

// secret is how many bytes the host read of protected files.
func (g *graft) secret() int64 {
	if g.h.bytes > 0 {
		return g.h.bytes
	}
	return 400
}

// packed is n bytes the way a stealer sends them: as they are, compressed, encrypted or as base64,
// alone or in a small JSON body.
func (g *graft) packed(n int64) int64 {
	out := float64(n) * pick(g, 1, 1, 1.02, 1.37, 1.37, 0.75, 0.95)
	return int64(out) + pick(g, 0, 0, g.between(40, 900))
}

// more are other files of the same folder: the ones this machine's programs read, else invented ones.
func (g *graft) more(n int) []secretFile {
	return g.filesOf(g.h.actor.Resource, path.Dir(g.h.actor.Path), n)
}

func (g *graft) filesOf(resource, dir string, n int) []secretFile {
	known := slices.Clone(g.m.files[resource])
	g.rng.Shuffle(len(known), func(i, j int) { known[i], known[j] = known[j], known[i] })
	known = known[:min(n, len(known))]
	for len(known) < n {
		known = append(known, secretFile{g.newKey(), fmt.Sprintf("%s/%d", dir, len(known)), resource, g.between(100, 6000)})
	}
	return known
}

// elsewhere are other protected folders, each with a few files: the machine's, else invented ones.
func (g *graft) elsewhere(n int) [][]secretFile {
	var out [][]secretFile
	names := slices.DeleteFunc(slices.Clone(g.m.resources), func(r string) bool { return r == g.h.actor.Resource })
	g.rng.Shuffle(len(names), func(i, j int) { names[i], names[j] = names[j], names[i] })
	for _, r := range append(names, "/home/user/.aws", "/home/user/.gnupg", "/home/user/.config/gh", "/home/user/.kube") {
		if len(out) == n {
			break
		}
		out = append(out, g.filesOf(r, r, int(g.between(1, 3))))
	}
	return out
}
