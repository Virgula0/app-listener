package collector

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	logtest "github.com/sirupsen/logrus/hooks/test"

	"github.com/Virgula0/app-listener/internal/forensics"
	"github.com/Virgula0/app-listener/internal/forensics/doc"
	"github.com/Virgula0/app-listener/internal/forensics/store"
	"github.com/Virgula0/app-listener/internal/guard"
	ebpf "github.com/Virgula0/app-listener/internal/infrastructure"
	"github.com/Virgula0/app-listener/internal/usecase"
)

type tapGuard struct {
	mu sync.Mutex
	fn func(guard.GuardEvent)
}

func (g *tapGuard) SetEventTap(fn func(guard.GuardEvent)) {
	g.mu.Lock()
	g.fn = fn
	g.mu.Unlock()
}

func (g *tapGuard) tap() func(guard.GuardEvent) {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.fn
}

type fakeFiles struct {
	files    chan ebpf.FileEvent
	lineage  chan ebpf.LineageEvent
	stopped  chan struct{}
	degraded []string
	drops    atomic.Uint64
	lineDrop atomic.Uint64
	mu       sync.Mutex
	tainted  []uint32
}

func (f *fakeFiles) Files() <-chan ebpf.FileEvent      { return f.files }
func (f *fakeFiles) Lineage() <-chan ebpf.LineageEvent { return f.lineage }
func (f *fakeFiles) Stop()                             { close(f.stopped) }
func (f *fakeFiles) Reader() ReaderStats               { return ReaderStats{} }
func (f *fakeFiles) Taint(pid uint32) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.tainted = append(f.tainted, pid)
}
func (f *fakeFiles) Degraded() []string              { return f.degraded }
func (f *fakeFiles) Drops() (events, lineage uint64) { return f.drops.Load(), f.lineDrop.Load() }

type fakeNet struct {
	events   chan ebpf.NetEvent
	degraded []string
	mu       sync.Mutex
	keys     []forensics.InodeKey
}

func (n *fakeNet) Events() <-chan ebpf.NetEvent { return n.events }
func (n *fakeNet) Stop()                        {}
func (n *fakeNet) Degraded() []string           { return n.degraded }
func (n *fakeNet) Drops() uint64                { return 3 }

func (n *fakeNet) Watch(exe forensics.InodeKey) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.keys = append(n.keys, exe)
	return nil
}

func (n *fakeNet) watched() []forensics.InodeKey {
	n.mu.Lock()
	defer n.mu.Unlock()
	return slices.Clone(n.keys)
}

type fakeEngines struct {
	monErr, netErr error
	files          *fakeFiles
	netDegraded    []string

	mu       sync.Mutex
	networks int
	net      *fakeNet
}

func (e *fakeEngines) Monitor([]string) (FileSource, error) {
	if e.monErr != nil {
		return nil, e.monErr
	}
	return e.files, nil
}

func (e *fakeEngines) Network() (NetSource, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.networks++
	if e.netErr != nil {
		return nil, e.netErr
	}
	e.net = &fakeNet{events: make(chan ebpf.NetEvent, 8), degraded: e.netDegraded}
	return e.net, nil
}

func newTestCollector(t *testing.T, eng *fakeEngines, analyze AnalyzeFunc) (*Collector, *store.DB, *tapGuard) {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "f", "forensics.db"), bytes.NewReader(bytes.Repeat([]byte{1}, 32)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	taps := usecase.NewEventTaps()
	g := &tapGuard{}
	taps.SetGuards("test", []usecase.TapTarget{{Resource: "/res", Guard: g}})
	c := New(&Config{Store: st, Taps: taps, Engines: eng, BootID: "b", Resources: func() []string { return []string{"/res"} },
		Analyze: analyze, FileKey: func(string) (forensics.InodeKey, bool) { return forensics.InodeKey{Dev: 1, Ino: 5}, false }})
	t.Cleanup(c.Close)
	return c, st, g
}

// A probe that won't attach degrades the segment; the guard tap keeps collecting.
func TestCollector_EngineFailureDegradesSegment(t *testing.T) {
	eng := &fakeEngines{monErr: errors.New("kprobe refused")}
	c, st, g := newTestCollector(t, eng, nil)
	ctx := context.Background()
	if _, _, err := c.Start(ctx, store.DatasetConfig{Name: "x"}); err != nil {
		t.Fatal(err)
	}
	if g.tap() == nil {
		t.Fatal("collection installed no guard tap")
	}
	g.tap()(guard.GuardEvent{FileEvent: ebpf.FileEvent{PID: 9, Type: ebpf.EventOpen, Path: "/res/k"}, Blocked: true})
	seg, err := c.Stop(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(seg.Degraded, ProbeMonitor) || seg.Rows != 1 {
		t.Fatalf("segment %+v: want degraded %q and the guard's row", seg, ProbeMonitor)
	}
	if g.tap() != nil {
		t.Fatal("stop left the guard tap installed")
	}
	if _, err := st.Datasets(ctx); err != nil {
		t.Fatal(err)
	}
}

// Monitor and lineage records are stored, the collector's own pid is not, and a segment a crash
// left open is sealed as interrupted before the next start.
func TestCollector_StoresMonitorAndSealsInterrupted(t *testing.T) {
	files := &fakeFiles{files: make(chan ebpf.FileEvent, 4), lineage: make(chan ebpf.LineageEvent, 4),
		stopped: make(chan struct{})}
	eng := &fakeEngines{files: files, netErr: errors.New("no netmon")}
	c, st, _ := newTestCollector(t, eng, nil)
	ctx := context.Background()

	crashed, err := st.CreateDataset(ctx, store.DatasetConfig{Name: "crashed"})
	if err != nil {
		t.Fatal(err)
	}
	left, err := st.OpenSegment(ctx, crashed.ID, store.PhaseBaseline)
	if err != nil {
		t.Fatal(err)
	}

	if _, _, err := c.Start(ctx, store.DatasetConfig{Name: "x"}); err != nil {
		t.Fatalf("start over a crash-left segment: %v", err)
	}
	segs, err := st.Segments(ctx, crashed.ID)
	if err != nil || len(segs) != 1 || segs[0].ID != left.ID || !segs[0].Sealed ||
		!slices.Contains(segs[0].Degraded, probeInterrupted) {
		t.Fatalf("crash-left segment: %+v, %v", segs, err)
	}

	files.files <- ebpf.FileEvent{PID: 10, Type: ebpf.EventRead, Path: "/res/k", Bytes: 64}
	files.files <- ebpf.FileEvent{PID: uint32(os.Getpid()), Type: ebpf.EventRead, Path: "/res/k"} //nolint:gosec // a pid
	files.lineage <- ebpf.LineageEvent{Type: ebpf.LineageExec, PID: 10, StartTime: 3}
	time.Sleep(50 * time.Millisecond)
	seg, err := c.Stop(ctx)
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-files.stopped:
	default:
		t.Fatal("stop left the monitor running")
	}
	if seg.Rows != 2 {
		t.Fatalf("rows = %d, want the read and the exec (own pid dropped)", seg.Rows)
	}
}

// The tap's overflow lands in Segment.Drops, never silently.
func TestCollector_TapOverflowCountsDrops(t *testing.T) {
	c, st, g := newTestCollector(t, &fakeEngines{monErr: errors.New("x"), netErr: errors.New("x")}, nil)
	ctx := context.Background()
	if _, _, err := c.Start(ctx, store.DatasetConfig{Name: "x"}); err != nil {
		t.Fatal(err)
	}
	// More events than the tap buffer and the queue hold, fired faster than sqlite stores them.
	const n = tapBuffer + queueSize + 5000
	tap := g.tap()
	for i := range n {
		tap(guard.GuardEvent{FileEvent: ebpf.FileEvent{PID: uint32(i%1000 + 100), Type: ebpf.EventStat, Path: "/res/k"}}) //nolint:gosec // small
	}
	seg, err := c.Stop(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if got := eventsIn(t, st, &seg) + seg.Drops; got != n {
		t.Fatalf("%d events stored + %d dropped != %d: some were lost uncounted", got-seg.Drops, seg.Drops, n)
	}
}

// eventsIn counts the events seg's rows stand for (a coalesced row is Count of them).
func eventsIn(t *testing.T, st *store.DB, seg *store.Segment) int64 {
	t.Helper()
	recs, err := st.Records(context.Background(), store.Query{Dataset: seg.Dataset, AfterID: seg.FirstID - 1})
	if err != nil {
		t.Fatal(err)
	}
	var n int64
	for i := range recs {
		if recs[i].ID <= seg.LastID {
			n += int64(max(recs[i].Count, 1))
		}
	}
	return n
}

// Analysis runs at stop over the segment's window; each finding is reported once.
func TestCollector_AnalyzesAtStopAndReportsOnce(t *testing.T) {
	var calls int
	var window [2]int64
	analyze := func(_ context.Context, _ store.Store, _ string, from, to int64) ([]*doc.Finding, error) {
		calls++
		window = [2]int64{from, to}
		return []*doc.Finding{{ID: 7}, {ID: 7}}, nil
	}
	c, _, _ := newTestCollector(t, &fakeEngines{monErr: errors.New("x")}, analyze)
	var reported []int64
	c.cfg.OnFinding = func(f *doc.Finding) { reported = append(reported, f.ID) }
	ctx := context.Background()
	_, seg, err := c.Start(ctx, store.DatasetConfig{Name: "x"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Stop(ctx); err != nil {
		t.Fatal(err)
	}
	if calls != 1 || window[0] != seg.Start.UnixNano() || window[1] < window[0] {
		t.Fatalf("analyze calls %d window %v (segment start %d)", calls, window, seg.Start.UnixNano())
	}
	if !slices.Equal(reported, []int64{7}) {
		t.Fatalf("reported %v, want finding 7 once", reported)
	}
}

// A process that touched a resource gets its exe watched by the network probes at once, by the
// kernel's key alone (a memfd or unlinked exe has no path to name it), and so does what its child
// execs afterwards (a stealer's curl). One attach for the whole segment: no restart window.
func TestNetWatch_TouchAndTaintedExecByKernelKey(t *testing.T) {
	eng := &fakeEngines{monErr: errors.New("x")}
	c, _, _ := newTestCollector(t, eng, nil)
	ctx := context.Background()
	if _, _, err := c.Start(ctx, store.DatasetConfig{Name: "x"}); err != nil {
		t.Fatal(err)
	}
	r := c.active
	memfd := forensics.InodeKey{Dev: 1, Ino: 4242} // no path names it; pid 999990 is not in /proc
	child := forensics.InodeKey{Dev: 2049, Ino: 31}
	tagged := forensics.InodeKey{Dev: 2049 | 5<<32, Ino: 32} // a multicall applet's key
	r.net.touch(999990, memfd)
	if got := eng.net.watched(); !slices.Equal(got, []forensics.InodeKey{memfd}) {
		t.Fatalf("after the touch the probes watch %v, want %v right away", got, memfd)
	}
	r.net.touch(999990, memfd)
	r.net.lineage(&ebpf.LineageEvent{Type: ebpf.LineageFork, PID: 999991, PPID: 999990})
	r.net.lineage(&ebpf.LineageEvent{Type: ebpf.LineageExec, PID: 999991, ExeDev: child.Dev, ExeIno: child.Ino})
	r.net.lineage(&ebpf.LineageEvent{Type: ebpf.LineageExec, PID: 999992, ExeDev: 2049, ExeIno: 99})
	r.net.touch(999993, tagged)
	want := []forensics.InodeKey{memfd, child, {Dev: 2049, Ino: 32}}
	if got := eng.net.watched(); !slices.Equal(got, want) {
		t.Fatalf("watched %v, want %v (each once, the untainted exec not, the applet by its file)", got, want)
	}
	seg, err := c.Stop(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if eng.networks != 1 || len(seg.Degraded) != 1 || seg.Degraded[0] != ProbeMonitor {
		t.Fatalf("network attaches %d, degraded %v: want one attach and only the monitor degraded",
			eng.networks, seg.Degraded)
	}
}

// What the probes can't watch degrades the segment instead of going unseen: a touching process
// without an exe key, and an exe past the table's size.
func TestNetWatch_UnwatchableDegrades(t *testing.T) {
	eng := &fakeEngines{monErr: errors.New("x")}
	c, _, _ := newTestCollector(t, eng, nil)
	ctx := context.Background()
	if _, _, err := c.Start(ctx, store.DatasetConfig{Name: "x"}); err != nil {
		t.Fatal(err)
	}
	r := c.active
	r.net.touch(10, forensics.InodeKey{})
	for i := range NetWatchCapacity + 2 {
		r.net.touch(11, forensics.InodeKey{Dev: 2049, Ino: uint64(100 + i)}) //nolint:gosec // small
	}
	seg, err := c.Stop(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{ProbeNetworkUnnamed, ProbeNetworkFull} {
		if !slices.Contains(seg.Degraded, p) {
			t.Fatalf("degraded %v, want %q", seg.Degraded, p)
		}
	}
	if n := len(eng.net.watched()); n != NetWatchCapacity {
		t.Fatalf("watched %d exes, want the table's %d", n, NetWatchCapacity)
	}
}

// The netmon object's own table holds 64: a busy desktop passed that within 20 minutes, leaving
// every later exe's connects unrecorded.
func TestNetWatch_CapacityFollowsMap(t *testing.T) {
	eng := &fakeEngines{monErr: errors.New("x")}
	c, _, _ := newTestCollector(t, eng, nil)
	ctx := context.Background()
	if _, _, err := c.Start(ctx, store.DatasetConfig{Name: "x"}); err != nil {
		t.Fatal(err)
	}
	for i := range 65 {
		c.active.net.touch(11, forensics.InodeKey{Dev: 2049, Ino: uint64(100 + i)}) //nolint:gosec // small
	}
	seg, err := c.Stop(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if slices.Contains(seg.Degraded, ProbeNetworkFull) || len(eng.net.watched()) != 65 {
		t.Fatalf("65 exes: degraded %v, watched %d; want all watched", seg.Degraded, len(eng.net.watched()))
	}
}

// Probes that attached only in part (1 of 11 network tracepoints, a monitor kprobe, a read probe
// without its byte-count twin) degrade the segment by name: it never seals "degraded: none".
func TestCollector_PartialNetAttachDegrades(t *testing.T) {
	files := &fakeFiles{files: make(chan ebpf.FileEvent), lineage: make(chan ebpf.LineageEvent),
		stopped: make(chan struct{}), degraded: []string{"vfs_open", "vfs_read: no byte counts"}}
	missing := []string{"sys_enter_connect", "sys_enter_bind", "sys_enter_listen", "sys_enter_accept",
		"sys_enter_accept4", "sys_enter_sendto", "sys_enter_recvfrom", "sys_enter_sendmsg",
		"sys_enter_recvmsg", "sys_enter_close"}
	eng := &fakeEngines{files: files, netDegraded: missing}
	c, _, _ := newTestCollector(t, eng, nil)
	ctx := context.Background()
	if _, _, err := c.Start(ctx, store.DatasetConfig{Name: "x"}); err != nil {
		t.Fatal(err)
	}
	seg, err := c.Stop(ctx)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{ProbeMonitor + ": vfs_open", ProbeMonitor + ": vfs_read: no byte counts"}
	for _, p := range missing {
		want = append(want, ProbeNetwork+": "+p)
	}
	for _, p := range want {
		if !slices.Contains(seg.Degraded, p) {
			t.Fatalf("degraded %v: missing %q", seg.Degraded, p)
		}
	}
	if slices.Contains(seg.Degraded, ProbeMonitor) || slices.Contains(seg.Degraded, ProbeNetwork) {
		t.Fatalf("degraded %v: the engines attached, only some of their probes are missing", seg.Degraded)
	}
}

// The probes' ring-buffer losses land in Segment.Drops: each count once, however often it is read.
// The seal logs them by source.
func TestCollector_KernelDropsNoted(t *testing.T) {
	files := &fakeFiles{files: make(chan ebpf.FileEvent), lineage: make(chan ebpf.LineageEvent),
		stopped: make(chan struct{})}
	files.drops.Store(35)
	files.lineDrop.Store(5)
	hook := logtest.NewGlobal()
	defer hook.Reset()
	c, _, _ := newTestCollector(t, &fakeEngines{files: files}, nil)
	ctx := context.Background()
	if _, _, err := c.Start(ctx, store.DatasetConfig{Name: "x"}); err != nil {
		t.Fatal(err)
	}
	time.Sleep(3 * flushEvery)
	files.drops.Add(2)
	seg, err := c.Stop(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if seg.Drops != 45 {
		t.Fatalf("drops %d, want 42 from the monitor + 3 from the network probes", seg.Drops)
	}
	want := fmt.Sprintf("forensics: segment %d: dropped before storage: 37 file monitor ring buffer, "+
		"5 lineage ring buffer, 3 network ring buffer", seg.ID)
	for _, e := range hook.AllEntries() {
		if e.Message == want {
			return
		}
	}
	t.Fatalf("no %q in the log: %v", want, hook.AllEntries())
}

// A process-gate denial carries no exe: the process's exec, seen by the lineage probes, names it.
func TestNetWatch_GateWithoutExeUsesLineage(t *testing.T) {
	eng := &fakeEngines{monErr: errors.New("x")}
	c, _, _ := newTestCollector(t, eng, nil)
	ctx := context.Background()
	if _, _, err := c.Start(ctx, store.DatasetConfig{Name: "x"}); err != nil {
		t.Fatal(err)
	}
	r := c.active
	ps := forensics.InodeKey{Dev: 2049, Ino: 77}
	r.net.lineage(&ebpf.LineageEvent{Type: ebpf.LineageExec, PID: 10, ExeDev: ps.Dev, ExeIno: ps.Ino})
	r.net.touch(10, forensics.InodeKey{})
	seg, err := c.Stop(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if got := eng.net.watched(); !slices.Equal(got, []forensics.InodeKey{ps}) || slices.Contains(seg.Degraded, ProbeNetworkUnnamed) {
		t.Fatalf("watched %v, degraded %v: want the exec's exe watched, no unnamed degrade", got, seg.Degraded)
	}
}

// A guard touch taints the process in the file monitor too, so its writes outside resources are
// recorded (the monitor never saw the access when only the guard reported it).
func TestNetWatch_TouchTaintsFileMonitor(t *testing.T) {
	files := &fakeFiles{files: make(chan ebpf.FileEvent), lineage: make(chan ebpf.LineageEvent),
		stopped: make(chan struct{})}
	c, _, _ := newTestCollector(t, &fakeEngines{files: files}, nil)
	ctx := context.Background()
	if _, _, err := c.Start(ctx, store.DatasetConfig{Name: "x"}); err != nil {
		t.Fatal(err)
	}
	c.active.net.touch(999990, forensics.InodeKey{Dev: 1, Ino: 4242})
	if _, err := c.Stop(ctx); err != nil {
		t.Fatal(err)
	}
	files.mu.Lock()
	defer files.mu.Unlock()
	if !slices.Equal(files.tainted, []uint32{999990}) {
		t.Fatalf("tainted %v, want the touching pid", files.tainted)
	}
}
