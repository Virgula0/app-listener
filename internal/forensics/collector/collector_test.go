package collector

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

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
	files   chan ebpf.FileEvent
	lineage chan ebpf.LineageEvent
	stopped chan struct{}
}

func (f *fakeFiles) Files() <-chan ebpf.FileEvent      { return f.files }
func (f *fakeFiles) Lineage() <-chan ebpf.LineageEvent { return f.lineage }
func (f *fakeFiles) Stop()                             { close(f.stopped) }

type fakeNet struct{ events chan ebpf.NetEvent }

func (n *fakeNet) Events() <-chan ebpf.NetEvent { return n.events }
func (n *fakeNet) Stop()                        {}

type fakeEngines struct {
	monErr, netErr error
	files          *fakeFiles

	mu      sync.Mutex
	netSets [][]string
}

func (e *fakeEngines) Monitor([]string) (FileSource, error) {
	if e.monErr != nil {
		return nil, e.monErr
	}
	return e.files, nil
}

func (e *fakeEngines) Network(exes []string) (NetSource, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.netSets = append(e.netSets, slices.Clone(exes))
	if e.netErr != nil {
		return nil, e.netErr
	}
	return &fakeNet{events: make(chan ebpf.NetEvent, 8)}, nil
}

func (e *fakeEngines) sets() [][]string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return slices.Clone(e.netSets)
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
	left, err := st.OpenSegment(ctx, crashed.ID)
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
	c, _, g := newTestCollector(t, &fakeEngines{monErr: errors.New("x"), netErr: errors.New("x")}, nil)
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
	if seg.Rows+seg.Drops != n {
		t.Fatalf("rows %d + drops %d != %d events: some were lost uncounted", seg.Rows, seg.Drops, n)
	}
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

// A process that touched a resource gets its exe watched by the network probes, and so does
// what its child execs afterwards (a stealer's curl).
func TestNetWatch_TouchAndTaintedExec(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	selfDev, selfIno, err := ebpf.StatInode("/proc/self/exe")
	if err != nil {
		t.Fatal(err)
	}
	shDev, shIno, err := ebpf.StatInode("/bin/sh")
	if err != nil {
		t.Skip("no /bin/sh")
	}
	sh, err := filepath.EvalSymlinks("/bin/sh")
	if err != nil {
		t.Fatal(err)
	}
	eng := &fakeEngines{monErr: errors.New("x")}
	c, _, _ := newTestCollector(t, eng, nil)
	if _, _, err := c.Start(context.Background(), store.DatasetConfig{Name: "x"}); err != nil {
		t.Fatal(err)
	}
	r := c.active
	pid := uint32(os.Getpid()) //nolint:gosec // a pid
	r.net.touch(pid, forensics.InodeKey{Dev: selfDev, Ino: selfIno})
	r.net.lineage(&ebpf.LineageEvent{Type: ebpf.LineageFork, PID: 999999, PPID: pid})
	r.net.lineage(&ebpf.LineageEvent{Type: ebpf.LineageExec, PID: 999999, ExeDev: shDev, ExeIno: shIno, ExecName: sh})
	r.net.lineage(&ebpf.LineageEvent{Type: ebpf.LineageExec, PID: 999998, ExeDev: shDev, ExeIno: shIno + 1, ExecName: sh})

	deadline := time.Now().Add(2 * time.Second)
	for len(eng.sets()) == 0 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	sets := eng.sets()
	if len(sets) != 1 {
		t.Fatalf("network probe restarts: %v, want one coalesced", sets)
	}
	selfPath, _ := filepath.EvalSymlinks(self)
	got := sets[0]
	if len(got) != 2 || !slices.Contains(got, sh) || (!slices.Contains(got, self) && !slices.Contains(got, selfPath)) {
		t.Fatalf("watched %v, want this test binary and %s only", got, sh)
	}
}
