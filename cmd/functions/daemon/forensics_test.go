package daemon

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Virgula0/app-listener/internal/forensics"
	"github.com/Virgula0/app-listener/internal/forensics/collector"
	"github.com/Virgula0/app-listener/internal/forensics/store"
	"github.com/Virgula0/app-listener/internal/forensics/wire"
	"github.com/Virgula0/app-listener/internal/guard"
	ebpf "github.com/Virgula0/app-listener/internal/infrastructure"
	"github.com/Virgula0/app-listener/internal/usecase"
)

type countingHandler struct{ calls atomic.Int32 }

func (h *countingHandler) Handle(_ context.Context, req *wire.Request) (*wire.Response, error) {
	h.calls.Add(1)
	return &wire.Response{Notes: []string{"op " + req.Op}}, nil
}

func forensicsCS(h wire.Handler) *controlServer {
	return &controlServer{
		uc: &fakeDaemon{},
		verify: func(pw string) error {
			return map[bool]error{true: nil, false: errors.New("wrong password")}[pw == "right"]
		},
		forensicsFn: func() (wire.Handler, error) { return h, nil },
	}
}

// serveAuthed runs the post-peer-check control flow on a pipe.
func serveAuthed(t *testing.T, cs *controlServer) (net.Conn, *bufio.Reader) {
	t.Helper()
	server, client := net.Pipe()
	t.Cleanup(func() { client.Close() })
	go func() {
		defer server.Close()
		cs.serve(server)
	}()
	return client, bufio.NewReader(client)
}

func send(t *testing.T, c net.Conn, s string) {
	t.Helper()
	_ = c.SetWriteDeadline(time.Now().Add(2 * time.Second))
	if _, err := c.Write([]byte(s)); err != nil {
		t.Fatal(err)
	}
}

// Nothing answers a FORENSICS frame before AUTH succeeded: not in place of AUTH, not after a wrong
// password. The authenticated case proves the frame itself was well formed.
func TestControl_ForensicsRefusedBeforeAuth(t *testing.T) {
	var frame bytes.Buffer
	if err := wire.WriteRequest(&frame, &wire.Request{Op: wire.OpDatasetLs}); err != nil {
		t.Fatal(err)
	}

	h := &countingHandler{}
	c, r := serveAuthed(t, forensicsCS(h))
	send(t, c, frame.String())
	line, _ := r.ReadString('\n')
	if !strings.HasPrefix(line, "ERR") {
		t.Fatalf("a FORENSICS frame in place of AUTH got %q", line)
	}

	c, r = serveAuthed(t, forensicsCS(h))
	send(t, c, "AUTH\nwrong\n")
	if line, _ = r.ReadString('\n'); !strings.HasPrefix(line, "ERR") {
		t.Fatalf("wrong password got %q", line)
	}
	_ = c.SetWriteDeadline(time.Now().Add(time.Second))
	_, _ = c.Write(frame.Bytes())
	_ = c.SetReadDeadline(time.Now().Add(time.Second))
	if rest, _ := r.ReadString('\n'); rest != "" {
		t.Fatalf("a refused connection answered a FORENSICS frame: %q", rest)
	}
	if n := h.calls.Load(); n != 0 {
		t.Fatalf("the forensics handler ran %d time(s) before AUTH", n)
	}

	c, r = serveAuthed(t, forensicsCS(h))
	send(t, c, "AUTH\nright\n")
	if line, _ = r.ReadString('\n'); !strings.HasPrefix(line, "OK") {
		t.Fatalf("right password got %q", line)
	}
	send(t, c, frame.String())
	resp, err := wire.ReadResponse(r)
	if err != nil || len(resp.Notes) != 1 || resp.Notes[0] != "op dataset_ls" {
		t.Fatalf("authenticated dataset_ls: %+v, %v", resp, err)
	}
	send(t, c, "END\n")
	if n := h.calls.Load(); n != 1 {
		t.Fatalf("handler ran %d time(s), want 1", n)
	}
}

type fakeTapGuard struct {
	mu sync.Mutex
	fn func(guard.GuardEvent)
}

func (g *fakeTapGuard) SetEventTap(fn func(guard.GuardEvent)) {
	g.mu.Lock()
	g.fn = fn
	g.mu.Unlock()
}

func (g *fakeTapGuard) fire(t *testing.T, ev guard.GuardEvent) {
	t.Helper()
	g.mu.Lock()
	fn := g.fn
	g.mu.Unlock()
	if fn == nil {
		t.Fatal("no tap installed while a dataset collects")
	}
	fn(ev)
}

type noEngines struct{}

func (noEngines) Monitor([]string) (collector.FileSource, error) {
	return nil, errors.New("no monitor in unit tests")
}
func (noEngines) Network() (collector.NetSource, error) {
	return nil, errors.New("no netmon in unit tests")
}

func testStore(t *testing.T) *store.DB {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "f", "forensics.db"), bytes.NewReader(bytes.Repeat([]byte{7}, 32)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	return st
}

type frameClient struct {
	t *testing.T
	c net.Conn
	r *bufio.Reader
}

func (fc *frameClient) do(req *wire.Request) *wire.Response {
	fc.t.Helper()
	_ = fc.c.SetDeadline(time.Now().Add(10 * time.Second))
	if err := wire.WriteRequest(fc.c, req); err != nil {
		fc.t.Fatal(err)
	}
	resp, err := wire.ReadResponse(fc.r)
	if err != nil {
		fc.t.Fatalf("%s: %v", req.Op, err)
	}
	return resp
}

// start, stop, resume, stop over the socket: the second stop seals a new segment and leaves the
// first one's rows, hash and MAC exactly as sealed; the chain verifies.
func TestDataset_ResumeAppendsNeverRewrites(t *testing.T) {
	st := testStore(t)
	taps := usecase.NewEventTaps()
	g := &fakeTapGuard{}
	taps.SetGuards("test", []usecase.TapTarget{{Resource: "/res", Guard: g}})
	coll := collector.New(&collector.Config{Store: st, Taps: taps, Engines: noEngines{}, BootID: "b",
		Resources: func() []string { return []string{"/res"} }})
	defer coll.Close()
	cs := &controlServer{uc: &fakeDaemon{}, verify: func(string) error { return nil },
		forensicsFn: func() (wire.Handler, error) { return newForensicsRouter(st.ResolveDataset, coll, nil, nil), nil }}

	c, r := serveAuthed(t, cs)
	send(t, c, "AUTH\nx\n")
	if line, _ := r.ReadString('\n'); line != "OK 0\n" {
		t.Fatalf("AUTH: %q", line)
	}
	fc := &frameClient{t: t, c: c, r: r}

	started := fc.do(&wire.Request{Op: wire.OpDatasetStart, Name: "first"})
	if started.Dataset == nil || started.Segment == nil {
		t.Fatalf("start: %+v", started)
	}
	ds := started.Dataset.ID
	for i := range 3 {
		g.fire(t, guard.GuardEvent{FileEvent: ebpf.FileEvent{PID: uint32(100 + i), Type: ebpf.EventRead, //nolint:gosec // small test counter
			Path: "/res/key", Timestamp: time.Now().UnixNano()}, Exe: guard.GuardInodeKey{Dev: 1, Ino: 2}})
	}
	first := fc.do(&wire.Request{Op: wire.OpDatasetStop}).Segment
	if first == nil || !first.Sealed || first.Rows != 3 || first.Hash == "" || first.MAC == "" {
		t.Fatalf("first stop: %+v", first)
	}

	resumed := fc.do(&wire.Request{Op: wire.OpDatasetResume, Dataset: ds})
	if resumed.Segment == nil || resumed.Segment.ID == first.ID {
		t.Fatalf("resume reopened %+v, want a new segment", resumed.Segment)
	}
	g.fire(t, guard.GuardEvent{FileEvent: ebpf.FileEvent{PID: 200, Type: ebpf.EventOpen, Path: "/res/key",
		Timestamp: time.Now().UnixNano()}, Blocked: true})
	second := fc.do(&wire.Request{Op: wire.OpDatasetStop}).Segment
	if second == nil || !second.Sealed || second.Rows != 1 {
		t.Fatalf("second stop: %+v", second)
	}

	segs, err := st.Segments(context.Background(), ds)
	if err != nil || len(segs) != 2 {
		t.Fatalf("segments: %+v, %v", segs, err)
	}
	if segs[0].ID != first.ID || segs[0].Hash != first.Hash || segs[0].MAC != first.MAC || segs[0].Rows != first.Rows {
		t.Fatalf("the first segment changed: was %+v, now %+v", first, segs[0])
	}
	if err := st.Verify(context.Background(), ds); err != nil {
		t.Fatalf("verify: %v", err)
	}
	ls := fc.do(&wire.Request{Op: wire.OpDatasetLs})
	if len(ls.Datasets) != 1 || ls.Datasets[0].Segments != 2 || ls.Datasets[0].Rows != 4 || ls.Datasets[0].Open != 0 {
		t.Fatalf("ls: %+v", ls.Datasets)
	}
	send(t, c, "END\n")
}

func TestForensicsRouter_PingAnswersEmpty(t *testing.T) {
	// Neither handler is reached: a ping only refreshes the frame deadline.
	resp, err := newForensicsRouter(nil, nil, nil, nil).Handle(context.Background(), &wire.Request{Op: wire.OpPing})
	if err != nil || resp == nil || !reflect.DeepEqual(*resp, wire.Response{}) {
		t.Fatalf("ping: %+v, %v", resp, err)
	}
}

// The baseline verbs reach the collector over the socket and switch the phase in place.
func TestForensicsRouter_BaselineVerbsSwitchPhase(t *testing.T) {
	st := testStore(t)
	taps := usecase.NewEventTaps()
	taps.SetGuards("test", []usecase.TapTarget{{Resource: "/res", Guard: &fakeTapGuard{}}})
	coll := collector.New(&collector.Config{Store: st, Taps: taps, Engines: noEngines{}, BootID: "b",
		Resources: func() []string { return []string{"/res"} }})
	defer coll.Close()
	cs := &controlServer{uc: &fakeDaemon{}, verify: func(string) error { return nil },
		forensicsFn: func() (wire.Handler, error) { return newForensicsRouter(st.ResolveDataset, coll, nil, nil), nil }}
	c, r := serveAuthed(t, cs)
	send(t, c, "AUTH\nx\n")
	if line, _ := r.ReadString('\n'); line != "OK 0\n" {
		t.Fatalf("AUTH: %q", line)
	}
	fc := &frameClient{t: t, c: c, r: r}
	started := fc.do(&wire.Request{Op: wire.OpDatasetStart, Name: "phases"})
	ended := fc.do(&wire.Request{Op: wire.OpDatasetBaselineStop})
	if ended.Segment == nil || ended.Segment.Phase != store.PhaseDetection || ended.Segment.ID == started.Segment.ID ||
		ended.Dataset == nil || ended.Dataset.Phase != store.PhaseDetection || len(ended.Notes) == 0 {
		t.Fatalf("baseline stop: %+v", ended)
	}
	back := fc.do(&wire.Request{Op: wire.OpDatasetBaselineRestart})
	if back.Segment == nil || back.Segment.Phase != store.PhaseBaseline {
		t.Fatalf("baseline restart: %+v", back)
	}
	fc.do(&wire.Request{Op: wire.OpDatasetStop})
	send(t, c, "END\n")
}

type progressHandler struct{}

func (progressHandler) Handle(ctx context.Context, _ *wire.Request) (*wire.Response, error) {
	forensics.ReportProgress(ctx, "sealing segment 1", 1, 3)
	forensics.ReportProgress(ctx, "sealing segment 1", 2, 3) // inside progressInterval: dropped
	forensics.ReportProgress(ctx, "applying retention", 0, 0)
	return &wire.Response{Notes: []string{"sealed"}}, nil
}

// A request that asked for progress gets the handler's stages (throttled within one stage) before
// its answer; one that did not gets the answer alone.
func TestControl_ForensicsProgressFramesOnlyWhenAsked(t *testing.T) {
	c, r := serveAuthed(t, forensicsCS(progressHandler{}))
	send(t, c, "AUTH\nright\n")
	if line, _ := r.ReadString('\n'); !strings.HasPrefix(line, "OK") {
		t.Fatalf("right password got %q", line)
	}
	frame := func(progress bool) string {
		var b bytes.Buffer
		if err := wire.WriteRequest(&b, &wire.Request{Op: wire.OpDatasetStop, Progress: progress}); err != nil {
			t.Fatal(err)
		}
		return b.String()
	}
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	send(t, c, frame(true))
	var stages []string
	resp, err := wire.ReadResponseProgress(r, func(p forensics.Progress) { stages = append(stages, p.Stage) })
	if err != nil || len(resp.Notes) != 1 || !reflect.DeepEqual(stages, []string{"sealing segment 1", "applying retention"}) {
		t.Fatalf("with progress: %+v %q %v", resp, stages, err)
	}
	send(t, c, frame(false))
	if resp, err = wire.ReadResponse(r); err != nil || len(resp.Notes) != 1 {
		t.Fatalf("without progress: %+v %v", resp, err)
	}
	send(t, c, "END\n")
}

// forensicsService.resumeActive skips missing forensics.db, automatically resumes an active
// dataset across service restarts (both baseline and detection phases, and crash-left open
// segments), and stays idle once explicitly stopped.
func TestForensicsService_AutoResumesAcrossRestart(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "f", "forensics.db")
	key := bytes.Repeat([]byte{7}, 32)
	taps := usecase.NewEventTaps()
	taps.SetGuards("test", []usecase.TapTarget{{Resource: "/res", Guard: &fakeTapGuard{}}})
	// Swap package-level daemonTaps for this test cleanly.
	origTaps := daemonTaps
	daemonTaps = taps
	defer func() { daemonTaps = origTaps }()

	newSvc := func() *forensicsService {
		return &forensicsService{
			stopScoring: func() {},
			uc:          &fakeDaemon{},
			dbPath:      dbPath,
			guardDir:    func() error { return nil },
			openDB:      func() (*store.DB, error) { return store.Open(dbPath, bytes.NewReader(key)) },
			engines:     noEngines{},
		}
	}

	// Missing DB: resumeActive does not create it.
	svc0 := newSvc()
	svc0.resumeActive()
	if _, err := os.Stat(dbPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("resumeActive created %s when none existed (err=%v)", dbPath, err)
	}
	svc0.close()

	// Start in baseline, switch to detection, restart cleanly: auto-resumes in detection.
	svc1 := newSvc()
	h1, err := svc1.handler()
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	started, err := h1.Handle(ctx, &wire.Request{Op: wire.OpDatasetStart, Name: "persist"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h1.Handle(ctx, &wire.Request{Op: wire.OpDatasetBaselineStop}); err != nil {
		t.Fatal(err)
	}
	svc1.close()

	svc2 := newSvc()
	svc2.resumeActive()
	h2, err := svc2.handler()
	if err != nil {
		t.Fatal(err)
	}
	ls, err := h2.Handle(ctx, &wire.Request{Op: wire.OpDatasetLs})
	if err != nil {
		t.Fatal(err)
	}
	if ls.Active == nil || ls.Active.Dataset != started.Dataset.ID || ls.Active.State != wire.StateCollecting ||
		len(ls.Datasets) != 1 || ls.Datasets[0].Phase != store.PhaseDetection || ls.Datasets[0].Open == 0 {
		t.Fatalf("after restart in detection: active=%+v datasets=%+v", ls.Active, ls.Datasets)
	}

	// Explicit stop: next restart stays idle.
	if _, err := h2.Handle(ctx, &wire.Request{Op: wire.OpDatasetStop}); err != nil {
		t.Fatal(err)
	}
	svc2.close()

	svc3 := newSvc()
	svc3.resumeActive()
	h3, err := svc3.handler()
	if err != nil {
		t.Fatal(err)
	}
	ls3, err := h3.Handle(ctx, &wire.Request{Op: wire.OpDatasetLs})
	if err != nil || ls3.Active != nil || ls3.Datasets[0].Open != 0 {
		t.Fatalf("after explicit stop + restart: active=%+v datasets=%+v err=%v", ls3.Active, ls3.Datasets, err)
	}
	svc3.close()
}

// longHandler works until its request is canceled, reporting progress like a fit does.
type longHandler struct {
	ended chan error
	steps int // of 10 ms
}

func (h longHandler) Handle(ctx context.Context, _ *wire.Request) (*wire.Response, error) {
	for i := range h.steps {
		select {
		case <-ctx.Done():
			h.ended <- ctx.Err()
			return nil, ctx.Err()
		case <-time.After(10 * time.Millisecond):
			forensics.ReportProgress(ctx, fmt.Sprintf("stage %d", i), 0, 0)
		}
	}
	h.ended <- nil
	return &wire.Response{}, nil
}

// Ctrl-C on a training ends it; a dataset op must finish what it started without its client.
func TestControl_ClientGoneCancelsTraining(t *testing.T) {
	for op, want := range map[string]error{wire.OpModelTrain: context.Canceled, wire.OpModelReview: context.Canceled,
		wire.OpDatasetStop: nil} {
		t.Run(op, func(t *testing.T) {
			t.Parallel()
			h := longHandler{make(chan error, 1), 200}
			if want == nil {
				h.steps = 30 // runs to its end
			}
			c, r := serveAuthed(t, forensicsCS(h))
			send(t, c, "AUTH\nright\n")
			if line, _ := r.ReadString('\n'); !strings.HasPrefix(line, "OK") {
				t.Fatalf("AUTH: %q", line)
			}
			var b bytes.Buffer
			if err := wire.WriteRequest(&b, &wire.Request{Op: op, Progress: true}); err != nil {
				t.Fatal(err)
			}
			send(t, c, b.String())
			if line, _ := r.ReadString('\n'); !strings.HasPrefix(line, "PROGRESS") {
				t.Fatalf("no progress: %q", line)
			}
			_ = c.Close()
			select {
			case err := <-h.ended:
				if !errors.Is(err, want) {
					t.Errorf("ended with %v, want %v", err, want)
				}
			case <-time.After(10 * time.Second):
				t.Fatal("still running")
			}
		})
	}
}

func TestForensicsRouter_ModelOps(t *testing.T) {
	models := &countingHandler{}
	r := newForensicsRouter(nil, nil, nil, models)
	ops := []string{wire.OpModelTrain, wire.OpModelReview, wire.OpModelLs, wire.OpModelLoad, wire.OpModelUnload, wire.OpModelRm}
	for _, op := range ops {
		if _, err := r.Handle(context.Background(), &wire.Request{Op: op}); err != nil {
			t.Error(err)
		}
	}
	if int(models.calls.Load()) != len(ops) {
		t.Errorf("%d model ops reached the handler", models.calls.Load())
	}
}

type datasetEcho struct{ got []string }

func (h *datasetEcho) Handle(_ context.Context, req *wire.Request) (*wire.Response, error) {
	h.got = append(h.got, req.Op+" "+req.Dataset)
	return &wire.Response{}, nil
}

// Every op that takes a dataset takes its name, and an unknown one reaches no handler.
func TestForensicsRouter_DatasetByName(t *testing.T) {
	ctx := context.Background()
	st := testStore(t)
	ds, err := st.CreateDataset(ctx, store.DatasetConfig{Name: "laptop"})
	if err != nil {
		t.Fatal(err)
	}
	h := &datasetEcho{}
	r := newForensicsRouter(st.ResolveDataset, h, h, h)
	ops := []string{wire.OpDatasetResume, wire.OpDatasetRm, wire.OpDatasetStats, wire.OpReport, wire.OpFindingsLs,
		wire.OpPivot, wire.OpRecords}
	for _, op := range ops {
		for _, ref := range []string{"laptop", ds.ID} {
			h.got = nil
			if _, err := r.Handle(ctx, &wire.Request{Op: op, Dataset: ref}); err != nil || !slices.Equal(h.got, []string{op + " " + ds.ID}) {
				t.Errorf("%s %s: handler got %q, %v", op, ref, h.got, err)
			}
		}
		h.got = nil
		if _, err := r.Handle(ctx, &wire.Request{Op: op, Dataset: "nope"}); !errors.Is(err, store.ErrNotFound) || h.got != nil {
			t.Errorf("%s of an unknown dataset: handler got %q, %v", op, h.got, err)
		}
	}
	h.got = nil
	if _, err := r.Handle(ctx, &wire.Request{Op: wire.OpFindingsLs}); err != nil || !slices.Equal(h.got, []string{"findings_ls "}) {
		t.Errorf("no dataset filter: %q, %v", h.got, err)
	}
}
