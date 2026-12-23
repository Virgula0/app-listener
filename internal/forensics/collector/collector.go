package collector

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	log "github.com/sirupsen/logrus"

	"github.com/Virgula0/app-listener/internal/forensics"
	"github.com/Virgula0/app-listener/internal/forensics/doc"
	"github.com/Virgula0/app-listener/internal/forensics/store"
	"github.com/Virgula0/app-listener/internal/forensics/wire"
	ebpf "github.com/Virgula0/app-listener/internal/infrastructure"
	"github.com/Virgula0/app-listener/internal/logging"
	"github.com/Virgula0/app-listener/internal/usecase"
)

const (
	// queueSize bounds records waiting for the writer; a full queue drops and counts.
	queueSize  = 8192
	batchSize  = 256
	flushEvery = 250 * time.Millisecond
	// tapBuffer is the collector's guard-tap subscription buffer.
	tapBuffer = 4096
)

// Probe names recorded as degraded (store.Segment.Degraded).
const (
	ProbeMonitor = "monitor"
	ProbeNetwork = "network"
	// ProbeNetworkFull: an exe the network probes should watch did not fit their table.
	ProbeNetworkFull = "network: watch set full"
	// ProbeNetworkUnnamed: a process that touched a resource had no exe key to watch.
	ProbeNetworkUnnamed = "network: exe unnamed"
	probeInterrupted    = "interrupted: daemon stopped while collecting"
)

// FileSource is a running monitor: file events and lineage records until Stop.
type FileSource interface {
	Files() <-chan ebpf.FileEvent
	Lineage() <-chan ebpf.LineageEvent
	// Degraded names the probes that did not attach (or attached without their byte counts).
	Degraded() []string
	// Drops is how many file events and lineage records the kernel lost to a full ring buffer so
	// far (kept after Stop).
	Drops() (events, lineage uint64)
	// Taint: pid touched a resource (a guard event), so its writes outside them are recorded.
	Taint(pid uint32)
	// Reader is the event ring reader's work so far (see monitor.ReaderStats).
	Reader() ReaderStats
	// OwnPID is this process's pid as the probes report it; 0 until one of its events was skipped.
	OwnPID() uint32
	Stop()
}

// ReaderStats mirrors monitor.ReaderStats: records read off the file monitor's ring, those passed,
// the daemon's own (skipped in the kernel), and the reader's time processing and blocked on the
// collector.
type ReaderStats struct {
	Read, Own, Passed uint64
	Busy, Blocked     time.Duration
}

func (s ReaderStats) sub(o ReaderStats) ReaderStats {
	return ReaderStats{Read: s.Read - o.Read, Own: s.Own - o.Own, Passed: s.Passed - o.Passed,
		Busy: s.Busy - o.Busy, Blocked: s.Blocked - o.Blocked}
}

// NetSource is a running network monitor.
type NetSource interface {
	Events() <-chan ebpf.NetEvent
	// Watch adds exe (a kernel exe key, no multicall tag) to the running probes' table.
	Watch(exe forensics.InodeKey) error
	// Degraded names the probes that did not attach.
	Degraded() []string
	// Drops is how many events the kernel lost to a full ring buffer so far (kept after Stop).
	Drops() uint64
	Stop()
}

// Engines attach the probes a segment runs beside the guard tap. A failure degrades the segment;
// it never touches the guards.
type Engines interface {
	Monitor(targets []string) (FileSource, error)
	// Network attaches the network probes watching no exe yet (NetSource.Watch adds them).
	Network() (NetSource, error)
}

// AnalyzeFunc turns a dataset's records in [from, to] (wall ns) into saved findings (analyze.Run).
type AnalyzeFunc func(ctx context.Context, st store.Store, dataset string, from, to int64) ([]*doc.Finding, error)

// Ticker is a periodic analysis trigger (*pulse.Sub).
type Ticker interface {
	C() <-chan struct{}
	Ack()
}

// Config wires a Collector.
type Config struct {
	Store   store.Store
	Taps    *usecase.EventTaps
	Engines Engines
	BootID  string
	// Resources are the guarded paths, read at each segment start (monitor targets, ResourceOf).
	Resources func() []string
	// SelfPID's events are dropped: the daemon's own store writes would feed back forever. 0 (the
	// daemon): the monitor's OwnPID, else getpid() in the init pid namespace, else none.
	SelfPID int
	// Analyze runs every Tick and once at stop; nil disables analysis.
	Analyze AnalyzeFunc
	// Score runs after each Analyze and returns the loaded model's new findings; nil disables it.
	// start is when the collection started (wall ns); last: nothing more will be collected.
	Score func(ctx context.Context, dataset string, start int64, last bool) []*doc.Finding
	Tick  func() Ticker
	// OnFinding is told each finding analysis returns for the first time.
	OnFinding func(*doc.Finding)
	// FileKey overrides the stat-based inode lookup (tests).
	FileKey func(path string) (forensics.InodeKey, bool)
}

// Collector owns the one open segment: at most one dataset collects at a time (store-wide).
type Collector struct {
	cfg Config

	mu     sync.Mutex
	active *run
	closed bool

	// act is what ls reports; its own lock, since a stop holds mu for the whole seal.
	actMu sync.Mutex
	act   *wire.Activity

	logMu  sync.Mutex
	logged map[int64]bool
}

// New returns an idle collector.
func New(cfg *Config) *Collector {
	c := &Collector{cfg: *cfg, logged: map[int64]bool{}}
	if c.cfg.Resources == nil {
		c.cfg.Resources = func() []string { return nil }
	}
	return c
}

// dataset stats list sizes.
const (
	defaultStatsTop = 15
	maxStatsTop     = 200
)

var (
	errCollecting = errors.New("a dataset is already collecting: stop it first")
	errIdle       = errors.New("no dataset is collecting")
)

// Handle serves the dataset_* ops.
func (c *Collector) Handle(ctx context.Context, req *wire.Request) (*wire.Response, error) {
	switch req.Op {
	case wire.OpDatasetStart:
		ds, seg, err := c.Start(ctx, store.DatasetConfig{Name: req.Name, RetentionSec: req.RetentionSec,
			MaxSize: req.MaxSize, BaselineMaxSec: req.BaselineMaxSec})
		if err != nil {
			return nil, err
		}
		return &wire.Response{Dataset: &ds, Segment: &seg}, nil
	case wire.OpDatasetResume:
		ds, seg, notes, err := c.resume(ctx, req.Dataset)
		if err != nil {
			return nil, err
		}
		return &wire.Response{Dataset: &ds, Segment: &seg, Notes: notes}, nil
	case wire.OpDatasetBaselineStop, wire.OpDatasetBaselineRestart:
		phaseFn := c.BaselineStop
		if req.Op == wire.OpDatasetBaselineRestart {
			phaseFn = c.BaselineRestart
		}
		ds, seg, notes, err := phaseFn(ctx)
		if err != nil {
			return nil, err
		}
		return &wire.Response{Dataset: &ds, Segment: &seg, Notes: notes}, nil
	case wire.OpDatasetStop:
		seg, err := c.Stop(ctx)
		if err != nil {
			return nil, err
		}
		return &wire.Response{Segment: &seg}, nil
	case wire.OpDatasetLs:
		all, err := c.cfg.Store.Datasets(ctx)
		if err != nil {
			return nil, err
		}
		return &wire.Response{Datasets: all, Active: c.activity()}, nil
	case wire.OpDatasetRm:
		return &wire.Response{}, c.remove(ctx, req.Dataset)
	case wire.OpDatasetStats:
		return c.stats(ctx, req)
	}
	return nil, fmt.Errorf("unknown dataset op %q", req.Op)
}

func (c *Collector) stats(ctx context.Context, req *wire.Request) (*wire.Response, error) {
	top := req.Limit
	if top <= 0 || top > maxStatsTop {
		top = defaultStatsTop
	}
	v, err := c.cfg.Store.Volume(ctx, req.Dataset, top)
	if err != nil {
		return nil, err
	}
	return &wire.Response{Volume: &v}, nil
}

// Start creates a dataset and begins its first segment.
func (c *Collector) Start(ctx context.Context, cfg store.DatasetConfig) (store.Dataset, store.Segment, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	defer c.settleLocked()
	if err := c.readyLocked(ctx); err != nil {
		return store.Dataset{}, store.Segment{}, err
	}
	ds, err := c.cfg.Store.CreateDataset(ctx, cfg)
	if err != nil {
		return store.Dataset{}, store.Segment{}, err
	}
	return c.openLocked(ctx, ds.ID, store.PhaseBaseline)
}

// Resume appends a new segment to an existing dataset in the phase it was in; sealed segments are
// never reopened.
func (c *Collector) Resume(ctx context.Context, id string) (store.Dataset, store.Segment, error) {
	ds, seg, _, err := c.resume(ctx, id)
	return ds, seg, err
}

func (c *Collector) resume(ctx context.Context, id string) (store.Dataset, store.Segment, []string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	defer c.settleLocked()
	if err := c.readyLocked(ctx); err != nil {
		return store.Dataset{}, store.Segment{}, nil, err
	}
	return c.resumeLocked(ctx, id)
}

// ResumeActive resumes whichever dataset was collecting before the daemon exited (unless
// explicitly stopped with Stop), sealing any crash-left open segment first and preserving the
// dataset's phase (subject to the baseline cap). Returns ok=false when nothing was active.
func (c *Collector) ResumeActive(ctx context.Context) (store.Dataset, store.Segment, bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	defer c.settleLocked()
	if err := c.readyLocked(ctx); err != nil {
		return store.Dataset{}, store.Segment{}, false, err
	}
	id, err := c.cfg.Store.ActiveDataset(ctx)
	if err != nil || id == "" {
		return store.Dataset{}, store.Segment{}, false, err
	}
	ds, seg, notes, err := c.resumeLocked(ctx, id)
	if errors.Is(err, store.ErrNotFound) {
		_ = c.cfg.Store.SetActiveDataset(ctx, "")
		return store.Dataset{}, store.Segment{}, false, err
	}
	if err != nil {
		return store.Dataset{}, store.Segment{}, false, err
	}
	for _, n := range notes {
		log.Warnf("forensics: dataset %s: %s", ds.ID, n)
	}
	return ds, seg, true, nil
}

func (c *Collector) resumeLocked(ctx context.Context, id string) (store.Dataset, store.Segment, []string, error) {
	ds, err := c.cfg.Store.Dataset(ctx, id)
	if err != nil {
		return store.Dataset{}, store.Segment{}, nil, err
	}
	phase, notes := ds.Phase, []string(nil)
	if full, why := baselineFull(&ds); phase == store.PhaseBaseline && full {
		phase = store.PhaseDetection
		notes = append(notes, "the baseline "+why+": collecting in detection")
	}
	out, seg, err := c.openLocked(ctx, id, phase)
	return out, seg, notes, err
}

var errBaselineCapped = errors.New("the baseline reached its cap")

// baselineFull: the baseline reached its time cap, or half the dataset's size cap (baseline rows
// are never pruned, so they must leave room for detection's).
func baselineFull(ds *store.Dataset) (full bool, why string) {
	limit := ds.Config.BaselineMax()
	switch {
	case time.Duration(ds.BaselineSec)*time.Second >= limit:
		return true, "reached its cap (" + limit.String() + ")"
	case ds.Config.MaxSize > 0 && ds.BaselineSize >= ds.Config.MaxSize/2:
		return true, "filled half the dataset's size cap"
	}
	return false, ""
}

// BaselineStop ends the baseline while collection goes on: its segment is sealed and a detection
// segment opens, judged against it.
func (c *Collector) BaselineStop(ctx context.Context) (store.Dataset, store.Segment, []string, error) {
	return c.switchLocked(ctx, store.PhaseDetection)
}

// BaselineRestart goes back to the baseline from detection (findings that need a baseline stop
// until the next BaselineStop); refused once the baseline reached its cap.
func (c *Collector) BaselineRestart(ctx context.Context) (store.Dataset, store.Segment, []string, error) {
	return c.switchLocked(ctx, store.PhaseBaseline)
}

func (c *Collector) switchLocked(ctx context.Context, to store.Phase) (store.Dataset, store.Segment, []string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	r := c.active
	if r == nil {
		return store.Dataset{}, store.Segment{}, nil, errIdle
	}
	defer c.settleLocked()
	if store.Phase(r.phase.Load()) == to { //nolint:gosec // a Phase
		return store.Dataset{}, store.Segment{}, nil, fmt.Errorf("the dataset is already in its %s phase", to)
	}
	ds, err := c.cfg.Store.Dataset(ctx, r.ds)
	if err != nil {
		return store.Dataset{}, store.Segment{}, nil, err
	}
	var notes []string
	switch full, why := baselineFull(&ds); {
	case to == store.PhaseBaseline && full:
		return store.Dataset{}, store.Segment{}, nil, fmt.Errorf("%w: %s", errBaselineCapped, why)
	case to == store.PhaseDetection && time.Duration(ds.BaselineSec)*time.Second < forensics.BaselineWarnBelow:
		notes = append(notes, fmt.Sprintf("the baseline is %s, shorter than %s: programs it has not seen yet "+
			"will raise findings the first time they connect", time.Duration(ds.BaselineSec)*time.Second,
			forensics.BaselineWarnBelow))
	}
	res := r.switchPhase(c.track(ctx, r.ds, wire.StateSwitching), to)
	if res.err != nil {
		if res.sealed.ID != 0 {
			c.abortLocked(r)
		}
		return store.Dataset{}, store.Segment{}, nil, res.err
	}
	notes = append(notes, fmt.Sprintf("sealed %s segment %d: %d rows, %d dropped, hash %s", res.sealed.Phase,
		res.sealed.ID, res.sealed.Rows, res.sealed.Drops, res.sealed.Hash))
	out, err := c.cfg.Store.Dataset(ctx, r.ds)
	return out, res.opened, notes, err
}

// track marks ds as in state (ls) and returns ctx with its progress also shown there; the caller
// holds mu and defers settleLocked.
func (c *Collector) track(ctx context.Context, ds, state string) context.Context {
	c.setActivity(&wire.Activity{Dataset: ds, State: state})
	return forensics.WithProgress(ctx, func(p forensics.Progress) {
		c.actMu.Lock()
		defer c.actMu.Unlock()
		if c.act != nil && c.act.Dataset == ds {
			c.act.Progress = &p
		}
	})
}

// settleLocked sets the activity back to what c.active says, once a tracked op ends.
func (c *Collector) settleLocked() {
	if c.active == nil {
		c.setActivity(nil)
		return
	}
	c.setActivity(&wire.Activity{Dataset: c.active.ds, State: wire.StateCollecting})
}

func (c *Collector) setActivity(a *wire.Activity) {
	c.actMu.Lock()
	defer c.actMu.Unlock()
	c.act = a
}

func (c *Collector) activity() *wire.Activity {
	c.actMu.Lock()
	defer c.actMu.Unlock()
	if c.act == nil {
		return nil
	}
	a := *c.act
	return &a
}

// abort tears down a run whose phase switch sealed its segment but could not open the next.
func (c *Collector) abort(r *run) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.active == r {
		c.abortLocked(r)
	}
}

func (c *Collector) abortLocked(r *run) {
	c.active = nil
	r.end()
	log.Errorf("forensics: dataset %s stopped collecting: no segment to write to (resume it)", r.ds)
}

// readyLocked refuses while collecting and seals a segment a crash left open (OpenSegment's
// ErrActive is store-wide), marking it interrupted.
func (c *Collector) readyLocked(ctx context.Context) error {
	switch {
	case c.closed:
		return errors.New("daemon shutting down")
	case c.active != nil:
		return errCollecting
	}
	all, err := c.cfg.Store.Datasets(ctx)
	if err != nil {
		return err
	}
	for i := range all {
		ds := &all[i]
		if ds.Open == 0 {
			continue
		}
		if err := c.cfg.Store.NoteDegraded(ctx, ds.Open, probeInterrupted); err != nil {
			return fmt.Errorf("dataset %s: marking interrupted segment %d: %w", ds.ID, ds.Open, err)
		}
		if _, err := c.cfg.Store.Seal(c.track(ctx, ds.ID, wire.StateStopping), ds.Open); err != nil {
			return fmt.Errorf("dataset %s: sealing interrupted segment %d: %w", ds.ID, ds.Open, err)
		}
		log.Warnf("forensics: sealed segment %d of dataset %s, left open by an interrupted run", ds.Open, ds.ID)
	}
	return nil
}

func (c *Collector) openLocked(ctx context.Context, id string, phase store.Phase) (store.Dataset, store.Segment, error) {
	seg, err := c.cfg.Store.OpenSegment(ctx, id, phase)
	if err != nil {
		return store.Dataset{}, store.Segment{}, err
	}
	if setErr := c.cfg.Store.SetActiveDataset(ctx, id); setErr != nil {
		log.Warnf("forensics: recording active dataset %s: %v", id, setErr)
	}
	forensics.ReportProgress(c.track(ctx, id, wire.StateStarting), "attaching the probes", 0, 0)
	c.active = c.begin(id, &seg)
	ds, err := c.cfg.Store.Dataset(ctx, id)
	if err != nil {
		return store.Dataset{}, seg, err
	}
	log.Infof("forensics: collecting dataset %s (%s segment %d)", id, seg.Phase, seg.ID)
	return ds, seg, nil
}

// Stop ends collection, analyzes the segment once more and seals it (hash chain + MAC).
func (c *Collector) Stop(ctx context.Context) (store.Segment, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.active == nil {
		return store.Segment{}, errIdle
	}
	defer c.settleLocked()
	if err := c.cfg.Store.SetActiveDataset(ctx, ""); err != nil {
		log.Warnf("forensics: clearing active dataset: %v", err)
	}
	return c.stopLocked(ctx)
}

// Close stops and seals any open segment; later ops are refused (daemon shutdown).
func (c *Collector) Close() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.closed = true
	if c.active == nil {
		return
	}
	defer c.settleLocked()
	if _, err := c.stopLocked(context.Background()); err != nil {
		log.Errorf("forensics: sealing the open segment at shutdown: %v", err)
	}
}

func (c *Collector) stopLocked(ctx context.Context) (store.Segment, error) {
	r := c.active
	ctx = c.track(ctx, r.ds, wire.StateStopping)
	c.active = nil
	forensics.ReportProgress(ctx, "stopping the probes", 0, 0)
	r.end()
	c.analyze(ctx, r, true)
	seg, err := c.cfg.Store.Seal(ctx, r.seg.Load())
	if err != nil {
		return store.Segment{}, err
	}
	forensics.ReportProgress(ctx, "applying retention", 0, 0)
	c.prune(ctx, r.ds)
	log.Infof("forensics: sealed segment %d of dataset %s (%d rows, %d dropped, degraded: %s)", seg.ID, r.ds,
		seg.Rows, seg.Drops, degradedText(seg.Degraded))
	return seg, nil
}

func (c *Collector) prune(ctx context.Context, ds string) {
	if n, err := c.cfg.Store.Prune(ctx, ds, time.Now()); err != nil {
		log.Warnf("forensics: applying dataset %s retention: %v", ds, err)
	} else if n > 0 {
		log.Infof("forensics: retention removed %d segment(s) of dataset %s", n, ds)
	}
}

func degradedText(probes []string) string {
	if len(probes) == 0 {
		return "none"
	}
	out := make([]string, len(probes))
	for i, p := range probes {
		out[i] = logging.SanitizeText(p)
	}
	return strings.Join(out, ", ")
}

func (c *Collector) remove(ctx context.Context, id string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.active != nil && c.active.ds == id {
		return errors.New("the dataset is collecting: stop it first")
	}
	defer c.settleLocked()
	// Under mu and not ours: an open segment is an interrupted run's (one open segment store-wide).
	return c.cfg.Store.RemoveDataset(c.track(ctx, id, wire.StateRemoving), id, true)
}

// analyze runs the analysis over what r collected since the last run that completed (Analyze's
// lookback rebuilds episodes open at that point) and reports each finding seen first now. Never
// from the segment's start: that window grows without bound, and so does every tick.
func (c *Collector) analyze(ctx context.Context, r *run, last bool) {
	c.runRules(ctx, r)
	if c.cfg.Score != nil {
		c.report(c.cfg.Score(ctx, r.ds, r.start, last))
	}
}

func (c *Collector) runRules(ctx context.Context, r *run) {
	if c.cfg.Analyze == nil {
		return
	}
	to := time.Now().UnixNano()
	found, err := c.cfg.Analyze(ctx, c.cfg.Store, r.ds, r.analyzed.Load(), to)
	c.report(found)
	if err != nil {
		if ctx.Err() == nil {
			log.Warnf("forensics: analyzing dataset %s: %v", r.ds, err)
		}
		return
	}
	r.analyzed.Store(to)
}

func (c *Collector) report(found []*doc.Finding) {
	for _, f := range found {
		if f != nil && c.firstSight(f.ID) && c.cfg.OnFinding != nil {
			c.cfg.OnFinding(f)
		}
	}
}

func (c *Collector) firstSight(id int64) bool {
	c.logMu.Lock()
	defer c.logMu.Unlock()
	if c.logged[id] {
		return false
	}
	c.logged[id] = true
	return true
}

// run is one open segment's collection.
type run struct {
	c  *Collector
	ds string
	// seg and phase change only on the writer (rotate); 0 = no segment after a failed rotation.
	seg   atomic.Int64
	phase atomic.Uint32
	start int64
	// analyzed: wall ns the last completed analysis reached (start before any).
	analyzed  atomic.Int64
	resources []string
	env       *Env
	// selfPID is set once the monitor attached (learnSelf); the tap pump reads it before that.
	selfPID atomic.Uint32

	in chan forensics.Record
	// queueDrops: records a full queue refused (emit).
	queueDrops atomic.Int64
	// kernel: the probes' ring-buffer losses, noted at each flush.
	kernel kernelDrops
	// Writer goroutine only: storer, unnoted (drops NoteDrops failed to record, retried) and lost
	// (this segment's drops by source, for the log).
	storer  *storer
	unnoted int64
	lost    [numDropSources]int64
	// reader is the file monitor's ReaderStats at the open segment's start.
	reader ReaderStats
	// writerBusy and queuePeak (writer only): this segment's time handling records and the most
	// records r.in held, for the log: a writer that falls behind is what fills the queue.
	writerBusy time.Duration
	queuePeak  int

	ctx    context.Context
	cancel context.CancelFunc
	tap    *usecase.TapSubscription
	files  FileSource
	net    *netWatch
	stop   chan struct{}
	pumps  sync.WaitGroup
	writer chan struct{}
	ticker chan struct{}

	rotations chan rotation
	degMu     sync.Mutex
	degraded  []string
}
