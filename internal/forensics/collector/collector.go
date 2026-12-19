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
	// Drops is how many records the kernel lost to a full ring buffer so far (kept after Stop).
	Drops() uint64
	Stop()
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
	// SelfPID's events are dropped: the daemon's own store writes would feed back forever.
	SelfPID int
	// Analyze runs every Tick and once at stop; nil disables analysis.
	Analyze AnalyzeFunc
	Tick    func() Ticker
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

var (
	errCollecting = errors.New("a dataset is already collecting: stop it first")
	errIdle       = errors.New("no dataset is collecting")
)

// Handle serves the dataset_* ops.
func (c *Collector) Handle(ctx context.Context, req *wire.Request) (*wire.Response, error) {
	switch req.Op {
	case wire.OpDatasetStart:
		ds, seg, err := c.Start(ctx, store.DatasetConfig{Name: req.Name, RetentionSec: req.RetentionSec,
			MaxSize: req.MaxSize})
		if err != nil {
			return nil, err
		}
		return &wire.Response{Dataset: &ds, Segment: &seg}, nil
	case wire.OpDatasetResume:
		ds, seg, err := c.Resume(ctx, req.Dataset)
		if err != nil {
			return nil, err
		}
		return &wire.Response{Dataset: &ds, Segment: &seg}, nil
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
		return &wire.Response{Datasets: all}, nil
	case wire.OpDatasetRm:
		return &wire.Response{}, c.remove(ctx, req.Dataset)
	}
	return nil, fmt.Errorf("unknown dataset op %q", req.Op)
}

// Start creates a dataset and begins its first segment.
func (c *Collector) Start(ctx context.Context, cfg store.DatasetConfig) (store.Dataset, store.Segment, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.readyLocked(ctx); err != nil {
		return store.Dataset{}, store.Segment{}, err
	}
	ds, err := c.cfg.Store.CreateDataset(ctx, cfg)
	if err != nil {
		return store.Dataset{}, store.Segment{}, err
	}
	return c.openLocked(ctx, ds.ID)
}

// Resume appends a new segment to an existing dataset; sealed segments are never reopened.
func (c *Collector) Resume(ctx context.Context, id string) (store.Dataset, store.Segment, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.readyLocked(ctx); err != nil {
		return store.Dataset{}, store.Segment{}, err
	}
	if _, err := c.cfg.Store.Dataset(ctx, id); err != nil {
		return store.Dataset{}, store.Segment{}, err
	}
	return c.openLocked(ctx, id)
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
		if _, err := c.cfg.Store.Seal(ctx, ds.Open); err != nil {
			return fmt.Errorf("dataset %s: sealing interrupted segment %d: %w", ds.ID, ds.Open, err)
		}
		log.Warnf("forensics: sealed segment %d of dataset %s, left open by an interrupted run", ds.Open, ds.ID)
	}
	return nil
}

func (c *Collector) openLocked(ctx context.Context, id string) (store.Dataset, store.Segment, error) {
	seg, err := c.cfg.Store.OpenSegment(ctx, id)
	if err != nil {
		return store.Dataset{}, store.Segment{}, err
	}
	c.active = c.begin(id, &seg)
	ds, err := c.cfg.Store.Dataset(ctx, id)
	if err != nil {
		return store.Dataset{}, seg, err
	}
	log.Infof("forensics: collecting dataset %s (segment %d)", id, seg.ID)
	return ds, seg, nil
}

// Stop ends collection, analyzes the segment once more and seals it (hash chain + MAC).
func (c *Collector) Stop(ctx context.Context) (store.Segment, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.active == nil {
		return store.Segment{}, errIdle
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
	if _, err := c.stopLocked(context.Background()); err != nil {
		log.Errorf("forensics: sealing the open segment at shutdown: %v", err)
	}
}

func (c *Collector) stopLocked(ctx context.Context) (store.Segment, error) {
	r := c.active
	c.active = nil
	r.end()
	c.analyze(ctx, r)
	seg, err := c.cfg.Store.Seal(ctx, r.seg)
	if err != nil {
		return store.Segment{}, err
	}
	if n, perr := c.cfg.Store.Prune(ctx, r.ds, time.Now()); perr != nil {
		log.Warnf("forensics: applying dataset %s retention: %v", r.ds, perr)
	} else if n > 0 {
		log.Infof("forensics: retention removed %d segment(s) of dataset %s", n, r.ds)
	}
	log.Infof("forensics: sealed segment %d of dataset %s (%d rows, %d dropped, degraded: %s)", seg.ID, r.ds,
		seg.Rows, seg.Drops, degradedText(seg.Degraded))
	return seg, nil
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
	return c.cfg.Store.RemoveDataset(ctx, id)
}

// analyze runs the analysis over r's segment so far and reports each finding seen first now.
func (c *Collector) analyze(ctx context.Context, r *run) {
	if c.cfg.Analyze == nil {
		return
	}
	found, err := c.cfg.Analyze(ctx, c.cfg.Store, r.ds, r.start, time.Now().UnixNano())
	if err != nil {
		log.Warnf("forensics: analyzing dataset %s: %v", r.ds, err)
		return
	}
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
	c         *Collector
	ds        string
	seg       int64
	start     int64
	resources []string
	env       *Env
	selfPID   uint32

	in    chan forensics.Record
	drops atomic.Int64
	// kernel: the probes' ring-buffer losses, added to drops at each flush.
	kernel kernelDrops
	// appendErrs: writer goroutine only.
	appendErrs int

	ctx    context.Context
	cancel context.CancelFunc
	tap    *usecase.TapSubscription
	files  FileSource
	net    *netWatch
	stop   chan struct{}
	pumps  sync.WaitGroup
	writer chan struct{}
	ticker chan struct{}
}
