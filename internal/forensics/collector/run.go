package collector

import (
	"context"
	"math"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	log "github.com/sirupsen/logrus"
	"golang.org/x/sys/unix"

	"github.com/Virgula0/app-listener/internal/forensics"
	"github.com/Virgula0/app-listener/internal/forensics/store"
	ebpf "github.com/Virgula0/app-listener/internal/infrastructure"
	"github.com/Virgula0/app-listener/internal/usecase"
)

// begin starts seg's collection: the guard tap first (it can't fail), then the probes, whose
// failures only degrade the segment.
func (c *Collector) begin(ds string, seg *store.Segment) *run {
	resources := c.cfg.Resources()
	r := &run{c: c, ds: ds, seg: seg.ID, start: seg.Start.UnixNano(), resources: resources,
		in: make(chan forensics.Record, queueSize), stop: make(chan struct{}),
		writer: make(chan struct{}), ticker: make(chan struct{})}
	r.ctx, r.cancel = context.WithCancel(context.Background())
	r.env = &Env{BootID: c.cfg.BootID, FileKey: c.cfg.FileKey, ResourceOf: resourceOf(resources)}
	if r.env.FileKey == nil {
		r.env.FileKey = newStatCache().key
	}
	r.selfPID = uint32(c.cfg.SelfPID) //nolint:gosec // a pid
	if r.selfPID == 0 {
		r.selfPID = uint32(os.Getpid()) //nolint:gosec // a pid
	}
	go r.write()

	r.tap = c.cfg.Taps.Subscribe(tapBuffer, nil, nil)
	r.pumps.Go(r.pumpTap)

	// The network probes attach first, with an empty table: a resource touch only adds a row, so
	// the touching process's next connect is already seen.
	ns, err := c.cfg.Engines.Network()
	if err != nil {
		r.degrade(ProbeNetwork, err)
	} else {
		r.degradeEach(ProbeNetwork, ns.Degraded())
		r.kernel.add(ns)
		r.pumps.Go(func() { r.pumpNet(ns) })
	}
	r.net = newNetWatch(r, ns)
	if fs, err := c.cfg.Engines.Monitor(resources); err != nil {
		r.degrade(ProbeMonitor, err)
	} else {
		r.degradeEach(ProbeMonitor, fs.Degraded())
		r.kernel.add(fs)
		r.files = fs
		r.pumps.Go(func() { r.pumpFiles(fs) })
	}
	go r.tick()
	return r
}

func (r *run) degrade(probe string, err error) {
	log.Warnf("forensics: %s probes unavailable for segment %d (%v): collection continues without them, "+
		"enforcement is unaffected", probe, r.seg, err)
	if nerr := r.c.cfg.Store.NoteDegraded(context.Background(), r.seg, probe); nerr != nil {
		log.Errorf("forensics: recording degraded probe %s on segment %d: %v", probe, r.seg, nerr)
	}
}

// degradeEach records an engine's probes that are missing although the engine attached.
func (r *run) degradeEach(engine string, probes []string) {
	for _, p := range probes {
		probe := engine + ": " + p
		log.Warnf("forensics: %s probe unavailable for segment %d: collection continues without it, "+
			"enforcement is unaffected", probe, r.seg)
		if err := r.c.cfg.Store.NoteDegraded(context.Background(), r.seg, probe); err != nil {
			log.Errorf("forensics: recording degraded probe %s on segment %d: %v", probe, r.seg, err)
		}
	}
}

// end stops every producer, then flushes what they queued: nothing they emitted is lost unseen.
func (r *run) end() {
	r.tap.Close()
	if r.files != nil {
		r.files.Stop()
	}
	r.net.stop()
	r.cancel()
	close(r.stop)
	r.pumps.Wait()
	close(r.in)
	<-r.writer
	<-r.ticker
}

// emit never blocks a reader: a full queue drops and counts (Segment.Drops).
func (r *run) emit(rec *forensics.Record) {
	select {
	case r.in <- *rec:
	default:
		r.drops.Add(1)
	}
}

// drain runs fn on what ch still holds, without waiting for more.
func drain[E any](ch <-chan E, fn func(*E)) {
	for {
		select {
		case ev := <-ch:
			fn(&ev)
		default:
			return
		}
	}
}

func (r *run) pumpTap() {
	handle := func(ev *usecase.TapEvent) {
		if ev.PID == r.selfPID {
			return
		}
		rec := FromGuardEvent(ev.Resource, &ev.GuardEvent, r.env)
		r.emit(&rec)
		if ev.Blocked || r.isResource(ev.Resource) {
			r.net.touch(ev.PID, forensics.InodeKey{Dev: ev.Exe.Dev, Ino: ev.Exe.Ino})
		}
	}
	for {
		select {
		case ev := <-r.tap.C:
			handle(&ev)
		case <-r.stop:
			drain(r.tap.C, handle)
			return
		}
	}
}

func (r *run) pumpFiles(fs FileSource) {
	onFile := func(ev *ebpf.FileEvent) {
		if ev.PID != r.selfPID {
			rec := FromFileEvent(ev, r.env)
			r.emit(&rec)
		}
	}
	onLineage := func(ev *ebpf.LineageEvent) {
		rec := FromLineage(ev, r.env)
		r.emit(&rec)
		r.net.lineage(ev)
	}
	files, lineage := fs.Files(), fs.Lineage()
	for {
		select {
		case ev := <-files:
			onFile(&ev)
		case ev := <-lineage:
			onLineage(&ev)
		case <-r.stop:
			drain(files, onFile)
			drain(lineage, onLineage)
			return
		}
	}
}

func (r *run) write() {
	defer close(r.writer)
	t := time.NewTicker(flushEvery)
	defer t.Stop()
	batch := make([]forensics.Record, 0, batchSize)
	for {
		select {
		case rec, ok := <-r.in:
			if !ok {
				r.flush(batch)
				r.flushDrops()
				return
			}
			if batch = append(batch, rec); len(batch) >= batchSize {
				r.flush(batch)
				batch = make([]forensics.Record, 0, batchSize)
			}
		case <-t.C:
			if len(batch) > 0 {
				r.flush(batch)
				batch = make([]forensics.Record, 0, batchSize)
			}
			r.flushDrops()
		}
	}
}

// flush appends batch; rows the store refused count as drops (a Verify holding the connection
// shows up here), never as silently missing.
func (r *run) flush(batch []forensics.Record) {
	if len(batch) == 0 {
		return
	}
	if err := r.c.cfg.Store.Append(context.Background(), r.seg, batch); err != nil {
		r.drops.Add(int64(len(batch)))
		r.appendErrs++
		if r.appendErrs == 1 || r.appendErrs%100 == 0 {
			log.Warnf("forensics: segment %d: %d record(s) not stored: %v", r.seg, len(batch), err)
		}
	}
}

// dropCounter is a probe engine's cumulative ring-buffer loss count.
type dropCounter interface{ Drops() uint64 }

// kernelDrops turns the engines' cumulative counts into what is new since the last take.
type kernelDrops struct {
	mu   sync.Mutex
	srcs []dropCounter
	seen []uint64
}

func (k *kernelDrops) add(c dropCounter) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.srcs = append(k.srcs, c)
	k.seen = append(k.seen, 0)
}

func (k *kernelDrops) take() int64 {
	k.mu.Lock()
	defer k.mu.Unlock()
	var n uint64
	for i, c := range k.srcs {
		if total := c.Drops(); total > k.seen[i] {
			n += total - k.seen[i]
			k.seen[i] = total
		}
	}
	return int64(min(n, math.MaxInt64))
}

func (r *run) flushDrops() {
	n := r.drops.Swap(0) + r.tap.TakeDrops() + r.kernel.take()
	if n == 0 {
		return
	}
	if err := r.c.cfg.Store.NoteDrops(context.Background(), r.seg, n); err != nil {
		r.drops.Add(n) // kept for the next flush
		log.Warnf("forensics: segment %d: recording %d dropped event(s): %v", r.seg, n, err)
	}
}

func (r *run) tick() {
	defer close(r.ticker)
	if r.c.cfg.Analyze == nil || r.c.cfg.Tick == nil {
		return
	}
	sub := r.c.cfg.Tick()
	for {
		select {
		case <-r.stop:
			return
		case <-sub.C():
			sub.Ack()
			r.c.analyze(r.ctx, r)
		}
	}
}

func (r *run) isResource(res string) bool { return slices.Contains(r.resources, res) }

// resourceOf is the longest resource path that is path or one of its ancestors.
func resourceOf(resources []string) func(string) string {
	return func(path string) string {
		best := ""
		for _, res := range resources {
			if (path == res || strings.HasPrefix(path, strings.TrimSuffix(res, "/")+"/")) && len(res) > len(best) {
				best = res
			}
		}
		return best
	}
}

const (
	statCacheMax = 4096
	statCacheTTL = 2 * time.Second
)

type statEntry struct {
	key forensics.InodeKey
	dir bool
	at  time.Time
}

// statCache memoizes lstat for the event paths: the same secret is read over and over.
type statCache struct {
	mu sync.Mutex
	m  map[string]statEntry
}

func newStatCache() *statCache { return &statCache{m: make(map[string]statEntry, 256)} }

func (c *statCache) key(path string) (forensics.InodeKey, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if e, ok := c.m[path]; ok && time.Since(e.at) < statCacheTTL {
		return e.key, e.dir
	}
	var e statEntry
	var st unix.Stat_t
	if unix.Lstat(path, &st) == nil {
		e.key = forensics.InodeKey{Dev: ebpf.KernelDev(unix.Major(st.Dev), unix.Minor(st.Dev)), Ino: st.Ino}
		e.dir = st.Mode&unix.S_IFMT == unix.S_IFDIR
	}
	e.at = time.Now()
	if len(c.m) >= statCacheMax {
		c.m = make(map[string]statEntry, 256)
	}
	c.m[path] = e
	return e.key, e.dir
}
