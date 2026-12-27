package collector

import (
	"context"
	"fmt"
	"math"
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
	r := &run{c: c, ds: ds, start: seg.Start.UnixNano(), resources: resources,
		in: make(chan forensics.Record, queueSize), stop: make(chan struct{}),
		writer: make(chan struct{}), ticker: make(chan struct{}), rotations: make(chan rotation)}
	r.seg.Store(seg.ID)
	r.phase.Store(uint32(seg.Phase))
	r.analyzed.Store(r.start)
	r.ctx, r.cancel = context.WithCancel(context.Background())
	r.env = &Env{BootID: c.cfg.BootID, FileKey: c.cfg.FileKey, ResourceOf: resourceOf(resources), Clock: wallBootNow}
	if r.env.FileKey == nil {
		r.env.FileKey = newStatCache().key
	}
	self := uint32(c.cfg.SelfPID) //nolint:gosec // a pid
	if self == 0 {
		self = hostPID()
	}
	r.selfPID.Store(self)
	r.tap = c.cfg.Taps.Subscribe(tapBuffer, nil, nil)
	// The pumps and the writer use r.net and r.tap: set both before starting them.
	r.net = newNetWatch(r)
	go r.write()
	r.pumps.Go(r.pumpTap)

	// The network probes attach first, with an empty table: a resource touch only adds a row, so
	// the touching process's next connect is already seen.
	ns, err := c.cfg.Engines.Network()
	if err != nil {
		r.degrade(ProbeNetwork, err)
	} else {
		r.degradeEach(ProbeNetwork, ns.Degraded())
		r.kernel.add(dropNetRing, ns.Drops)
		r.pumps.Go(func() { r.pumpNet(ns) })
	}
	r.net.setSource(ns)
	if fs, err := c.cfg.Engines.Monitor(resources); err != nil {
		r.degrade(ProbeMonitor, err)
	} else {
		r.degradeEach(ProbeMonitor, fs.Degraded())
		r.kernel.add(dropFileRing, func() uint64 { n, _ := fs.Drops(); return n })
		r.kernel.add(dropLineageRing, func() uint64 { _, n := fs.Drops(); return n })
		r.files = fs
		r.reader = fs.Reader()
		if pid := learnSelf(fs); c.cfg.SelfPID == 0 && pid != 0 {
			r.selfPID.Store(pid)
		}
		r.net.setFiles(fs)
		r.pumps.Go(func() { r.pumpFiles(fs) })
	}
	if procIsKernel(r.selfPID.Load()) {
		r.net.setProcExe(procExe)
	}
	go r.tick()
	return r
}

func (r *run) degrade(probe string, err error) {
	log.Warnf("forensics: %s probes unavailable for segment %d (%v): collection continues without them, "+
		"enforcement is unaffected", probe, r.seg.Load(), err)
	r.noteDegraded(probe)
}

// degradeEach records an engine's probes that are missing although the engine attached.
func (r *run) degradeEach(engine string, probes []string) {
	for _, p := range probes {
		probe := engine + ": " + p
		log.Warnf("forensics: %s probe unavailable for segment %d: collection continues without it, "+
			"enforcement is unaffected", probe, r.seg.Load())
		r.noteDegraded(probe)
	}
}

// noteDegraded records probe on the open segment and remembers it for the segments a phase
// switch opens later (the engines, and what they miss, carry over).
func (r *run) noteDegraded(probe string) {
	r.degMu.Lock()
	defer r.degMu.Unlock()
	if !slices.Contains(r.degraded, probe) {
		r.degraded = append(r.degraded, probe)
	}
	seg := r.seg.Load()
	if err := r.c.cfg.Store.NoteDegraded(context.Background(), seg, probe); err != nil {
		log.Errorf("forensics: recording degraded probe %s on segment %d: %v", probe, seg, err)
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
		r.queueDrops.Add(1)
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
		if ev.PID == r.selfPID.Load() {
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
		if ev.PID != r.selfPID.Load() {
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
	r.storer = newStorer(r.c.cfg.Store.Append)
	defer r.storer.close()
	t := time.NewTicker(flushEvery)
	defer t.Stop()
	batch := make([]forensics.Record, 0, batchSize)
	co, lf := newCoalescer(coalesceAge), newLineageFilter()
	put := func(rec *forensics.Record) {
		if batch = append(batch, *rec); len(batch) >= batchSize {
			r.flush(batch)
			batch = make([]forensics.Record, 0, batchSize)
		}
	}
	var now time.Time
	coalesce := func(rec *forensics.Record) { co.add(rec, now, put) }
	for {
		select {
		case rot := <-r.rotations:
			lf.keepAll(coalesce)
			co.flushAll(put)
			r.flush(batch)
			batch = make([]forensics.Record, 0, batchSize)
			r.storer.wait()
			r.flushDrops()
			r.logLeftOut(co, lf)
			rot.done <- r.rotate(rot.ctx, rot.phase)
		case rec, ok := <-r.in:
			if !ok {
				lf.end()
				co.flushAll(put)
				r.flush(batch)
				r.storer.wait()
				r.flushDrops()
				r.logLeftOut(co, lf)
				return
			}
			r.queuePeak = max(r.queuePeak, len(r.in)+1)
			now = time.Now()
			lf.add(&rec, coalesce)
			r.writerBusy += time.Since(now)
		case now = <-t.C:
			co.expire(now, put)
			lf.prune(now.UnixNano())
			if len(batch) > 0 {
				r.flush(batch)
				batch = make([]forensics.Record, 0, batchSize)
			}
			r.flushDrops()
		}
	}
}

// logLeftOut reports, per segment, the events lost by source and those not stored by design
// (never lost: see mirror and lineageFilter), then resets the counts.
func (r *run) logLeftOut(co *coalescer, lf *lineageFilter) {
	if line := lostLine(&r.lost); line != "" {
		log.Infof("forensics: segment %d: dropped before storage: %s", r.seg.Load(), line)
	}
	r.lost = [numDropSources]int64{}
	if r.files != nil {
		now := r.files.Reader()
		d := now.sub(r.reader)
		r.reader = now
		log.Infof("forensics: segment %d: file monitor read %d events (%d passed; the kernel skipped %d of "+
			"the daemon's own); its reader was busy %s and blocked on the collector %s", r.seg.Load(), d.Read,
			d.Passed, d.Own, d.Busy.Round(time.Millisecond), d.Blocked.Round(time.Millisecond))
	}
	log.Infof("forensics: segment %d: collector writer busy %s, its queue peaked at %d of %d", r.seg.Load(),
		r.writerBusy.Round(time.Millisecond), r.queuePeak, queueSize)
	r.writerBusy, r.queuePeak = 0, 0
	if co.mirror.dropped > 0 || lf.dropped > 0 {
		log.Infof("forensics: segment %d: not stored: %d guard copies of file monitor events, %d lineage "+
			"records of processes that did nothing recorded", r.seg.Load(), co.mirror.dropped, lf.dropped)
	}
	co.mirror.dropped, lf.dropped = 0, 0
}

// flush hands batch to the storer (see storer: refused rows count as drops, never as silently
// missing).
func (r *run) flush(batch []forensics.Record) { r.storer.send(r.seg.Load(), batch) }

// dropSource is where an event was lost before storage.
type dropSource int

const (
	dropFileRing dropSource = iota
	dropLineageRing
	dropNetRing
	dropTap
	dropQueue
	dropBacklog
	dropStore
	numDropSources
)

var dropNames = [numDropSources]string{
	dropFileRing: "file monitor ring buffer", dropLineageRing: "lineage ring buffer",
	dropNetRing: "network ring buffer", dropTap: "guard event tap", dropQueue: "collector queue",
	dropBacklog: "store backlog full", dropStore: "refused by the store",
}

// lostLine is lost's non-zero sources, "" when none.
func lostLine(lost *[numDropSources]int64) string {
	var parts []string
	for src, n := range lost {
		if n > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", n, dropNames[src]))
		}
	}
	return strings.Join(parts, ", ")
}

// kernelDrops turns the engines' cumulative counts into what is new since the last take.
type kernelDrops struct {
	mu   sync.Mutex
	srcs []kernelCounter
}

type kernelCounter struct {
	src  dropSource
	read func() uint64
	seen uint64
}

func (k *kernelDrops) add(src dropSource, read func() uint64) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.srcs = append(k.srcs, kernelCounter{src: src, read: read})
}

// take adds what each counter lost since the last take to lost.
func (k *kernelDrops) take(lost *[numDropSources]int64) {
	k.mu.Lock()
	defer k.mu.Unlock()
	for i := range k.srcs {
		c := &k.srcs[i]
		if total := c.read(); total > c.seen {
			lost[c.src] += int64(min(total-c.seen, math.MaxInt64))
			c.seen = total
		}
	}
}

// flushDrops notes the drops since the last flush on the open segment. Writer goroutine only.
func (r *run) flushDrops() {
	var now [numDropSources]int64
	r.kernel.take(&now)
	now[dropTap] = r.tap.TakeDrops()
	now[dropQueue] = r.queueDrops.Swap(0)
	now[dropBacklog] = r.storer.full.Swap(0)
	now[dropStore] = r.storer.refused.Swap(0)
	n := r.unnoted
	for src, k := range now {
		r.lost[src] += k
		n += k
	}
	if n == 0 {
		return
	}
	seg := r.seg.Load()
	r.unnoted = 0
	if err := r.c.cfg.Store.NoteDrops(context.Background(), seg, n); err != nil {
		r.unnoted = n // retried at the next flush
		log.Warnf("forensics: segment %d: recording %d dropped event(s): %v", seg, n, err)
	}
}

// tick analyzes periodically and ends a baseline that reached its cap.
func (r *run) tick() {
	defer close(r.ticker)
	if r.c.cfg.Tick == nil {
		return
	}
	sub := r.c.cfg.Tick()
	for {
		select {
		case <-r.stop:
			return
		case <-sub.C():
			sub.Ack()
			r.c.analyze(r.ctx, r, false)
			r.enforceBaselineCap()
		}
	}
}

// rotation asks the writer to seal the open segment and open one of phase in its place.
type rotation struct {
	// ctx carries the caller's progress reporter only: a rotation is never canceled half-way.
	ctx   context.Context
	phase store.Phase
	done  chan rotated
}

type rotated struct {
	sealed, opened store.Segment
	err            error
}

// switchPhase runs a rotation on the writer, so no batch lands in the wrong segment; producers
// keep queueing meanwhile (a full queue drops and counts, as always).
func (r *run) switchPhase(ctx context.Context, phase store.Phase) rotated {
	rot := rotation{ctx: context.WithoutCancel(ctx), phase: phase, done: make(chan rotated, 1)}
	select {
	case r.rotations <- rot:
	case <-r.writer:
		return rotated{err: errIdle}
	}
	return <-rot.done
}

// rotate seals the open segment and opens the next. Writer goroutine only. If the open fails the
// run has no segment: it keeps segment id 0 (every append fails and counts as drops) until the
// collector tears it down.
func (r *run) rotate(ctx context.Context, phase store.Phase) rotated {
	sealed, err := r.c.cfg.Store.Seal(ctx, r.seg.Load())
	if err != nil {
		return rotated{err: fmt.Errorf("sealing segment %d: %w", r.seg.Load(), err)}
	}
	opened, err := r.c.cfg.Store.OpenSegment(ctx, r.ds, phase)
	if err != nil {
		r.seg.Store(0)
		return rotated{sealed: sealed, err: fmt.Errorf("opening the %s segment: %w", phase, err)}
	}
	r.seg.Store(opened.ID)
	r.phase.Store(uint32(phase))
	r.degMu.Lock()
	for _, p := range r.degraded {
		if err := r.c.cfg.Store.NoteDegraded(ctx, opened.ID, p); err != nil {
			log.Errorf("forensics: recording degraded probe %s on segment %d: %v", p, opened.ID, err)
		}
	}
	r.degMu.Unlock()
	r.c.prune(ctx, r.ds)
	log.Infof("forensics: dataset %s: sealed %s segment %d (%d rows), now collecting %s in segment %d", r.ds,
		sealed.Phase, sealed.ID, sealed.Rows, phase, opened.ID)
	return rotated{sealed: sealed, opened: opened}
}

// enforceBaselineCap switches a baseline that reached its cap to detection (more detection, never
// less: the cap can't leave a dataset learning forever).
func (r *run) enforceBaselineCap() {
	if store.Phase(r.phase.Load()) != store.PhaseBaseline { //nolint:gosec // a Phase
		return
	}
	ds, err := r.c.cfg.Store.Dataset(r.ctx, r.ds)
	if err != nil {
		log.Warnf("forensics: dataset %s: checking the baseline cap: %v", r.ds, err)
		return
	}
	full, why := baselineFull(&ds)
	if !full {
		return
	}
	log.Warnf("forensics: dataset %s: the baseline %s; switching to detection", r.ds, why)
	if res := r.switchPhase(context.Background(), store.PhaseDetection); res.err != nil {
		log.Errorf("forensics: dataset %s: ending the baseline: %v", r.ds, res.err)
		if res.opened.ID == 0 && res.sealed.ID != 0 {
			go r.c.abort(r)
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

// wallBootNow is Env.Clock: CLOCK_BOOTTIME is the clock the probes stamp KTime with.
func wallBootNow() ClockSample {
	var before, after unix.Timespec
	if unix.ClockGettime(unix.CLOCK_BOOTTIME, &before) != nil {
		return ClockSample{}
	}
	wall := time.Now().UnixNano()
	if unix.ClockGettime(unix.CLOCK_BOOTTIME, &after) != nil {
		return ClockSample{}
	}
	return ClockSample{Wall: wall, Before: uint64(before.Nano()), After: uint64(after.Nano())} //nolint:gosec // boottime is non-negative
}
