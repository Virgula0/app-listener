package monitor

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	cilium "github.com/cilium/ebpf"
	"github.com/cilium/ebpf/btf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"
	log "github.com/sirupsen/logrus"
	"golang.org/x/sys/unix"

	"github.com/Virgula0/app-listener/internal/guard"
	"github.com/Virgula0/app-listener/internal/infrastructure"
)

const (
	attachKprobe  = "kprobe"
	attachTracing = "tracing"
)

type Monitor struct {
	objs    MonitorObjects
	links   []link.Link
	events  chan ebpf.FileEvent
	done    chan struct{}
	mu      sync.Mutex
	stopped bool

	targets    []ebpf.Target
	recursive  bool
	depth      int
	eventTypes atomic.Value // stores []ebpf.EventType

	watchInodes map[uint64][]watchedInode // by inode number, for hardlink detection

	// paths memoizes EvalSymlinks for event paths not lexically inside a watched target: on the
	// unfiltered VFS firehose the same paths recur constantly.
	paths  *pathCache
	mounts *mountTable

	// exes names executables by inode (readEvent only): filled from exec events, which outlive a
	// short-lived process, and from /proc/<pid>/exe when the exec predates the monitor.
	exes map[exeKey]string
	// execs is the name each pid was last exec'd by (bprm->filename, absolute; readEvent only): a
	// uutils multicall's applet is chosen by it, so its identity is (inode, name).
	execs map[uint32]string
	// execMaps passes code mappings of any file (libraries), not only of targets.
	execMaps atomic.Bool

	// lineage is nil unless WithLineage.
	lineage    chan ebpf.LineageEvent
	exeUnlinks bool
	// taint is nil unless WithTaintedWrites.
	taint *taintSet
	stats readerStats

	// degraded names the probes NewMonitor could not attach, or attached without byte counts.
	degraded []string
	// finalDrops, finalLineageDrops and finalOwn are the kernel counts read at cleanup, after the
	// probes detached.
	finalDrops, finalLineageDrops, finalOwn uint64
	finalOwnPID                             uint32
}

// Option configures NewMonitor.
type Option func(*options)

// keepOwn (tests only) reports this process's own events instead of skipping them in the kernel.
type options struct{ lineage, exeUnlinks, taintedWrites, handleOpens, keepOwn bool }

// WithLineage also records every process's EXEC/FORK/EXIT (Lineage). NewMonitor fails when the
// lineage programs can't attach.
func WithLineage() Option { return func(o *options) { o.lineage = true } }

// WithExeUnlinks also passes a process's unlink of, or rename over, its own executable, wherever
// that file is.
func WithExeUnlinks() Option { return func(o *options) { o.exeUnlinks = true } }

// WithTaintedWrites also passes the writes, deletes, renames, links, mkdirs, mknods and attribute
// changes outside the targets of a process that touched a target (or that Taint names), and of
// the children it forks afterwards (with WithLineage). See taintSet.
func WithTaintedWrites() Option { return func(o *options) { o.taintedWrites = true } }

// WithHandleOpens names open_by_handle_at's opens: Hook is "open_by_handle_at" and Bytes the open's
// -errno when it failed. Where its probes can't attach, those opens stay plain and Degraded says so.
func WithHandleOpens() Option { return func(o *options) { o.handleOpens = true } }

type exeKey struct{ dev, ino uint64 }

// bpfEventExec is EVENT_EXEC (monitor.bpf.c): it names an executable, never reaches Events().
const bpfEventExec = 13

const exeCacheMax = 16384

type watchedInode struct {
	path  string
	sdev  uint32 // kernel s_dev of its mount (what BPF reports); 0 when unknown
	stDev uint64
}

const (
	pathCacheMax = 16384
	pathCacheTTL = 30 * time.Second
)

type pathCacheEntry struct {
	resolved string // filepath.EvalSymlinks(path); "" when it errored
	at       time.Time
}

type pathCache struct {
	mu sync.Mutex
	m  map[string]pathCacheEntry
}

func newPathCache() *pathCache {
	return &pathCache{m: make(map[string]pathCacheEntry, 1024)}
}

func (c *pathCache) lookup(path string) (pathCacheEntry, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.m[path]
	if !ok || time.Since(e.at) > pathCacheTTL {
		return pathCacheEntry{}, false
	}
	return e, true
}

func (c *pathCache) store(path string, e pathCacheEntry) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.m) >= pathCacheMax {
		c.m = make(map[string]pathCacheEntry, pathCacheMax)
	}
	c.m[path] = e
}

func NewMonitor(targets []ebpf.Target, recursive bool, depth int, opts ...Option) (*Monitor, error) {
	if err := rlimit.RemoveMemlock(); err != nil {
		log.Warnf("failed to remove memlock rlimit: %v", err)
	}
	var o options
	for _, opt := range opts {
		opt(&o)
	}

	m := &Monitor{
		events:     make(chan ebpf.FileEvent, 1024),
		done:       make(chan struct{}),
		targets:    targets,
		recursive:  recursive,
		depth:      depth,
		paths:      newPathCache(),
		mounts:     newMountTable(),
		exes:       make(map[exeKey]string, 1024),
		execs:      make(map[uint32]string, 1024),
		exeUnlinks: o.exeUnlinks,
	}
	if o.taintedWrites {
		m.taint = newTaintSet()
	}
	m.eventTypes.Store(ebpf.EventTypes())

	if err := loadObjects(&m.objs, &o); err != nil {
		return nil, err
	}
	putBtrfsLayout(&m.objs)

	// Before the vfs_open kprobe, which leaves a marked thread's open to these.
	if o.handleOpens {
		ls, err := attachTwin(handleOpenProbes(&m.objs))
		if err != nil {
			log.Warnf("open_by_handle_at will be reported as a plain open: %v", err)
			m.degraded = append(m.degraded, handleOpenHook)
		}
		m.links = append(m.links, ls...)
	}
	for _, a := range attachments(&m.objs) {
		ls, noBytes, err := a.attach()
		if err != nil {
			log.Warnf("skipping %s/%s: %v", a.typ, a.label(), err)
			m.degraded = append(m.degraded, a.label())
			continue
		}
		if noBytes {
			m.degraded = append(m.degraded, a.label()+": no byte counts")
		}
		m.links = append(m.links, ls...)
	}
	if o.lineage {
		if err := m.attachLineage(); err != nil {
			m.cleanup()
			return nil, err
		}
		m.lineage = make(chan ebpf.LineageEvent, 1024)
	}

	m.watchInodes = make(map[uint64][]watchedInode)
	m.populateWatchInodes()

	paths := make([]string, len(targets))
	for i, t := range targets {
		paths[i] = t.Path
	}
	log.Infof("monitor created \u2014 %d probes/tracepoints attached, watching: %s",
		len(m.links), strings.Join(paths, ", "))
	return m, nil
}

// loadObjects loads the monitor object. An fexit's target is resolved at load, so one this kernel's
// BTF doesn't name exactly once is swapped for an inert program: attach then falls back to its kprobe
// twin. Without lineage its ring buffer shrinks to one page. The kernel drops this process's events
// (see setOwn) unless o.keepOwn.
func loadObjects(objs *MonitorObjects, o *options) error {
	spec, err := LoadMonitor()
	if err != nil {
		return fmt.Errorf("reading embedded BPF objects: %w", err)
	}
	for name, ps := range spec.Programs {
		trampoline := ps.AttachType == cilium.AttachTraceFExit || ps.AttachType == cilium.AttachTraceFEntry
		if trampoline && !kernelHasUniqueFunc(ps.AttachTo) {
			spec.Programs[name] = guard.InertProgram(name)
		}
	}
	if err := spec.Variables[MonitorVarHandleOpens].Set(o.handleOpens); err != nil {
		return fmt.Errorf("setting %s: %w", MonitorVarHandleOpens, err)
	}
	if !o.handleOpens {
		for _, name := range []string{MonitorProgFentryDoHandleOpen, MonitorProgFexitDoHandleOpen, MonitorProgFexitVfsOpen} {
			spec.Programs[name] = guard.InertProgram(name)
		}
	}
	if !o.lineage {
		spec.Maps[MonitorMapLineageRb].MaxEntries = uint32(os.Getpagesize()) //nolint:gosec // page size is positive
	}
	if !o.keepOwn {
		setOwn(spec)
	}
	if err := spec.LoadAndAssign(objs, nil); err != nil {
		return fmt.Errorf("loading BPF objects: %w", err)
	}
	return nil
}

func kernelHasUniqueFunc(name string) bool {
	spec, err := btf.LoadKernelSpec()
	if err != nil {
		return false
	}
	var fn *btf.Func
	return spec.TypeByName(name, &fn) == nil
}

type attachDef struct {
	prog *cilium.Program
	// twin replaces a kprobe with fentry/fexit programs that fill FileEvent.Bytes: attached
	// instead, in order and all or none, when they can be.
	twin []tracingProg
	typ  string
	// group is a tracepoint's group; for a kprobe, its label when a second program shares name.
	group string
	name  string
}

func (a *attachDef) label() string {
	if a.typ == attachKprobe && a.group != "" {
		return a.group
	}
	return a.name
}

type tracingProg struct {
	prog *cilium.Program
	at   cilium.AttachType
}

func fexit(p *cilium.Program) []tracingProg {
	return []tracingProg{{p, cilium.AttachTraceFExit}}
}

// sendfileTwin: the clearing fexit attaches before the fentry that marks, so no mark outlives its
// call. See sendfile_tids in monitor.bpf.c.
func sendfileTwin(objs *MonitorObjects) []tracingProg {
	return []tracingProg{
		{objs.FexitDoSendfile, cilium.AttachTraceFExit},
		{objs.FexitSpliceFileToPipe, cilium.AttachTraceFExit},
		{objs.FentryDoSendfile, cilium.AttachTraceFEntry},
	}
}

// handleOpenProbes, in attach order: the fentry that marks comes last, so a marked open always has
// its reporter and every mark its clearing fexit. See handle_tids in monitor.bpf.c.
func handleOpenProbes(objs *MonitorObjects) []tracingProg {
	return []tracingProg{
		{objs.FexitVfsOpen, cilium.AttachTraceFExit},
		{objs.FexitDoHandleOpen, cilium.AttachTraceFExit},
		{objs.FentryDoHandleOpen, cilium.AttachTraceFEntry},
	}
}

func attachments(objs *MonitorObjects) []attachDef {
	return []attachDef{
		{objs.TraceVfsOpen, nil, attachKprobe, "", "vfs_open"},
		{objs.TraceVfsRead, fexit(objs.FexitVfsRead), attachKprobe, "", "vfs_read"},
		{objs.TraceVfsWrite, fexit(objs.FexitVfsWrite), attachKprobe, "", "vfs_write"},
		{objs.TraceVfsReadv, fexit(objs.FexitVfsReadv), attachKprobe, "", "vfs_readv"},
		{objs.TraceVfsCopyFileRange, fexit(objs.FexitVfsCopyFileRange), attachKprobe, "", "vfs_copy_file_range"},
		{objs.TraceDoSplice, fexit(objs.FexitDoSplice), attachKprobe, "", "do_splice"},
		{objs.TraceDoSplice, fexit(objs.FexitDunderDoSplice), attachKprobe, "", "__do_splice"},
		{objs.TraceDoSpliceDirect, fexit(objs.FexitDoSpliceDirect), attachKprobe, "", "do_splice_direct"},
		{objs.TraceSpliceFileRange, fexit(objs.FexitSpliceFileRange), attachKprobe, "", "splice_file_range"},
		{objs.TraceDoSendfile, sendfileTwin(objs), attachKprobe, "", "do_sendfile"},
		{objs.TraceVfsIterRead, fexit(objs.FexitVfsIterRead), attachKprobe, "", "vfs_iter_read"},
		{objs.TraceIoRead, fexit(objs.FexitIoRead), attachKprobe, "", "io_read"},
		{objs.TraceIoWrite, fexit(objs.FexitIoWrite), attachKprobe, "", "io_write"},
		{objs.TraceSecurityMmapFile, nil, attachKprobe, "", "security_mmap_file"},
		{objs.TraceSecurityFileMprotect, nil, attachKprobe, "", "security_file_mprotect"},
		{objs.TraceVfsMkdir, nil, attachKprobe, "", "vfs_mkdir"},
		{objs.TraceVfsRmdir, nil, attachKprobe, "", "vfs_rmdir"},
		{objs.TraceVfsUnlink, nil, attachKprobe, "", "vfs_unlink"},
		{objs.TraceVfsRename, nil, attachKprobe, "", "vfs_rename"},
		{objs.TraceVfsRenameVictim, nil, attachKprobe, renameVictimHook, fnVfsRename},
		{objs.TraceVfsSymlink, nil, attachKprobe, "", "vfs_symlink"},
		{objs.TraceVfsLink, nil, attachKprobe, "", "vfs_link"},
		{objs.TraceNotifyChange, nil, attachKprobe, "", "notify_change"},
		{objs.TraceVfsSetxattr, nil, attachKprobe, "", "vfs_setxattr"},
		{objs.TraceVfsRemovexattr, nil, attachKprobe, "", "vfs_removexattr"},
		{objs.TraceVfsMknod, nil, attachKprobe, "", "vfs_mknod"},
		{objs.TraceSecurityInodeGetattr, nil, attachKprobe, "", "security_inode_getattr"},
		{objs.TraceVfsReadlink, nil, attachKprobe, "", "vfs_readlink"},
		{objs.TraceDoFaccessat, nil, attachKprobe, "", "do_faccessat"},
		{objs.TraceMmap, nil, "tracepoint", "syscalls", "sys_enter_mmap"},
		{objs.TraceSchedProcessExec, nil, attachTracing, "", "sched_process_exec"},
	}
}

// attach links a; noBytes: its fentry/fexit twin would not attach, so its kprobe reports no sizes.
func (a *attachDef) attach() (ls []link.Link, noBytes bool, err error) {
	var l link.Link
	switch a.typ {
	case attachKprobe:
		if a.twin != nil {
			ls, twinErr := attachTwin(a.twin)
			if twinErr == nil {
				return ls, false, nil
			}
			log.Debugf("fentry/fexit for %s: %v; kprobe instead, without byte counts", a.name, twinErr)
			noBytes = true
		}
		l, err = link.Kprobe(a.name, a.prog, nil)
	case "tracepoint":
		l, err = link.Tracepoint(a.group, a.name, a.prog, nil)
	default:
		l, err = link.AttachTracing(link.TracingOptions{Program: a.prog, AttachType: cilium.AttachTraceRawTp})
	}
	if err != nil {
		return nil, false, err
	}
	return []link.Link{l}, noBytes, nil
}

func attachTwin(twin []tracingProg) ([]link.Link, error) {
	ls := make([]link.Link, 0, len(twin))
	for _, t := range twin {
		l, err := link.AttachTracing(link.TracingOptions{Program: t.prog, AttachType: t.at})
		if err != nil {
			for _, done := range ls {
				_ = done.Close()
			}
			return nil, err
		}
		ls = append(ls, l)
	}
	return ls, nil
}

// attachLineage: all or nothing, like AttachRecordProbes.
func (m *Monitor) attachLineage() error {
	for _, p := range []*cilium.Program{m.objs.TraceLineageExec, m.objs.TraceLineageFork, m.objs.TraceLineageExit} {
		l, err := link.AttachTracing(link.TracingOptions{Program: p, AttachType: cilium.AttachTraceRawTp})
		if err != nil {
			return fmt.Errorf("attaching lineage %s: %w", p, err)
		}
		m.links = append(m.links, l)
	}
	return nil
}

// Degraded names the probes that did not attach ("vfs_open") and those whose byte-count twin did
// not ("vfs_read: no byte counts"): what this monitor cannot see.
func (m *Monitor) Degraded() []string { return slices.Clone(m.degraded) }

// Drops is how many file events and lineage records the probes lost to a full ring buffer since
// NewMonitor; once stopped, the counts at Stop.
func (m *Monitor) Drops() (events, lineage uint64) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.stopped {
		return m.finalDrops, m.finalLineageDrops
	}
	return m.readDrops()
}

func (m *Monitor) readDrops() (events, lineage uint64) {
	for _, c := range []struct {
		v   *cilium.Variable
		n   *uint64
		buf string
	}{{m.objs.RingbufDrops, &events, "event"}, {m.objs.LineageDrops, &lineage, "lineage"}} {
		if c.v == nil {
			continue
		}
		if err := c.v.Get(c.n); err != nil {
			log.Warnf("monitor: reading the %s ring buffer loss count: %v", c.buf, err)
			*c.n = 0
		}
	}
	return events, lineage
}

// Lineage streams EXEC/FORK/EXIT records; nil unless NewMonitor got WithLineage.
func (m *Monitor) Lineage() <-chan ebpf.LineageEvent {
	return m.lineage
}

// putBtrfsLayout lets inode_dev key a btrfs executable by subvolume, as stat does. Without it such
// an executable carries no usable identity (ExeDev never matches a stat), which only costs display.
func putBtrfsLayout(objs *MonitorObjects) {
	l, err := ebpf.ResolveBtrfsLayout()
	if err != nil {
		return
	}
	v := MonitorBtrfsLayout{Valid: l.Valid, InodeRoot: l.InodeRoot, InodeVfs: l.InodeVfs, RootAnonDev: l.RootAnonDev}
	if err := objs.BtrfsLayout.Put(uint32(0), v); err != nil {
		log.Warnf("monitor: storing the btrfs layout: %v", err)
	}
}

// RecordExecMappings also passes every code mapping (an MMAP event with PROT_EXEC: a library a
// process loads) whatever file it maps, so a caller can tell which libraries an executable needs.
func (m *Monitor) RecordExecMappings(on bool) { m.execMaps.Store(on) }

// AttachRecordProbes adds the guard-chokepoint probes (monitor.bpf.c "Record probes"): file
// creation as MKNOD, every write and truncate as WRITE, xattr, ACL and file-flag reads as STAT and
// their changes as ATTR, inotify/fanotify watches as READ, AF_UNIX connects as CONNECT. All or
// nothing: a recording missing one would propose a mask the guard then denies the program under. Only
// a function this kernel lacks is left out: the guard has no hook there either.
func (m *Monitor) AttachRecordProbes() error {
	probes := []struct {
		prog *cilium.Program
		fn   string
	}{
		{m.objs.TraceSecurityPathMknod, "security_path_mknod"},
		{m.objs.TraceSecurityFilePermission, "security_file_permission"},
		{m.objs.TraceSecurityFileTruncate, "security_file_truncate"},
		{m.objs.TraceSecurityInodeGetxattr, "security_inode_getxattr"},
		{m.objs.TraceSecurityInodeListxattr, "security_inode_listxattr"},
		{m.objs.TraceSecurityInodeSetAcl, "security_inode_set_acl"},
		{m.objs.TraceSecurityInodeGetAcl, "security_inode_get_acl"},
		{m.objs.TraceSecurityInodeRemoveAcl, "security_inode_remove_acl"},
		{m.objs.TraceSecurityInodeFileGetattr, "security_inode_file_getattr"},
		{m.objs.TraceSecurityInodeFileSetattr, "security_inode_file_setattr"},
		{m.objs.TraceSecurityPathNotify, "security_path_notify"},
		{m.objs.TraceSecurityUnixStreamConnect, "security_unix_stream_connect"},
		{m.objs.TraceSecurityUnixMaySend, "security_unix_may_send"},
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.stopped {
		return errors.New("monitor stopped")
	}
	attached := make([]link.Link, 0, len(probes))
	for _, p := range probes {
		if !guard.KernelHasFunc(p.fn) {
			continue
		}
		l, err := link.Kprobe(p.fn, p.prog, nil)
		if err != nil {
			for _, a := range attached {
				a.Close()
			}
			return fmt.Errorf("attaching kprobe/%s: %w", p.fn, err)
		}
		attached = append(attached, l)
	}
	m.links = append(m.links, attached...)
	return nil
}

func (m *Monitor) Events() <-chan ebpf.FileEvent {
	return m.events
}

func (m *Monitor) SetEventTypes(types []ebpf.EventType) {
	if len(types) > 0 {
		m.eventTypes.Store(types)
	}
}

func (m *Monitor) Start() error {
	rd, err := ringbuf.NewReader(m.objs.Rb)
	if err != nil {
		m.cleanup()
		return fmt.Errorf("ringbuf reader: %w", err)
	}

	paths := make([]string, len(m.targets))
	for i, t := range m.targets {
		paths[i] = t.Path
	}
	if m.lineage != nil {
		lrd, err := ringbuf.NewReader(m.objs.LineageRb)
		if err != nil {
			rd.Close()
			m.cleanup()
			return fmt.Errorf("lineage ringbuf reader: %w", err)
		}
		go ebpf.PumpRingbuf(lrd, m.readLineage, m.lineage, m.done)
	}
	log.Infof("monitor started \u2014 watching: %s", strings.Join(paths, ", "))
	go m.pumpEvents(rd)
	return nil
}

// readLineage decodes a lineage record and hands the taint set its forks and exits.
func (m *Monitor) readLineage(rd *ringbuf.Reader) (*ebpf.LineageEvent, bool) {
	ev, ok := decodeLineage(rd)
	if ev != nil && m.taint != nil {
		m.taint.lineage(ev)
	}
	return ev, ok
}

func decodeLineage(rd *ringbuf.Reader) (*ebpf.LineageEvent, bool) {
	record, err := rd.Read()
	if err != nil {
		if errors.Is(err, ringbuf.ErrClosed) {
			return nil, false
		}
		log.Errorf("lineage ringbuf read error: %v", err)
		return nil, true
	}
	var raw MonitorLineage
	if _, err := binary.Decode(record.RawSample, binary.LittleEndian, &raw); err != nil {
		log.Errorf("decode lineage record: %v", err)
		return nil, true
	}
	ev, ok := lineageEvent(&raw)
	if !ok {
		log.Errorf("decode lineage record: type %d", raw.Type)
		return nil, true
	}
	ev.Timestamp = time.Now().UnixNano()
	return &ev, true
}

func lineageEvent(raw *MonitorLineage) (ebpf.LineageEvent, bool) {
	if raw.Type > math.MaxUint8 {
		return ebpf.LineageEvent{}, false
	}
	return ebpf.LineageEvent{
		Type:            ebpf.LineageType(raw.Type),
		PID:             raw.Pid,
		PPID:            raw.Ppid,
		UID:             raw.Uid,
		StartTime:       raw.StartTime,
		ParentStartTime: raw.ParentStartTime,
		ExeDev:          raw.ExeDev,
		ExeIno:          raw.ExeIno,
		ExecName:        ebpf.Cstr(raw.ExecName[:]),
		Comm:            ebpf.Cstr(raw.Comm[:]),
		ExitCode:        raw.ExitCode,
		KTime:           raw.Ktime,
	}, true
}

func (m *Monitor) readEvent(rd *ringbuf.Reader) (*ebpf.FileEvent, bool) {
	record, err := rd.Read()
	if err != nil {
		if errors.Is(err, ringbuf.ErrClosed) {
			return nil, false
		}
		log.Errorf("ringbuf read error: %v", err)
		return nil, true
	}

	m.stats.read.Add(1)
	defer m.stats.timeBusy(time.Now())
	ev, be, ok := decodeRecord(record.RawSample)
	if !ok {
		log.Errorf("decode event: short record (%d bytes, want %d)", len(record.RawSample), bpfEventLen)
		return nil, true
	}
	ev.Timestamp = time.Now().UnixNano()

	if be.Type == bpfEventExec {
		m.noteExec(&ev, &be)
		return nil, true
	}
	if !m.eventTypeAllowed(ev.Type) {
		return nil, true
	}
	if !m.filterEvent(&ev, &be) && !m.isExecMapping(&ev, &be) {
		return nil, true
	}
	ev.Exe = m.exeOf(ev.PID, ev.ExeDev, ev.ExeIno)
	ev.ExecName = m.execs[ev.PID]
	m.stats.passed.Add(1)
	return &ev, true
}

// bpfEventLen is struct event's size (monitor.bpf.c): ebpf.BpfEvent, then bytes, start_time, ktime,
// file_dev.
const bpfEventLen = ebpf.BpfEventSize + 4*8

// decodeRecord decodes one ring-buffer record; false for a short one.
func decodeRecord(raw []byte) (ebpf.FileEvent, ebpf.BpfEvent, bool) {
	var be ebpf.BpfEvent
	if len(raw) < bpfEventLen || !ebpf.DecodeBpfEvent(raw, &be) {
		return ebpf.FileEvent{}, be, false
	}
	ev := be.ToFileEvent()
	decodeEventTail(raw[ebpf.BpfEventSize:], &ev)
	if ev.FileDev != 0 {
		ev.FileIno = be.Ino
	}
	if int(be.Probe) < len(probeNames) {
		ev.Hook = probeNames[be.Probe]
	}
	return ev, be, true
}

// decodeEventTail reads the fields after ebpf.BpfEvent. A negative Bytes is the call's -errno.
func decodeEventTail(tail []byte, ev *ebpf.FileEvent) {
	_, _ = binary.Decode(tail[0:8], binary.LittleEndian, &ev.Bytes)
	ev.StartTime = binary.LittleEndian.Uint64(tail[8:16])
	ev.KTime = binary.LittleEndian.Uint64(tail[16:24])
	ev.FileDev = binary.LittleEndian.Uint64(tail[24:32])
}

// probeNames is indexed by monitor.bpf.c's enum probe_id.
var probeNames = []string{"",
	"vfs_open", "vfs_read", "vfs_write", "vfs_readv", "vfs_copy_file_range", "do_splice", "__do_splice",
	"do_splice_direct", "splice_file_range", "do_sendfile", "splice_file_to_pipe", "vfs_iter_read",
	"io_read", "io_write", "security_mmap_file", "security_file_mprotect", "security_path_mknod",
	"security_inode_getattr", "security_inode_getxattr", "security_inode_listxattr",
	"security_unix_stream_connect", "security_unix_may_send", "security_file_permission",
	"security_file_truncate", "sched_process_exec", "vfs_mkdir", "vfs_rmdir", "vfs_unlink", "vfs_rename",
	"vfs_symlink", "vfs_link", "notify_change", "vfs_setxattr", "vfs_removexattr", "vfs_mknod",
	"vfs_readlink", "do_faccessat", "sys_enter_mmap", "vfs_rename_victim", handleOpenHook,
	"security_inode_set_acl", "security_inode_get_acl", "security_inode_remove_acl",
	"security_inode_file_getattr", "security_inode_file_setattr", "security_path_notify",
}

// handleOpenHook labels an open_by_handle_at's open (WithHandleOpens).
const handleOpenHook = "open_by_handle_at"

// renameVictimHook labels a rename's replaced inode, emitted only when it is the caller's own exe
// (trace_vfs_rename_victim, a second program on vfs_rename).
const (
	renameVictimHook = "vfs_rename_victim"
	fnVfsRename      = "vfs_rename"
)

// isExecMapping: a code mapping of a file outside every target, passed under RecordExecMappings.
// Kernel-path events only: the sys_enter_mmap twin names the file through a racy fd lookup.
func (m *Monitor) isExecMapping(ev *ebpf.FileEvent, be *ebpf.BpfEvent) bool {
	return m.execMaps.Load() && ev.Type == ebpf.EventMmap && ev.Prot&unix.PROT_EXEC != 0 && be.Dev != 0 &&
		filepath.IsAbs(ev.Path)
}

// noteExec names the new executable's inode. A path the mount table can't place (another mount
// namespace) is not recorded: exeOf's /proc lookup is the fallback.
func (m *Monitor) noteExec(ev *ebpf.FileEvent, be *ebpf.BpfEvent) {
	if ev.ExeIno == 0 || m.mounts == nil {
		return
	}
	if m.execs != nil {
		if len(m.execs) >= exeCacheMax {
			m.execs = make(map[uint32]string, exeCacheMax)
		}
		name := m.resolveRelativePath(ev.PID, ev.Dest)
		if filepath.IsAbs(name) {
			m.execs[ev.PID] = filepath.Clean(name)
		} else {
			delete(m.execs, ev.PID)
		}
	}
	p, ok := m.mounts.resolve(be.Dev, ev.Path, nil)
	if !ok {
		return
	}
	m.storeExe(exeKey{ev.ExeDev, ev.ExeIno}, p)
}

func (m *Monitor) storeExe(k exeKey, path string) {
	if m.exes == nil {
		return
	}
	if len(m.exes) >= exeCacheMax {
		m.exes = make(map[exeKey]string, exeCacheMax)
	}
	m.exes[k] = path
}

// exeOf is the path of the executable dev:ino, or "". The /proc fallback holds the exe through an
// O_PATH fd and keeps its path only when that inode is dev:ino: the pid may already be reused.
func (m *Monitor) exeOf(pid uint32, dev, ino uint64) string {
	if ino == 0 {
		return ""
	}
	k := exeKey{dev, ino}
	if p, ok := m.exes[k]; ok {
		return p
	}
	fd, err := unix.Open(fmt.Sprintf("/proc/%d/exe", pid), unix.O_PATH|unix.O_CLOEXEC, 0)
	if err != nil {
		return ""
	}
	defer unix.Close(fd)
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || ebpf.KernelDev(unix.Major(st.Dev), unix.Minor(st.Dev)) != dev || st.Ino != ino {
		return ""
	}
	p, err := os.Readlink(fmt.Sprintf("/proc/self/fd/%d", fd))
	if err != nil {
		return ""
	}
	m.storeExe(k, p)
	return p
}

// filterEvent completes ev's paths and reports whether it concerns a watch target. Every event on
// the system reaches it, so it must not touch the event's file: stat-ing other programs' files
// both costs a syscall per event and trips the daemon's guards on their protected ones.
func (m *Monitor) filterEvent(ev *ebpf.FileEvent, be *ebpf.BpfEvent) bool {
	kernelPath := be.Dev != 0
	if kernelPath {
		m.mapKernelPaths(ev, be.Dev)
	} else {
		ev.Path = m.resolveRelativePath(ev.PID, ev.Path)
		ev.Dest = m.resolveRelativePath(ev.PID, ev.Dest)
		m.resolveFDPath(ev)
	}

	if ev.Hook == renameVictimHook {
		return m.exeUnlinks && isOwnExe(ev)
	}

	// A kernel path names the object itself: only a symlink can lead into a target.
	if !kernelPath || be.Mode&syscall.S_IFMT == syscall.S_IFLNK {
		ev.Path = m.resolveSymlinkToTarget(ev.Path)
	}

	if m.inWatchPath(ev.Path, ev.Dest) {
		return m.targetEvent(ev, m.matchesFilter(ev))
	}
	if m.exeUnlinks && ev.Type == ebpf.EventDelete && isOwnExe(ev) {
		return true
	}

	hardlinkPath := m.hardlinkByInode(be.Dev, be.Ino, ev.Path)
	if hardlinkPath == "" {
		return m.taintedWrite(ev)
	}
	ev.Path = hardlinkPath
	return m.targetEvent(ev, m.matchesFilter(ev))
}

// isOwnExe: the kernel's key of the event's file is the acting process's exe key.
func isOwnExe(ev *ebpf.FileEvent) bool {
	return ev.FileIno != 0 && ev.FileIno == ev.ExeIno && ev.FileDev == ev.ExeDev
}

// mapKernelPaths rewrites the superblock-relative paths the BPF walk yields to absolute ones.
// Unmapped paths (a mount outside this namespace) are left as they are.
func (m *Monitor) mapKernelPaths(ev *ebpf.FileEvent, dev uint32) {
	if m.mounts == nil {
		return
	}
	if p, ok := m.mounts.resolve(dev, ev.Path, m.matchesAnyTarget); ok {
		ev.Path = p
	}
	switch ev.Type {
	case ebpf.EventRename, ebpf.EventHardlink:
		if p, ok := m.mounts.resolve(dev, ev.Dest, m.matchesAnyTarget); ok {
			ev.Dest = p
		}
	case ebpf.EventSymlink:
		// Dest is the link body; a relative one is relative to the link's directory.
		if ev.Dest != "" && !filepath.IsAbs(ev.Dest) {
			ev.Dest = filepath.Join(filepath.Dir(ev.Path), ev.Dest)
		}
	}
}

// pathInfo returns the cached EvalSymlinks resolution for path. Nil-safe: a Monitor without a
// cache computes each time.
func (m *Monitor) pathInfo(path string) pathCacheEntry {
	if m.paths != nil {
		if e, ok := m.paths.lookup(path); ok {
			return e
		}
	}
	e := pathCacheEntry{resolved: evalSymlinksOrEmpty(path), at: time.Now()}
	if m.paths != nil {
		m.paths.store(path, e)
	}
	return e
}

func evalSymlinksOrEmpty(path string) string {
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		return ""
	}
	return resolved
}

// hardlinkByInode returns the watched path sharing the event's inode, or "". Only an inode the
// kernel reported as a watched one is lstat'd, to confirm it: inode numbers repeat across
// filesystems, and across btrfs subvolumes of one superblock. The watched name must still be that
// inode too: one renamed out of the target, or unlinked with its number reused, is no hardlink.
func (m *Monitor) hardlinkByInode(dev uint32, ino uint64, path string) string {
	if ino == 0 || path == "" {
		return ""
	}
	for _, w := range m.watchInodes[ino] {
		if w.sdev != 0 && w.sdev != dev {
			continue
		}
		if sameInode(path, ino, w.stDev) && sameInode(w.path, ino, w.stDev) {
			return w.path
		}
	}
	return ""
}

func sameInode(path string, ino, dev uint64) bool {
	var s syscall.Stat_t
	return syscall.Lstat(path, &s) == nil && s.Ino == ino && s.Dev == dev
}

func (m *Monitor) resolveRelativePath(pid uint32, path string) string {
	if path == "" || path[0] == '/' {
		return path
	}
	cwd, err := os.Readlink(fmt.Sprintf("/proc/%d/cwd", pid))
	if err != nil {
		return path
	}
	return filepath.Join(cwd, path)
}

func (m *Monitor) resolveFDPath(ev *ebpf.FileEvent) {
	if ev.Type != ebpf.EventMmap {
		return
	}
	if ev.Path != "" {
		return
	}

	path := fmt.Sprintf("/proc/%d/fd/%d", ev.PID, ev.FD)
	target, err := os.Readlink(path)
	if err != nil {
		return
	}
	ev.Path = target
}

func (m *Monitor) inWatchPath(path, dest string) bool {
	if path != "" && m.matchesAnyTarget(path) {
		return true
	}
	return dest != "" && m.matchesAnyTarget(dest)
}

func (m *Monitor) matchesAnyTarget(p string) bool {
	for _, t := range m.targets {
		if t.File != "" {
			if p == t.File || strings.HasSuffix(p, "/"+t.File) {
				return true
			}
		} else {
			if p == t.Dir || strings.HasPrefix(p, t.Dir+"/") {
				return true
			}
		}
	}
	return false
}

// matchesFilter: a rename or hard link from outside into a target matches by its destination, the
// side the guard judges it on.
func (m *Monitor) matchesFilter(ev *ebpf.FileEvent) bool {
	if m.matchesPath(ev.Path) {
		return true
	}
	return (ev.Type == ebpf.EventRename || ev.Type == ebpf.EventHardlink) && m.matchesPath(ev.Dest)
}

func (m *Monitor) matchesPath(p string) bool {
	if p == "" {
		return false
	}
	for _, t := range m.targets {
		if m.matchTarget(p, t) {
			return true
		}
	}
	return false
}

func (m *Monitor) matchTarget(path string, t ebpf.Target) bool {
	if !t.IsDir {
		return path == t.File || strings.HasSuffix(path, "/"+t.File)
	}
	if !m.isWithinDir(path, t.Dir) {
		return false
	}
	if m.recursive && m.depth == 0 {
		return true
	}
	if !m.recursive {
		return m.matchDirectChildren(path, t.Dir)
	}
	return m.matchRecursiveDepth(path, t.Dir)
}

func (m *Monitor) matchDirectChildren(path, dir string) bool {
	rel, err := filepath.Rel(dir, path)
	if err != nil {
		return false
	}
	return rel == "." || !strings.Contains(rel, string(filepath.Separator))
}

func (m *Monitor) matchRecursiveDepth(path, dir string) bool {
	rel, err := filepath.Rel(dir, path)
	if err != nil {
		return false
	}
	depth := 0
	if rel != "." {
		depth = len(strings.Split(rel, string(filepath.Separator)))
	}
	return depth <= m.depth
}

func (m *Monitor) eventTypeAllowed(et ebpf.EventType) bool {
	types := m.eventTypes.Load().([]ebpf.EventType)
	return slices.Contains(types, et)
}

func (m *Monitor) isWithinDir(path, dir string) bool {
	return path == dir || strings.HasPrefix(path, dir+"/")
}

func (m *Monitor) populateWatchInodes() {
	for _, t := range m.targets {
		if !t.IsDir {
			m.addInode(t.Path)
		} else {
			m.scanDirInodes(t.Dir, 0)
		}
	}
}

func (m *Monitor) addInode(path string) {
	var s syscall.Stat_t
	if err := syscall.Stat(path, &s); err != nil {
		return
	}
	w := watchedInode{path: path, stDev: s.Dev}
	if m.mounts != nil {
		if resolved, err := filepath.EvalSymlinks(path); err == nil {
			w.sdev = m.mounts.devOf(resolved)
		}
	}
	m.watchInodes[s.Ino] = append(m.watchInodes[s.Ino], w)
}

func (m *Monitor) scanDirInodes(dir string, currentDepth int) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, entry := range entries {
		fullPath := filepath.Join(dir, entry.Name())
		if entry.IsDir() {
			if !m.recursive {
				continue
			}
			if m.depth > 0 && currentDepth+1 > m.depth {
				continue
			}
			m.scanDirInodes(fullPath, currentDepth+1)
			continue
		}
		m.addInode(fullPath)
	}
}

// resolveSymlinkToTarget rewrites an event path that is a symlink resolving into a watched target;
// others are returned unchanged. EvalSymlinks is cached.
func (m *Monitor) resolveSymlinkToTarget(path string) string {
	if path == "" || m.matchesAnyTarget(path) {
		return path
	}
	if resolved := m.pathInfo(path).resolved; resolved != "" && m.matchesAnyTarget(resolved) {
		return resolved
	}
	return path
}

func (m *Monitor) Stop() {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.stopped {
		return
	}
	m.stopped = true
	close(m.done)
	m.cleanup()
}

func (m *Monitor) cleanup() {
	for _, l := range m.links {
		l.Close()
	}
	m.links = nil
	m.finalDrops, m.finalLineageDrops = m.readDrops()
	m.finalOwn = m.readOwn()
	m.finalOwnPID = m.readOwnPID()
	m.objs.Close()
}
