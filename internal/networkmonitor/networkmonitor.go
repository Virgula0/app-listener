package networkmonitor

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"

	cilium "github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"
	log "github.com/sirupsen/logrus"

	"github.com/Virgula0/app-listener/internal/guard"
	ebpf "github.com/Virgula0/app-listener/internal/infrastructure"
)

const attachTracepoint = "tracepoint"

// BinaryEntry identifies a binary the network monitor keys on. It is the
// shared infrastructure type; this alias keeps the public API unchanged.
type BinaryEntry = ebpf.BinaryEntry

// ComputeBinaryEntry hashes a binary and derives its comm.
var ComputeBinaryEntry = ebpf.ComputeBinaryEntry

type NetworkMonitor struct {
	objs   NetMonObjects
	links  []link.Link
	events chan ebpf.NetEvent
	done   chan struct{}
	mu     sync.Mutex
	stop   bool

	binaries     []BinaryEntry
	ownPID       int
	eventTypes   atomic.Value
	hasMulticall bool // a watched binary is a uutils applet: the exec tagger must attach
	degraded     []string
	finalDrops   uint64 // the loss count read at cleanup, after the probes detached
}

// Option configures NewNetworkMonitor.
type Option func(*options)

type options struct {
	watchCapacity uint32
	tainted       *cilium.Map
}

// WithWatchCapacity sizes the watched-exe table (WatchExe) to n entries instead of the object's 64.
func WithWatchCapacity(n uint32) Option { return func(o *options) { o.watchCapacity = n } }

// WithTaintedPIDs also reports every process in m, the guard's guard_tainted_pids
// (guard.TaintedPIDsMap): a reader of guarded content is reported from its first call, before
// WatchExe can add its exe. The probes only look m up; the caller keeps and closes it.
func WithTaintedPIDs(m *cilium.Map) Option { return func(o *options) { o.tainted = m } }

func NewNetworkMonitor(binaries []BinaryEntry, opts ...Option) (*NetworkMonitor, error) {
	if err := rlimit.RemoveMemlock(); err != nil {
		log.Warnf("failed to remove memlock rlimit: %v", err)
	}
	var o options
	for _, opt := range opts {
		opt(&o)
	}

	m := &NetworkMonitor{
		events:   make(chan ebpf.NetEvent, 1024),
		done:     make(chan struct{}),
		binaries: binaries,
		ownPID:   os.Getpid(),
	}
	m.eventTypes.Store(ebpf.NetEventTypes())

	spec, err := loadSpec(o)
	if err != nil {
		return nil, err
	}
	var objs NetMonObjects
	if err := spec.LoadAndAssign(&objs, loadOptions(o)); err != nil {
		return nil, fmt.Errorf("loading BPF objects: %w", err)
	}
	m.objs = objs

	if err := m.populateMaps(); err != nil {
		m.cleanup()
		return nil, fmt.Errorf("populating BPF maps: %w", err)
	}

	attachments := []struct {
		prog *cilium.Program
		typ  string
		opts any
	}{
		{objs.TraceConnect, attachTracepoint, "syscalls/sys_enter_connect"},
		{objs.TraceBind, attachTracepoint, "syscalls/sys_enter_bind"},
		{objs.TraceListen, attachTracepoint, "syscalls/sys_enter_listen"},
		{objs.TraceAccept, attachTracepoint, "syscalls/sys_enter_accept"},
		{objs.TraceAccept4, attachTracepoint, "syscalls/sys_enter_accept4"},
		{objs.TraceSendto, attachTracepoint, "syscalls/sys_enter_sendto"},
		{objs.TraceRecvfrom, attachTracepoint, "syscalls/sys_enter_recvfrom"},
		{objs.TraceSendmsg, attachTracepoint, "syscalls/sys_enter_sendmsg"},
		{objs.TraceSendmmsg, attachTracepoint, "syscalls/sys_enter_sendmmsg"},
		{objs.TraceRecvmsg, attachTracepoint, "syscalls/sys_enter_recvmsg"},
		{objs.TraceClose, attachTracepoint, "syscalls/sys_enter_close"},
		{objs.TraceInetCskAccept, "kretprobe", "inet_csk_accept"},
	}

	for _, a := range attachments {
		var l link.Link
		var err error

		switch a.typ {
		case attachTracepoint:
			parts := strings.SplitN(a.opts.(string), "/", 2)
			l, err = link.Tracepoint(parts[0], parts[1], a.prog, nil)
		case "kretprobe":
			l, err = link.Kretprobe(a.opts.(string), a.prog, nil)
		}

		if err != nil {
			log.Warnf("skipping %s/%v: %v", a.typ, a.opts, err)
			name := a.opts.(string)
			m.degraded = append(m.degraded, name[strings.LastIndexByte(name, '/')+1:])
			continue
		}
		m.links = append(m.links, l)
	}

	probes := len(m.links)
	if err := m.attachMulticallTagger(); err != nil {
		m.cleanup()
		return nil, err
	}

	log.Infof("network monitor created \u2014 %d/%d probes/tracepoints attached, watching: %s",
		probes, len(attachments), ebpf.BinariesSummary(binaries))
	return m, nil
}

func loadSpec(o options) (*cilium.CollectionSpec, error) {
	spec, err := LoadNetMon()
	if err != nil {
		return nil, fmt.Errorf("reading embedded BPF objects: %w", err)
	}
	if o.watchCapacity > 0 {
		spec.Maps[NetMonMapWatchExeInodes].MaxEntries = o.watchCapacity
	}
	if o.tainted != nil {
		// A replacement must match the spec exactly: take the live map's size and flags.
		ts := spec.Maps[NetMonMapTaintedTgids]
		ts.MaxEntries, ts.Flags = o.tainted.MaxEntries(), o.tainted.Flags()
	}
	return spec, nil
}

func loadOptions(o options) *cilium.CollectionOptions {
	if o.tainted == nil {
		return nil
	}
	return &cilium.CollectionOptions{MapReplacements: map[string]*cilium.Map{NetMonMapTaintedTgids: o.tainted}}
}

func (m *NetworkMonitor) populateMaps() error {
	putBtrfsLayout(&m.objs, m.binaries)
	for _, b := range m.binaries {
		ik, err := statInodeKey(b.Path)
		if err != nil {
			log.Warnf("cannot stat binary %s: %v \u2014 it will not be reported", b.Path, err)
			continue
		}
		key, err := m.watchKey(b.Path, ik)
		if err != nil {
			return err
		}
		if err := m.objs.WatchExeInodes.Put(key, uint8(1)); err != nil {
			return fmt.Errorf("storing exe inode for %s: %w", b.Path, err)
		}
	}
	return nil
}

// putBtrfsLayout lets inode_dev key a btrfs executable by subvolume, as stat does. Without it a
// btrfs binary never matches its watch row, so it is not reported: a warning, observe-only.
func putBtrfsLayout(objs *NetMonObjects, binaries []BinaryEntry) {
	l, err := ebpf.ResolveBtrfsLayout()
	if err != nil {
		paths := make([]string, len(binaries))
		for i, b := range binaries {
			paths[i] = b.Path
		}
		if p := ebpf.FirstOnBtrfs(paths); p != "" {
			log.Warnf("%s is on btrfs, but the kernel's BTF does not describe btrfs: %v \u2014 "+
				"it will not be reported", p, err)
		}
		return
	}
	v := NetMonBtrfsLayout{Valid: l.Valid, InodeRoot: l.InodeRoot, InodeVfs: l.InodeVfs, RootAnonDev: l.RootAnonDev}
	if err := objs.BtrfsLayout.Put(uint32(0), v); err != nil {
		log.Warnf("network monitor: storing the btrfs layout: %v", err)
	}
}

// watchKey is ik for a single binary, and for a uutils applet ik tagged with the applet the kernel
// attests at exec (its name table registered first), so its siblings are not reported as it. A
// multicall without applet identity keeps the plain key: observe-only, so it is a warning.
func (m *NetworkMonitor) watchKey(path string, ik *NetMonInodeKey) (*NetMonInodeKey, error) {
	file := guard.GuardInodeKey{Dev: ik.Dev, Ino: ik.Ino}
	exe, err := guard.ExeKey(path, nil, file)
	if err != nil {
		log.Warnf("%v \u2014 watching it by its inode: every program it runs may be reported as %s",
			err, path)
		return ik, nil
	}
	if !exe.Tagged() {
		return ik, nil
	}
	if err := m.syncMulticall(file); err != nil {
		return nil, fmt.Errorf("registering multicall binary %s: %w", path, err)
	}
	return &NetMonInodeKey{Dev: exe.Dev, Ino: exe.Ino}, nil
}

// syncMulticall writes the multicall inode's applet name table, then its presence row.
func (m *NetworkMonitor) syncMulticall(file guard.GuardInodeKey) error {
	tags, err := guard.MulticallNameTags(file)
	if err != nil {
		return err
	}
	exe := NetMonInodeKey{Dev: file.Dev, Ino: file.Ino}
	for name, tag := range tags {
		k := NetMonMcNameKey{Exe: exe}
		for i := 0; i < len(name) && i < len(k.Name)-1; i++ {
			k.Name[i] = int8(name[i]) //nolint:gosec // applet names are ASCII (validAppletName)
		}
		if err := m.objs.McMulticallNames.Put(k, tag); err != nil {
			return fmt.Errorf("writing multicall applet %s: %w", name, err)
		}
	}
	m.hasMulticall = true
	return m.objs.McMulticall.Put(exe, uint32(1))
}

// attachMulticallTagger attaches the applet attestation (mc_tag.h) when a watched binary is a uutils
// applet. Required then: without it every process of that multicall keys as MC_TAG_NONE and the
// watched applet would silently never be reported.
func (m *NetworkMonitor) attachMulticallTagger() error {
	if !m.hasMulticall {
		return nil
	}
	for _, p := range []*cilium.Program{m.objs.NetmExecApplet, m.objs.NetmSchedFork} {
		l, err := link.AttachTracing(link.TracingOptions{Program: p})
		if err != nil {
			return fmt.Errorf("attaching multicall applet tagger: %w \u2014 a watched uutils applet "+
				"cannot be told apart from its siblings on this kernel", err)
		}
		m.links = append(m.links, l)
	}
	return nil
}

// WatchExe adds a kernel exe key (inode_dev encoding, no applet tag) to the running probes'
// table: that exe's next socket call is reported. No path, so an exe no name reaches (memfd,
// unlinked) is watched too. A multicall file's applets all report as it: no applet table is written.
func (m *NetworkMonitor) WatchExe(dev, ino uint64) error {
	return m.objs.WatchExeInodes.Put(&NetMonInodeKey{Dev: dev, Ino: ino}, uint8(1))
}

// Degraded names the probes NewNetworkMonitor could not attach ("sys_enter_connect").
func (m *NetworkMonitor) Degraded() []string { return slices.Clone(m.degraded) }

// Drops is how many events the probes lost to a full ring buffer since NewNetworkMonitor; once
// stopped, the count at Stop.
func (m *NetworkMonitor) Drops() uint64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.stop {
		return m.finalDrops
	}
	return m.readDrops()
}

func (m *NetworkMonitor) readDrops() uint64 {
	if m.objs.RingbufDrops == nil {
		return 0
	}
	var n uint64
	if err := m.objs.RingbufDrops.Get(&n); err != nil {
		log.Warnf("network monitor: reading the ring buffer loss count: %v", err)
		return 0
	}
	return n
}

func statInodeKey(path string) (*NetMonInodeKey, error) {
	dev, ino, err := ebpf.StatInode(path)
	if err != nil {
		return nil, err
	}
	return &NetMonInodeKey{
		Dev: dev,
		Ino: ino,
	}, nil
}

func (m *NetworkMonitor) Events() <-chan ebpf.NetEvent {
	return m.events
}

func (m *NetworkMonitor) SetEventTypes(types []ebpf.NetEventType) {
	if len(types) > 0 {
		m.eventTypes.Store(types)
	}
}

func (m *NetworkMonitor) Start() error {
	rd, err := ringbuf.NewReader(m.objs.Rb)
	if err != nil {
		m.cleanup()
		return fmt.Errorf("ringbuf reader: %w", err)
	}

	log.Infof("network monitor started \u2014 watching %d binaries", len(m.binaries))
	go ebpf.PumpRingbuf(rd, m.readEvent, m.events, m.done)
	return nil
}

// netMonRecord is networkmonitor.bpf.c's struct net_event: the shared NetRecord prefix (the
// network guard's layout too) plus the monitor's appended fields.
type netMonRecord struct {
	ebpf.NetRecord
	ExeDev    uint64
	ExeIno    uint64
	StartTime uint64
	KTime     uint64
}

var netMonRecordLen = binary.Size(netMonRecord{})

func (m *NetworkMonitor) readEvent(rd *ringbuf.Reader) (*ebpf.NetEvent, bool) {
	record, err := rd.Read()
	if err != nil {
		if errors.Is(err, ringbuf.ErrClosed) {
			return nil, false
		}
		log.Errorf("ringbuf read error: %v", err)
		return nil, true
	}

	var be netMonRecord
	if err := binary.Read(bytes.NewReader(record.RawSample), binary.LittleEndian, &be); err != nil {
		log.Errorf("decode net event: %v", err)
		return nil, true
	}
	query := dnsTailName(record.RawSample[netMonRecordLen:])

	if int(be.PID) == m.ownPID {
		return nil, true
	}

	ev := be.Event()
	ev.ExeDev, ev.ExeIno = be.ExeDev, be.ExeIno
	ev.StartTime, ev.KTime = be.StartTime, be.KTime
	ev.DNSQuery = query

	if !m.eventTypeAllowed(ev.Type) {
		return nil, true
	}

	return &ev, true
}

func (m *NetworkMonitor) eventTypeAllowed(et ebpf.NetEventType) bool {
	types := m.eventTypes.Load().([]ebpf.NetEventType)
	return slices.Contains(types, et)
}

func (m *NetworkMonitor) Stop() {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.stop {
		return
	}
	m.stop = true
	close(m.done)
	m.cleanup()
}

func (m *NetworkMonitor) cleanup() {
	for _, l := range m.links {
		l.Close()
	}
	m.links = nil
	m.finalDrops = m.readDrops()
	m.objs.Close()
}
