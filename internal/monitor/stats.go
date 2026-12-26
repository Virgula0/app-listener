package monitor

import (
	"os"
	"sync/atomic"
	"time"

	cilium "github.com/cilium/ebpf"
	"github.com/cilium/ebpf/ringbuf"
	log "github.com/sirupsen/logrus"
	"golang.org/x/sys/unix"
)

// ReaderStats is what the event ring's reader did since NewMonitor: records read, those passed to
// Events, and the time it spent processing records and blocked handing them to a slow consumer. A
// reader busy or blocked is one not draining the ring: the kernel drops what doesn't fit (Drops).
// Own is this process's events, skipped in the kernel before they reach the ring.
type ReaderStats struct {
	Read, Own, Passed uint64
	Busy, Blocked     time.Duration
}

type readerStats struct {
	read, passed  atomic.Uint64
	busy, blocked atomic.Int64
}

func (s *readerStats) timeBusy(from time.Time) { s.busy.Add(int64(time.Since(from))) }

// Stats returns the event reader's counts so far.
func (m *Monitor) Stats() ReaderStats {
	s := &m.stats
	return ReaderStats{Read: s.read.Load(), Own: m.ownSkipped(), Passed: s.passed.Load(),
		Busy: time.Duration(s.busy.Load()), Blocked: time.Duration(s.blocked.Load())}
}

func (m *Monitor) ownSkipped() uint64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.stopped {
		return m.finalOwn
	}
	return m.readOwn()
}

func (m *Monitor) readOwn() uint64 {
	var n uint64
	if v := m.objs.OwnSkipped; v != nil {
		if err := v.Get(&n); err != nil {
			log.Warnf("monitor: reading the own-event count: %v", err)
			return 0
		}
	}
	return n
}

// OwnPID is this process's pid as the kernel reports it in every event (the init pid namespace's,
// which getpid() inside a container is not); 0 until one of its own events was skipped.
func (m *Monitor) OwnPID() uint32 {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.stopped {
		return m.finalOwnPID
	}
	return m.readOwnPID()
}

func (m *Monitor) readOwnPID() uint32 {
	var pid uint32
	if v := m.objs.OwnKernelTgid; v != nil {
		if err := v.Get(&pid); err != nil {
			log.Warnf("monitor: reading this process's kernel pid: %v", err)
			return 0
		}
	}
	return pid
}

// setOwn names this process to the kernel by its pid namespace and its pid there: the tgid BPF
// reads is the init namespace's, which getpid() inside a container is not. Unset (a warning, own
// events then reach the reader) when the namespace can't be read.
func setOwn(spec *cilium.CollectionSpec) {
	var st unix.Stat_t
	if err := unix.Stat("/proc/self/ns/pid", &st); err != nil {
		log.Warnf("monitor: this process's own events will be reported: reading its pid namespace: %v", err)
		return
	}
	// bpf_get_ns_current_pid_tgid compares the kernel's dev_t (MKDEV), not stat's encoding.
	dev := uint64(unix.Major(st.Dev))<<20 | uint64(unix.Minor(st.Dev))
	for name, v := range map[string]any{MonitorVarOwnNsDev: dev, MonitorVarOwnNsIno: st.Ino,
		MonitorVarOwnTgid: uint32(os.Getpid())} { //nolint:gosec // a pid
		vs, ok := spec.Variables[name]
		if !ok {
			log.Warnf("monitor: this process's own events will be reported: the object lacks %s", name)
			return
		}
		if err := vs.Set(v); err != nil {
			log.Warnf("monitor: this process's own events will be reported: setting %s: %v", name, err)
			return
		}
	}
}

// pumpEvents is ebpf.PumpRingbuf for the event ring, timing the hand-off to Events.
func (m *Monitor) pumpEvents(rd *ringbuf.Reader) {
	defer rd.Close()
	for {
		ev, ok := m.readEvent(rd)
		if !ok {
			return
		}
		if ev == nil {
			continue
		}
		start := time.Now()
		select {
		case m.events <- *ev:
		case <-m.done:
			return
		}
		m.stats.blocked.Add(int64(time.Since(start)))
	}
}
