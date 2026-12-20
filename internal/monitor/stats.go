package monitor

import (
	"sync/atomic"
	"time"

	"github.com/cilium/ebpf/ringbuf"
)

// ReaderStats is what the event ring's reader did since NewMonitor: records read, those of this
// process (never reported), those passed to Events, and the time it spent processing records and
// blocked handing them to a slow consumer. A reader busy or blocked is one not draining the ring:
// the kernel drops what doesn't fit (Drops).
type ReaderStats struct {
	Read, Own, Passed uint64
	Busy, Blocked     time.Duration
}

type readerStats struct {
	read, own, passed atomic.Uint64
	busy, blocked     atomic.Int64
}

func (s *readerStats) timeBusy(from time.Time) { s.busy.Add(int64(time.Since(from))) }

// Stats returns the event reader's counts so far.
func (m *Monitor) Stats() ReaderStats {
	s := &m.stats
	return ReaderStats{Read: s.read.Load(), Own: s.own.Load(), Passed: s.passed.Load(),
		Busy: time.Duration(s.busy.Load()), Blocked: time.Duration(s.blocked.Load())}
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
