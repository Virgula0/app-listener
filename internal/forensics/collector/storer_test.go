package collector

import (
	"context"
	"sync"
	"testing"

	"github.com/Virgula0/app-listener/internal/forensics"
)

type stallStore struct {
	gate  chan struct{}
	mu    sync.Mutex
	calls int
	rows  int
}

func (s *stallStore) append(_ context.Context, _ int64, recs []forensics.Record) error {
	<-s.gate
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls++
	s.rows += len(recs)
	return nil
}

// A stalled store (an fsync, the analysis holding the connection) never blocks the writer: its
// batches wait, nothing is lost, and those waiting together are stored in fewer transactions.
func TestStorer_StallKeepsBatchesAndMerges(t *testing.T) {
	st := &stallStore{gate: make(chan struct{})}
	s := newStorer(st.append)
	const batches = 100
	for range batches {
		s.send(1, make([]forensics.Record, 10))
	}
	close(st.gate)
	s.wait()
	st.mu.Lock()
	calls, rows := st.calls, st.rows
	st.mu.Unlock()
	if rows != batches*10 || s.full.Load() != 0 {
		t.Fatalf("stored %d rows, %d dropped: want all %d", rows, s.full.Load(), batches*10)
	}
	if calls > 3 {
		t.Fatalf("%d appends for %d waiting batches: want them merged", calls, batches)
	}
	s.close()
}

// Past the backlog the writer still doesn't wait: the rows count as drops. A barrier returns only
// once what preceded it is stored, and batches of two segments are never merged.
func TestStorer_FullBacklogDropsAndBarrier(t *testing.T) {
	st := &stallStore{gate: make(chan struct{})}
	segs := map[int64]int{}
	var mu sync.Mutex
	s := newStorer(func(ctx context.Context, seg int64, recs []forensics.Record) error {
		mu.Lock()
		segs[seg] += len(recs)
		mu.Unlock()
		return st.append(ctx, seg, recs)
	})
	for i := range storeBacklog + 10 {
		s.send(int64(1+i%2), make([]forensics.Record, 1))
	}
	// The storer holds up to two batches out of the channel (one being stored, one of the next segment).
	if s.full.Load() < 8 {
		t.Fatalf("%d rows dropped past a full backlog, want at least 8", s.full.Load())
	}
	close(st.gate)
	s.wait()
	mu.Lock()
	defer mu.Unlock()
	if got := int64(segs[1]+segs[2]) + s.full.Load(); got != storeBacklog+10 {
		t.Fatalf("stored %v + dropped %d, want %d in all", segs, s.full.Load(), storeBacklog+10)
	}
	if st.calls < 2 {
		t.Fatalf("%d appends: two segments' batches were merged", st.calls)
	}
	s.close()
}
