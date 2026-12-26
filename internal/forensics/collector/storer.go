package collector

import (
	"context"
	"sync/atomic"

	log "github.com/sirupsen/logrus"

	"github.com/Virgula0/app-listener/internal/forensics"
)

const (
	// storeBacklog bounds batches waiting for the store: a minute's stall at the flushEvery cadence,
	// or 65k rows of a burst, so an fsync or the minute's analysis holding the connection never
	// stops the writer draining the queue.
	storeBacklog = 256
	// mergeRows bounds one Append: batches waiting together are stored in one transaction.
	mergeRows = 16 * batchSize
)

// storeBatch is rows for segment seg, or a barrier (done) the storer closes once every batch
// sent before it is stored.
type storeBatch struct {
	seg  int64
	recs []forensics.Record
	done chan struct{}
}

// storer appends the writer's batches, merging those waiting into one transaction. Rows that find
// the backlog full (full) or that the store refuses (refused) count as drops.
type storer struct {
	in            chan storeBatch
	exited        chan struct{}
	store         func(ctx context.Context, segment int64, recs []forensics.Record) error
	full, refused atomic.Int64
	// Storer goroutine only: appendErrs, and held (a batch taken but not merged).
	appendErrs int
	held       *storeBatch
}

func newStorer(store func(context.Context, int64, []forensics.Record) error) *storer {
	s := &storer{in: make(chan storeBatch, storeBacklog), exited: make(chan struct{}), store: store}
	go s.run()
	return s
}

// send queues recs for seg without waiting; a full backlog drops them.
func (s *storer) send(seg int64, recs []forensics.Record) {
	if len(recs) == 0 {
		return
	}
	select {
	case s.in <- storeBatch{seg: seg, recs: recs}:
	default:
		s.full.Add(int64(len(recs)))
	}
}

// wait returns once every batch sent before it is stored (a rotation seals after it).
func (s *storer) wait() {
	done := make(chan struct{})
	s.in <- storeBatch{done: done}
	<-done
}

// close stores what is queued and stops the storer.
func (s *storer) close() {
	close(s.in)
	<-s.exited
}

func (s *storer) run() {
	defer close(s.exited)
	for {
		b, ok := s.take()
		if !ok {
			return
		}
		if b.done != nil {
			close(b.done)
			continue
		}
		s.append(b.seg, s.merge(b))
	}
}

func (s *storer) take() (storeBatch, bool) {
	if s.held != nil {
		b := *s.held
		s.held = nil
		return b, true
	}
	b, ok := <-s.in
	return b, ok
}

// merge adds the batches already waiting for b's segment to b's rows; the first it can't merge (a
// barrier, another segment's) is held for the next round.
func (s *storer) merge(b storeBatch) []forensics.Record {
	recs := b.recs
	for len(recs) < mergeRows {
		select {
		case more, ok := <-s.in:
			if !ok {
				return recs
			}
			if more.done != nil || more.seg != b.seg {
				s.held = &more
				return recs
			}
			recs = append(recs, more.recs...)
		default:
			return recs
		}
	}
	return recs
}

func (s *storer) append(seg int64, recs []forensics.Record) {
	if err := s.store(context.Background(), seg, recs); err != nil {
		s.refused.Add(int64(len(recs)))
		s.appendErrs++
		if s.appendErrs == 1 || s.appendErrs%100 == 0 {
			log.Warnf("forensics: segment %d: %d record(s) not stored: %v", seg, len(recs), err)
		}
	}
}
