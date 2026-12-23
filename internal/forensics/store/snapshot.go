package store

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/Virgula0/app-listener/internal/forensics"
	"github.com/Virgula0/app-listener/internal/forensics/model"
)

// Snapshot is what `model train` learns from: a dataset's baseline segments up to a sealed one.
type Snapshot struct {
	// Hash is the full chain hash of the segment it was asked by.
	Hash    string
	Dataset string
	Config  DatasetConfig
	// Segments are the baseline ones, oldest first; Drops and Degraded in them still apply.
	Segments []Segment
	rows     []segmentRow
}

// Collected is the time the baseline recorded, gaps between its segments left out.
func (s *Snapshot) Collected() time.Duration {
	var d time.Duration
	for i := range s.Segments {
		d += s.Segments[i].End.Sub(s.Segments[i].Start)
	}
	return d
}

// At is the wall time (ns) by which share (0..1) of the collected time had passed.
func (s *Snapshot) At(share float64) int64 {
	left := time.Duration(share * float64(s.Collected()))
	for i := range s.Segments {
		g := &s.Segments[i]
		if d := g.End.Sub(g.Start); left > d && i < len(s.Segments)-1 {
			left -= d
			continue
		}
		return g.Start.Add(left).UnixNano()
	}
	return 0
}

// SnapshotStore reads snapshots. The rows SnapshotRecords hands out are only trustworthy once it
// returned nil: a caller keeps nothing derived from them before that.
type SnapshotStore interface {
	// Snapshot resolves a sealed segment's hash (or >= 8 hex of it) and checks every MAC and
	// chain link up to it; ErrNotFound when none matches.
	Snapshot(ctx context.Context, ref string) (*Snapshot, error)
	// FindSnapshot also takes a dataset's name or id, for its newest sealed segment. What is stored
	// is a hash: resolve that with Snapshot, which no dataset name can answer for.
	FindSnapshot(ctx context.Context, ref string) (*Snapshot, error)
	// SnapshotRecords calls fn with the baseline's rows in id order, hashing them as they are
	// read; ErrIntegrity when they are not what was sealed.
	SnapshotRecords(ctx context.Context, snap *Snapshot, fn func([]forensics.Record) error) error
	// Hasher is the install's object id hasher.
	Hasher() *model.Hasher
}

var _ SnapshotStore = (*DB)(nil)

func (s *DB) Hasher() *model.Hasher { return model.NewHasher(s.key) }

// snapshotSegment is the one sealed segment whose hash starts with ref.
func (s *DB) snapshotSegment(ctx context.Context, ref string) (segmentRow, error) {
	if !isHashRef(ref) {
		return segmentRow{}, fmt.Errorf("snapshot %q (want %d or more hex digits of a segment hash): %w", ref, minHashRef,
			ErrNotFound)
	}
	rows, err := s.db.QueryContext(ctx, `SELECT `+segmentCols+` FROM segments
		WHERE sealed = 1 AND substr(lower(hex(hash)), 1, ?) = lower(?)`, len(ref), ref)
	if err != nil {
		return segmentRow{}, err
	}
	defer rows.Close()
	var found []segmentRow
	for rows.Next() {
		g, err := scanSegment(rows)
		if err != nil {
			return segmentRow{}, err
		}
		found = append(found, g)
	}
	switch {
	case rows.Err() != nil:
		return segmentRow{}, rows.Err()
	case len(found) == 0:
		return segmentRow{}, fmt.Errorf("snapshot %q: %w", ref, ErrNotFound)
	case len(found) > 1:
		return segmentRow{}, fmt.Errorf("snapshot %q matches %d segments: give more of the hash", ref, len(found))
	}
	return found[0], nil
}

func (s *DB) Snapshot(ctx context.Context, ref string) (*Snapshot, error) {
	last, err := s.snapshotSegment(ctx, ref)
	if err != nil {
		return nil, err
	}
	d, err := s.verifiedDataset(ctx, s.db, last.dataset)
	if err != nil {
		return nil, err
	}
	segs, err := datasetSegments(ctx, s.db, last.dataset)
	if err != nil {
		return nil, err
	}
	snap := &Snapshot{Hash: hex.EncodeToString(last.hash), Dataset: d.id, Config: d.cfg}
	expected := d.anchor
	for i := range segs {
		g := &segs[i]
		if err := s.checkLink(g, expected); err != nil {
			return nil, err
		}
		expected = g.hash
		if g.phase == PhaseBaseline {
			if g.prunedMAC != nil {
				return nil, fmt.Errorf("%w: segment %d: a pruned baseline", ErrIntegrity, g.id)
			}
			snap.rows, snap.Segments = append(snap.rows, *g), append(snap.Segments, g.public())
		}
		if g.id == last.id {
			break
		}
	}
	if !bytes.Equal(expected, last.hash) {
		return nil, fmt.Errorf("%w: segment %d is not in its dataset's chain", ErrIntegrity, last.id)
	}
	if len(snap.rows) == 0 {
		return nil, errors.New("the snapshot has no baseline segment to learn from")
	}
	return snap, nil
}

func (s *DB) FindSnapshot(ctx context.Context, ref string) (*Snapshot, error) {
	ids, err := s.datasetIDs(ctx, ref)
	switch {
	case err != nil:
		return nil, err
	case len(ids) > 1:
		return nil, fmt.Errorf("%d datasets are named %q: give the id of one (%s)", len(ids), ref, strings.Join(ids, ", "))
	case len(ids) == 0 && !isHashRef(ref):
		return nil, fmt.Errorf("dataset or snapshot %q (want a dataset's name or id, or %d or more digits of a hash): %w",
			ref, minHashRef, ErrNotFound)
	case len(ids) == 0:
		return s.Snapshot(ctx, ref)
	}
	d, err := s.verifiedDataset(ctx, s.db, ids[0])
	if err != nil {
		return nil, err
	}
	if len(d.head) == 0 {
		return nil, fmt.Errorf("dataset %q has no sealed segment yet: end its baseline or stop it first", ref)
	}
	return s.Snapshot(ctx, hex.EncodeToString(d.head))
}

// datasetIDs are the datasets with ref as id or name; an unnamed one only by id.
func (s *DB) datasetIDs(ctx context.Context, ref string) ([]string, error) {
	if ref == "" {
		return nil, nil
	}
	rows, err := s.db.QueryContext(ctx, `SELECT id FROM datasets WHERE id = ?1 OR name = ?1 ORDER BY created_ns, rowid`, ref)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

func (s *DB) SnapshotRecords(ctx context.Context, snap *Snapshot, fn func([]forensics.Record) error) error {
	for i := range snap.rows {
		g := &snap.rows[i]
		stage := fmt.Sprintf("reading segment %d of %d", i+1, len(snap.rows))
		if err := checkRows(ctx, s.db, g, stage, fn); err != nil {
			return err
		}
	}
	return nil
}
