package store

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"time"

	"github.com/Virgula0/app-listener/internal/forensics"
	"github.com/Virgula0/app-listener/internal/forensics/integrity"
)

const maxProbeLen = 256

type segmentRow struct {
	id       int64
	dataset  string
	start    int64
	end      int64
	rows     int64
	size     int64
	drops    int64
	degraded []string
	prev     []byte
	hash     []byte
	mac      []byte
	sealed   bool
	phase    Phase
	// prunedMAC marks a tombstone (rows removed by Prune); see tombstoneMessage.
	prunedMAC []byte
}

const segmentCols = `id, dataset, start_ns, end_ns, rows, size, drops, degraded, prev, hash, mac, sealed, phase,
	pruned_mac`

func scanSegment(sc interface{ Scan(...any) error }) (segmentRow, error) {
	var (
		g   segmentRow
		deg string
	)
	if err := sc.Scan(&g.id, &g.dataset, &g.start, &g.end, &g.rows, &g.size, &g.drops, &deg, &g.prev, &g.hash,
		&g.mac, &g.sealed, &g.phase, &g.prunedMAC); err != nil {
		return g, err
	}
	if err := json.Unmarshal([]byte(deg), &g.degraded); err != nil {
		return g, fmt.Errorf("%w: segment %d: degraded list: %w", ErrIntegrity, g.id, err)
	}
	return g, nil
}

func (g *segmentRow) public() Segment {
	out := Segment{
		ID: g.id, Dataset: g.dataset, Start: time.Unix(0, g.start), Rows: g.rows, Drops: g.drops,
		Degraded: g.degraded, Sealed: g.sealed, Phase: g.phase, Pruned: g.prunedMAC != nil,
	}
	if len(out.Degraded) == 0 {
		out.Degraded = nil
	}
	if g.end != 0 {
		out.End = time.Unix(0, g.end)
	}
	if g.sealed {
		out.Hash, out.MAC = hex.EncodeToString(g.hash), hex.EncodeToString(g.mac)
	}
	return out
}

// macMessage binds the segment's metadata to its hash: drops, degraded probes and the time range
// are as tamper-evident as the rows (collection loss is never silently erased).
func (g *segmentRow) macMessage() []byte {
	var b bytes.Buffer
	e := integrity.NewEncoder(&b)
	// A baseline segment keeps the v1 message (v1 had no phases); any other phase is bound under v2,
	// so relabelling either way breaks the MAC.
	if g.phase == PhaseBaseline {
		e.String("app-listener forensics segment v1")
	} else {
		e.String("app-listener forensics segment v2")
		e.Uint(uint64(g.phase))
	}
	e.String(g.dataset)
	e.Int(g.id)
	e.Int(g.start)
	e.Int(g.end)
	e.Int(g.rows)
	e.Int(g.size)
	e.Int(g.drops)
	e.Int(int64(len(g.degraded)))
	for _, p := range g.degraded {
		e.String(p)
	}
	e.Bytes(g.prev)
	e.Bytes(g.hash)
	return b.Bytes()
}

// tombstoneMessage is what a pruned segment's pruned_mac binds: without the key a segment's rows
// can't be deleted and passed off as pruned.
func (g *segmentRow) tombstoneMessage() []byte {
	var b bytes.Buffer
	e := integrity.NewEncoder(&b)
	e.String("app-listener forensics pruned segment v1")
	e.String(g.dataset)
	e.Int(g.id)
	e.Bytes(g.hash)
	return b.Bytes()
}

func loadSegment(ctx context.Context, q querier, id int64) (segmentRow, error) {
	g, err := scanSegment(q.QueryRowContext(ctx, `SELECT `+segmentCols+` FROM segments WHERE id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return g, fmt.Errorf("segment %d: %w", id, ErrNotFound)
	}
	return g, err
}

// openSegment loads id and refuses a sealed one.
func openSegment(ctx context.Context, q querier, id int64) (segmentRow, error) {
	g, err := loadSegment(ctx, q, id)
	if err == nil && g.sealed {
		err = fmt.Errorf("segment %d: %w", id, ErrSealed)
	}
	return g, err
}

func datasetSegments(ctx context.Context, q querier, dataset string) ([]segmentRow, error) {
	rows, err := q.QueryContext(ctx, `SELECT `+segmentCols+` FROM segments WHERE dataset = ? ORDER BY id`, dataset)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []segmentRow
	for rows.Next() {
		g, err := scanSegment(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, g)
	}
	return out, rows.Err()
}

// OpenSegment starts a segment of phase on dataset. One collection stream: ErrActive while any
// segment of any dataset is open.
func (s *DB) OpenSegment(ctx context.Context, dataset string, phase Phase) (Segment, error) {
	if phase != PhaseBaseline && phase != PhaseDetection {
		return Segment{}, fmt.Errorf("unknown phase %d", phase)
	}
	var out Segment
	err := s.inTx(ctx, func(tx *sql.Tx) error {
		if _, err := loadDataset(ctx, tx, dataset); err != nil {
			return err
		}
		var open int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM segments WHERE sealed = 0`).Scan(&open); err != nil {
			return err
		}
		if open > 0 {
			return ErrActive
		}
		res, err := tx.ExecContext(ctx, `INSERT INTO segments (dataset, start_ns, phase) VALUES (?, ?, ?)`, dataset,
			s.now().UnixNano(), phase)
		if err != nil {
			return err
		}
		id, err := res.LastInsertId()
		if err != nil {
			return err
		}
		g, err := loadSegment(ctx, tx, id)
		out = g.public()
		return err
	})
	return out, err
}

// Append stores recs in the open segment and sets each Record.ID once committed.
func (s *DB) Append(ctx context.Context, segment int64, recs []forensics.Record) error {
	ids := make([]int64, len(recs))
	err := s.inTx(ctx, func(tx *sql.Tx) error {
		g, err := openSegment(ctx, tx, segment)
		if err != nil {
			return err
		}
		stmt, err := tx.PrepareContext(ctx, recordInsert)
		if err != nil {
			return err
		}
		defer stmt.Close()
		in, err := newInterner(ctx, tx, g.id)
		if err != nil {
			return err
		}
		defer in.close()
		var size int64
		for i := range recs {
			args, xerr := in.recordArgs(ctx, &recs[i])
			if xerr != nil {
				return xerr
			}
			res, xerr := stmt.ExecContext(ctx, args...)
			if xerr != nil {
				return xerr
			}
			if ids[i], err = res.LastInsertId(); err != nil {
				return err
			}
			r := recs[i]
			r.ID = ids[i]
			size += encodedSize(&r)
		}
		_, err = tx.ExecContext(ctx, `UPDATE segments SET rows = rows + ?, size = size + ? WHERE id = ?`,
			len(recs), size, segment)
		return err
	})
	if err != nil {
		return err
	}
	for i := range recs {
		recs[i].ID = ids[i]
	}
	return nil
}

// encodedSize is a record's share of the size cap: its canonical encoding's length.
func encodedSize(r *forensics.Record) int64 {
	e := integrity.NewEncoder(io.Discard)
	encodeRecord(e, r)
	return e.Len()
}

// NoteDrops adds n lost events to the open segment.
func (s *DB) NoteDrops(ctx context.Context, segment, n int64) error {
	if n < 0 {
		return fmt.Errorf("negative drop count %d", n)
	}
	return s.inTx(ctx, func(tx *sql.Tx) error {
		if _, err := openSegment(ctx, tx, segment); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `UPDATE segments SET drops = drops + ? WHERE id = ?`, n, segment)
		return err
	})
}

// NoteDegraded records a probe that would not attach on the open segment (once per probe).
func (s *DB) NoteDegraded(ctx context.Context, segment int64, probe string) error {
	if probe == "" || len(probe) > maxProbeLen {
		return fmt.Errorf("bad probe name %q", probe)
	}
	return s.inTx(ctx, func(tx *sql.Tx) error {
		g, err := openSegment(ctx, tx, segment)
		if err != nil {
			return err
		}
		if slices.Contains(g.degraded, probe) {
			return nil
		}
		deg, err := json.Marshal(append(g.degraded, probe))
		if err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `UPDATE segments SET degraded = ? WHERE id = ?`, string(deg), segment)
		return err
	})
}

// rowDigest is a segment's rows as stored: the chained hash, row count and encoded size.
type rowDigest struct {
	sum         []byte
	n           int64
	size        int64
	first, last int64
}

// digestBatch bounds one read of digestRows: outside a transaction each chunk holds the store's
// one connection only that long, so appends and ls go on while a big segment is hashed.
const digestBatch = 20_000

// digestRows is sha256 over the segment's rows as stored, chained to g.prev (git-style). stage
// names the walk in progress reports (rows done of the segment's row count). each, when set, gets
// every chunk after its query is closed.
func digestRows(ctx context.Context, q querier, g *segmentRow, stage string, each func([]forensics.Record) error,
) (rowDigest, error) {
	var d rowDigest
	h := sha256.New()
	e := integrity.NewEncoder(h)
	e.String("app-listener forensics rows v1")
	e.Bytes(g.prev)
	e.String(g.dataset)
	e.Int(g.id)
	for {
		n, recs, err := digestChunk(ctx, q, g.id, e, &d, each != nil)
		if err != nil {
			return d, err
		}
		if len(recs) > 0 {
			if err := each(recs); err != nil {
				return d, err
			}
		}
		forensics.ReportProgress(ctx, stage, d.n, max(g.rows, d.n))
		if n < digestBatch {
			break
		}
	}
	e.Int(d.n)
	d.sum = h.Sum(nil)
	return d, nil
}

// digestChunk encodes the next chunk of segment's rows after d.last into e, and returns them if keep.
func digestChunk(ctx context.Context, q querier, segment int64, e *integrity.Encoder, d *rowDigest, keep bool,
) (n int, recs []forensics.Record, err error) {
	rows, err := q.QueryContext(ctx, `SELECT `+recordCols+` FROM record_text WHERE segment = ? AND id > ? ORDER BY id
		LIMIT ?`, segment, d.last, digestBatch)
	if err != nil {
		return 0, nil, err
	}
	defer rows.Close()
	for rows.Next() {
		r, err := scanRecord(rows)
		if err != nil {
			return n, nil, err
		}
		if d.first == 0 {
			d.first = r.ID
		}
		d.last = r.ID
		before := e.Len()
		encodeRecord(e, &r)
		d.size += e.Len() - before
		d.n++
		n++
		if keep {
			recs = append(recs, r)
		}
	}
	return n, recs, rows.Err()
}

// Seal closes the open segment: its hash chains to the dataset's verified head, the MAC binds
// both, and the head advances. The rows are hashed before the write transaction (a long segment
// would hold the store for the whole walk); the transaction re-checks that the head and the rows
// are still what was hashed (rows are append-only: same count and last id = same rows) and
// otherwise hashes again inside it.
func (s *DB) Seal(ctx context.Context, segment int64) (Segment, error) {
	pre, err := openSegment(ctx, s.db, segment)
	if err != nil {
		return Segment{}, err
	}
	d, err := s.verifiedDataset(ctx, s.db, pre.dataset)
	if err != nil {
		return Segment{}, err
	}
	pre.prev = d.head
	stage := fmt.Sprintf("sealing segment %d", segment)
	dg, err := digestRows(ctx, s.db, &pre, stage, nil)
	if err != nil {
		return Segment{}, err
	}
	var out Segment
	err = s.inTx(ctx, func(tx *sql.Tx) error {
		out, err = s.sealTx(ctx, tx, segment, pre.prev, &dg, stage)
		return err
	})
	return out, err
}

// sealTx seals segment inside tx with dg, hashed against prev before the transaction; it hashes
// again when the head moved or rows were appended since.
func (s *DB) sealTx(ctx context.Context, tx *sql.Tx, segment int64, prev []byte, dg *rowDigest, stage string,
) (Segment, error) {
	g, err := openSegment(ctx, tx, segment)
	if err != nil {
		return Segment{}, err
	}
	d, err := s.verifiedDataset(ctx, tx, g.dataset)
	if err != nil {
		return Segment{}, err
	}
	g.prev = d.head
	var n, last int64
	err = tx.QueryRowContext(ctx, `SELECT COUNT(*), COALESCE(MAX(id), 0) FROM records WHERE segment = ?`,
		segment).Scan(&n, &last)
	if err != nil {
		return Segment{}, err
	}
	if !bytes.Equal(g.prev, prev) || n != dg.n || last != dg.last {
		if *dg, err = digestRows(ctx, tx, &g, stage, nil); err != nil {
			return Segment{}, err
		}
	}
	g.hash, g.rows, g.size = dg.sum, dg.n, dg.size
	g.end = max(s.now().UnixNano(), g.start)
	g.mac = s.key.MAC(g.macMessage())
	if _, err = tx.ExecContext(ctx, `UPDATE segments SET end_ns = ?, rows = ?, size = ?, prev = ?, hash = ?,
		mac = ?, sealed = 1 WHERE id = ?`, g.end, g.rows, g.size, g.prev, g.hash, g.mac, g.id); err != nil {
		return Segment{}, err
	}
	d.head = g.hash
	err = s.saveDatasetChain(ctx, tx, &d)
	if err != nil {
		return Segment{}, err
	}
	g.sealed = true
	out := g.public()
	out.FirstID, out.LastID = dg.first, dg.last
	return out, nil
}

// Segments lists dataset's segments, oldest first, with their record id ranges.
func (s *DB) Segments(ctx context.Context, dataset string) ([]Segment, error) {
	if _, err := loadDataset(ctx, s.db, dataset); err != nil {
		return nil, err
	}
	rows, err := s.db.QueryContext(ctx, `SELECT `+segmentCols+`,
		(SELECT COALESCE(MIN(r.id), 0) FROM records r WHERE r.segment = segments.id),
		(SELECT COALESCE(MAX(r.id), 0) FROM records r WHERE r.segment = segments.id)
		FROM segments WHERE dataset = ? ORDER BY id`, dataset)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Segment
	for rows.Next() {
		var first, last int64
		g, err := scanSegment(scanTail{rows, []any{&first, &last}})
		if err != nil {
			return nil, err
		}
		seg := g.public()
		seg.FirstID, seg.LastID = first, last
		out = append(out, seg)
	}
	return out, rows.Err()
}

// scanTail scans extra columns after a segment row's.
type scanTail struct {
	sc   interface{ Scan(...any) error }
	tail []any
}

func (t scanTail) Scan(dest ...any) error { return t.sc.Scan(append(dest, t.tail...)...) }

// checkLink verifies a sealed segment's MAC and that it chains onto expected; it does not rehash
// the rows (see checkRows).
func (s *DB) checkLink(g *segmentRow, expected []byte) error {
	switch {
	case !g.sealed:
		return fmt.Errorf("%w: segment %d: unsealed inside the chain", ErrIntegrity, g.id)
	case !s.key.Verify(g.macMessage(), g.mac):
		return fmt.Errorf("%w: segment %d: MAC mismatch", ErrIntegrity, g.id)
	case !bytes.Equal(g.prev, expected):
		return fmt.Errorf("%w: segment %d: does not chain to the previous segment", ErrIntegrity, g.id)
	case g.prunedMAC != nil && !s.key.Verify(g.tombstoneMessage(), g.prunedMAC):
		return fmt.Errorf("%w: segment %d: pruned mark MAC mismatch", ErrIntegrity, g.id)
	}
	return nil
}

// checkSegment is checkLink plus the rows, which a pruned segment no longer has.
func (s *DB) checkSegment(ctx context.Context, q querier, g *segmentRow, expected []byte) error {
	if err := s.checkLink(g, expected); err != nil {
		return err
	}
	if g.prunedMAC != nil {
		return nil
	}
	return checkRows(ctx, q, g, fmt.Sprintf("verifying segment %d", g.id), nil)
}

// checkRows hashes g's rows (each: see digestRows) and compares them with what was sealed.
func checkRows(ctx context.Context, q querier, g *segmentRow, stage string, each func([]forensics.Record) error) error {
	dg, err := digestRows(ctx, q, g, stage, each)
	if err != nil {
		return err
	}
	if dg.n != g.rows || dg.size != g.size || !bytes.Equal(dg.sum, g.hash) {
		return fmt.Errorf("%w: segment %d: rows do not match the sealed hash", ErrIntegrity, g.id)
	}
	return nil
}

// Verify rechecks dataset's MAC, every sealed segment's rows, MAC and chain link, and that the
// chain ends at the recorded head. Only the open segment (last, never sealed) is skipped.
func (s *DB) Verify(ctx context.Context, dataset string) error {
	return s.inTx(ctx, func(tx *sql.Tx) error {
		d, err := s.verifiedDataset(ctx, tx, dataset)
		if err != nil {
			return err
		}
		segs, err := datasetSegments(ctx, tx, dataset)
		if err != nil {
			return err
		}
		expected := d.anchor
		for i := range segs {
			g := &segs[i]
			if !g.sealed && i == len(segs)-1 && g.hash == nil && g.mac == nil {
				break
			}
			if err := s.checkSegment(ctx, tx, g, expected); err != nil {
				return err
			}
			expected = g.hash
		}
		if !bytes.Equal(expected, d.head) {
			return fmt.Errorf("%w: dataset %s: chain does not end at its head", ErrIntegrity, dataset)
		}
		return nil
	})
}

// Prune removes the rows of the oldest sealed detection segments that ended before now minus the
// retention, then more while the dataset exceeds its size cap (on disk: see diskScale). Baseline segments are never pruned:
// detection is judged against them. A pruned segment stays in the chain as a tombstone (metadata
// kept, its MAC and link checked first so a back-dated end_ns can't get it pruned, a MAC on the
// mark), and the prune count is re-MACed. The open segment is never pruned.
func (s *DB) Prune(ctx context.Context, dataset string, now time.Time) (int, error) {
	removed := 0
	err := s.inTx(ctx, func(tx *sql.Tx) error {
		d, err := s.verifiedDataset(ctx, tx, dataset)
		if err != nil {
			return err
		}
		segs, err := datasetSegments(ctx, tx, dataset)
		if err != nil {
			return err
		}
		if removed, err = s.pruneDetection(ctx, tx, &d, segs, now); err != nil || removed == 0 {
			return err
		}
		d.pruned += removed
		return s.saveDatasetChain(ctx, tx, &d)
	})
	if err != nil {
		return 0, err
	}
	return removed, nil
}

// pruneDetection tombstones the prunable detection segments of segs, oldest first.
func (s *DB) pruneDetection(ctx context.Context, tx *sql.Tx, d *datasetRow, segs []segmentRow, now time.Time) (
	int, error,
) {
	scale, err := diskScale(ctx, tx)
	if err != nil {
		return 0, err
	}
	var total int64
	for i := range segs {
		if segs[i].prunedMAC == nil {
			total += segs[i].size
		}
	}
	cutoff := now.UnixNano() - d.cfg.RetentionSec*int64(time.Second)
	expected, removed := d.anchor, 0
	for i := range segs {
		g := &segs[i]
		if !g.sealed {
			break
		}
		if err := s.checkLink(g, expected); err != nil {
			return 0, err
		}
		expected = g.hash
		if g.phase == PhaseBaseline || g.prunedMAC != nil {
			continue
		}
		if g.end >= cutoff && onDisk(total, scale) <= d.cfg.MaxSize {
			break
		}
		if err := s.tombstone(ctx, tx, g); err != nil {
			return 0, err
		}
		total -= g.size
		removed++
	}
	return removed, nil
}

func (s *DB) tombstone(ctx context.Context, tx *sql.Tx, g *segmentRow) error {
	for _, q := range []string{`DELETE FROM records WHERE segment = ?`, `DELETE FROM strings WHERE segment = ?`} {
		if _, err := tx.ExecContext(ctx, q, g.id); err != nil {
			return err
		}
	}
	g.prunedMAC = s.key.MAC(g.tombstoneMessage())
	_, err := tx.ExecContext(ctx, `UPDATE segments SET pruned_mac = ? WHERE id = ?`, g.prunedMAC, g.id)
	return err
}
