package store

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/Virgula0/app-listener/internal/forensics"
	"github.com/Virgula0/app-listener/internal/forensics/integrity"
	"github.com/Virgula0/app-listener/internal/logging"
)

const (
	maxNameLen = 256
	// maxRetentionSec keeps Prune's now-minus-retention cutoff inside int64 nanoseconds.
	maxRetentionSec = 100 * 365 * 24 * 3600
)

type querier interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// datasetRow is a datasets row as stored, MAC included.
type datasetRow struct {
	id      string
	cfg     DatasetConfig
	created int64
	head    []byte
	anchor  []byte
	pruned  int
	mac     []byte
}

const datasetCols = `id, name, retention_sec, max_size, alert_budget, created_ns, head, anchor, pruned, mac,
	baseline_max_sec`

func (d *datasetRow) scanArgs() []any {
	return []any{&d.id, &d.cfg.Name, &d.cfg.RetentionSec, &d.cfg.MaxSize, &d.cfg.AlertBudget, &d.created,
		&d.head, &d.anchor, &d.pruned, &d.mac, &d.cfg.BaselineMaxSec}
}

func scanDataset(sc interface{ Scan(...any) error }) (datasetRow, error) {
	var d datasetRow
	err := sc.Scan(d.scanArgs()...)
	return d, err
}

// BaselineMax is the dataset's baseline cap (the default for a v1 dataset, which stored none).
func (c *DatasetConfig) BaselineMax() time.Duration {
	if c.BaselineMaxSec <= 0 {
		return forensics.DefaultBaselineMax
	}
	return time.Duration(c.BaselineMaxSec) * time.Second
}

// macMessage binds every field but the MAC itself: retention, the chain ends and the prune count
// can't be changed (to hide a truncation or speed up pruning) without the key.
func (d *datasetRow) macMessage() []byte {
	var b bytes.Buffer
	e := integrity.NewEncoder(&b)
	// v1 datasets stored no baseline cap; a stored one is bound under v2, so zeroing it is caught.
	if d.cfg.BaselineMaxSec == 0 {
		e.String("app-listener forensics dataset v1")
	} else {
		e.String("app-listener forensics dataset v2")
		e.Int(d.cfg.BaselineMaxSec)
	}
	e.String(d.id)
	e.String(d.cfg.Name)
	e.Int(d.cfg.RetentionSec)
	e.Int(d.cfg.MaxSize)
	e.Int(int64(d.cfg.AlertBudget))
	e.Int(d.created)
	e.Bytes(d.head)
	e.Bytes(d.anchor)
	e.Int(int64(d.pruned))
	return b.Bytes()
}

func loadDataset(ctx context.Context, q querier, id string) (datasetRow, error) {
	d, err := scanDataset(q.QueryRowContext(ctx, `SELECT `+datasetCols+` FROM datasets WHERE id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return d, fmt.Errorf("dataset %s: %w", id, ErrNotFound)
	}
	return d, err
}

// verifiedDataset loads id and checks its MAC: every chain update starts from a trusted head.
func (s *DB) verifiedDataset(ctx context.Context, q querier, id string) (datasetRow, error) {
	d, err := loadDataset(ctx, q, id)
	if err != nil {
		return d, err
	}
	if !s.key.Verify(d.macMessage(), d.mac) {
		return d, fmt.Errorf("%w: dataset %s: MAC mismatch", ErrIntegrity, id)
	}
	return d, nil
}

func (s *DB) saveDatasetChain(ctx context.Context, q querier, d *datasetRow) error {
	d.mac = s.key.MAC(d.macMessage())
	_, err := q.ExecContext(ctx, `UPDATE datasets SET head = ?, anchor = ?, pruned = ?, mac = ? WHERE id = ?`,
		d.head, d.anchor, d.pruned, d.mac, d.id)
	return err
}

// datasetIDs are the datasets ref may mean: the one with that id, else every one with that name.
// Names are unique since checkName; earlier versions stored duplicates and empty ones, which the
// dataset's MAC covers, so they stay.
func datasetIDs(ctx context.Context, q querier, ref string) ([]string, error) {
	if ref == "" {
		return nil, nil
	}
	rows, err := q.QueryContext(ctx, `SELECT id FROM datasets WHERE id = ?1 OR name = ?1 ORDER BY id = ?1 DESC, created_ns, rowid`,
		ref)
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
	if len(ids) > 0 && ids[0] == ref {
		ids = ids[:1]
	}
	return ids, rows.Err()
}

func (s *DB) ResolveDataset(ctx context.Context, ref string) (string, error) {
	ids, err := datasetIDs(ctx, s.db, ref)
	switch {
	case err != nil:
		return "", err
	case len(ids) == 0:
		return "", fmt.Errorf("dataset %q: %w", ref, ErrNotFound)
	case len(ids) > 1:
		return "", fmt.Errorf("%d datasets are named %q: give the id of one (%s)", len(ids), ref, strings.Join(ids, ", "))
	}
	return ids[0], nil
}

// checkName refuses a name that could not single out its dataset or be typed back.
func checkName(ctx context.Context, q querier, name string) error {
	switch {
	case strings.TrimSpace(name) == "":
		return errors.New("a dataset needs a name")
	case len(name) > maxNameLen:
		return fmt.Errorf("dataset name longer than %d bytes", maxNameLen)
	case name != logging.SanitizeText(name):
		return fmt.Errorf("dataset name %q: control characters are not allowed", name)
	}
	ids, err := datasetIDs(ctx, q, name)
	if err != nil {
		return err
	}
	if len(ids) > 0 {
		return fmt.Errorf("dataset %q (id %s) is already there, resume it or give another name: %w", name, ids[0], ErrExists)
	}
	return nil
}

// CreateDataset stores a new dataset; zero config fields but the name take the forensics defaults.
func (s *DB) CreateDataset(ctx context.Context, cfg DatasetConfig) (Dataset, error) {
	if cfg.RetentionSec > maxRetentionSec {
		return Dataset{}, fmt.Errorf("retention %ds exceeds %ds", cfg.RetentionSec, maxRetentionSec)
	}
	if cfg.BaselineMaxSec > maxRetentionSec {
		return Dataset{}, fmt.Errorf("baseline cap %ds exceeds %ds", cfg.BaselineMaxSec, maxRetentionSec)
	}
	if cfg.BaselineMaxSec <= 0 {
		cfg.BaselineMaxSec = int64(forensics.DefaultBaselineMax / time.Second)
	}
	if cfg.RetentionSec <= 0 {
		cfg.RetentionSec = int64(forensics.DefaultRetention / time.Second)
	}
	if cfg.MaxSize <= 0 {
		cfg.MaxSize = forensics.DefaultMaxDatasetSize
	}
	if cfg.AlertBudget <= 0 {
		cfg.AlertBudget = forensics.DefaultAlertBudget
	}
	var id string
	err := s.inTx(ctx, func(tx *sql.Tx) error {
		err := checkName(ctx, tx, cfg.Name)
		if err != nil {
			return err
		}
		id, err = s.insertDataset(ctx, tx, &cfg)
		return err
	})
	if err != nil {
		return Dataset{}, err
	}
	return s.Dataset(ctx, id)
}

func (s *DB) insertDataset(ctx context.Context, q querier, cfg *DatasetConfig) (string, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	d := datasetRow{id: hex.EncodeToString(raw[:]), cfg: *cfg, created: s.now().UnixNano(), head: []byte{}, anchor: []byte{}}
	d.mac = s.key.MAC(d.macMessage())
	_, err := q.ExecContext(ctx, `INSERT INTO datasets (`+datasetCols+`) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		d.id, cfg.Name, cfg.RetentionSec, cfg.MaxSize, cfg.AlertBudget, d.created, d.head, d.anchor, d.pruned, d.mac,
		cfg.BaselineMaxSec)
	return d.id, err
}

// datasetSummary is the per-dataset segment aggregate behind Dataset's counters; its one
// parameter is now (ns), the open baseline segment's end so far. Pruned segments hold no rows.
const datasetSummary = `SELECT ` + datasetCols + `,
	(SELECT COUNT(*) FROM segments g WHERE g.dataset = d.id),
	(SELECT COALESCE(SUM(rows), 0) FROM segments g WHERE g.dataset = d.id AND g.pruned_mac IS NULL),
	(SELECT COALESCE(SUM(size), 0) FROM segments g WHERE g.dataset = d.id AND g.pruned_mac IS NULL),
	(SELECT COALESCE(MAX(id), 0) FROM segments g WHERE g.dataset = d.id AND g.sealed = 0),
	(SELECT COALESCE((SELECT phase FROM segments g WHERE g.dataset = d.id ORDER BY id DESC LIMIT 1), 0)),
	(SELECT COALESCE(SUM(CASE WHEN g.sealed = 1 THEN g.end_ns - g.start_ns ELSE MAX(?1 - g.start_ns, 0) END), 0)
		FROM segments g WHERE g.dataset = d.id AND g.phase = 0),
	(SELECT COALESCE(SUM(size), 0) FROM segments g WHERE g.dataset = d.id AND g.phase = 0)
	FROM datasets d`

// diskScale is the file's bytes per canonical (hashed) byte: its live pages, strings and indexes
// included, over every unpruned segment's size. Sizes and the cap are judged on disk, where an
// encoding's fixed-width fields cost far less than they hash to.
func diskScale(ctx context.Context, q querier) (float64, error) {
	var scale float64
	err := q.QueryRowContext(ctx, `SELECT CAST(p.page_count - f.freelist_count AS REAL) * z.page_size / MAX(c.n, 1)
		FROM pragma_page_count() p, pragma_freelist_count() f, pragma_page_size() z,
		(SELECT COALESCE(SUM(size), 0) AS n FROM segments WHERE pruned_mac IS NULL) c`).Scan(&scale)
	return scale, err
}

func onDisk(size int64, scale float64) int64 { return int64(float64(size) * scale) }

func scanSummary(sc interface{ Scan(...any) error }) (Dataset, error) {
	var (
		d          datasetRow
		out        Dataset
		baselineNs int64
	)
	args := append(d.scanArgs(), &out.Segments, &out.Rows, &out.Size, &out.Open, &out.Phase, &baselineNs,
		&out.BaselineSize)
	if err := sc.Scan(args...); err != nil {
		return out, err
	}
	out.BaselineSec = baselineNs / int64(time.Second)
	out.ID, out.Config, out.Created, out.Pruned = d.id, d.cfg, time.Unix(0, d.created), d.pruned
	out.Config.BaselineMaxSec = int64(d.cfg.BaselineMax() / time.Second)
	out.Hash = hex.EncodeToString(d.head)
	return out, nil
}

// Datasets lists every dataset, oldest first. Metadata only; Verify checks integrity.
func (s *DB) Datasets(ctx context.Context) ([]Dataset, error) {
	scale, err := diskScale(ctx, s.db)
	if err != nil {
		return nil, err
	}
	rows, err := s.db.QueryContext(ctx, datasetSummary+` ORDER BY d.created_ns, d.rowid`, s.now().UnixNano())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Dataset
	for rows.Next() {
		d, err := scanSummary(rows)
		if err != nil {
			return nil, err
		}
		d.Size, d.BaselineSize = onDisk(d.Size, scale), onDisk(d.BaselineSize, scale)
		out = append(out, d)
	}
	return out, rows.Err()
}

// Dataset returns one dataset's metadata.
func (s *DB) Dataset(ctx context.Context, id string) (Dataset, error) {
	scale, err := diskScale(ctx, s.db)
	if err != nil {
		return Dataset{}, err
	}
	d, err := scanSummary(s.db.QueryRowContext(ctx, datasetSummary+` WHERE d.id = ?2`, s.now().UnixNano(), id))
	if errors.Is(err, sql.ErrNoRows) {
		return d, fmt.Errorf("dataset %s: %w", id, ErrNotFound)
	}
	d.Size, d.BaselineSize = onDisk(d.Size, scale), onDisk(d.BaselineSize, scale)
	return d, err
}

// removeBatch bounds one transaction of RemoveDataset's record deletes.
const removeBatch = 20_000

// RemoveDataset deletes a dataset with its segments, records and findings (see Store). The
// records go in batches, each its own transaction: one would hold the store's only connection
// (another dataset's appends, ls) for the whole delete. A remove cut short leaves the dataset
// with part of its rows, which fails Verify, until a remove runs again.
func (s *DB) RemoveDataset(ctx context.Context, id string, dropOpen bool) error {
	var total int64
	err := s.inTx(ctx, func(tx *sql.Tx) error {
		if _, err := loadDataset(ctx, tx, id); err != nil {
			return err
		}
		var open int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM segments WHERE dataset = ? AND sealed = 0`, id).
			Scan(&open); err != nil {
			return err
		}
		if open > 0 && !dropOpen {
			return fmt.Errorf("dataset %s: %w", id, ErrActive)
		}
		if err := refuseLoaded(ctx, tx, id); err != nil {
			return err
		}
		return tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM records WHERE `+inDataset, id).Scan(&total)
	})
	if err != nil {
		return err
	}
	for done := int64(0); ; {
		n, err := s.removeRecordBatch(ctx, id)
		if err != nil {
			return err
		}
		done += n
		forensics.ReportProgress(ctx, "removing records", done, max(total, done))
		if n < removeBatch {
			break
		}
	}
	return s.inTx(ctx, func(tx *sql.Tx) error {
		for _, q := range []string{
			`DELETE FROM verdicts WHERE finding IN (SELECT id FROM findings WHERE dataset = ?)`,
			`DELETE FROM finding_repeats WHERE finding IN (SELECT id FROM findings WHERE dataset = ?)`,
			`DELETE FROM finding_keys WHERE finding IN (SELECT id FROM findings WHERE dataset = ?)`,
			`DELETE FROM finding_exes WHERE finding IN (SELECT id FROM findings WHERE dataset = ?)`,
			`DELETE FROM finding_resources WHERE finding IN (SELECT id FROM findings WHERE dataset = ?)`,
			`DELETE FROM findings WHERE dataset = ?`,
			`DELETE FROM records WHERE ` + inDataset,
			`DELETE FROM strings WHERE ` + inDataset,
			`DELETE FROM segments WHERE dataset = ?`,
			`DELETE FROM active_dataset WHERE dataset = ?`,
			`DELETE FROM scoring WHERE dataset = ?`,
			`DELETE FROM datasets WHERE id = ?`,
		} {
			if _, err := tx.ExecContext(ctx, q, id); err != nil {
				return err
			}
		}
		return nil
	})
}

// refuseLoaded: the loaded model judges against its dataset's baseline.
func refuseLoaded(ctx context.Context, tx *sql.Tx, dataset string) error {
	var name string
	err := tx.QueryRowContext(ctx, `SELECT name FROM models WHERE loaded = 1 AND json_extract(card, '$.dataset') = ?`,
		dataset).Scan(&name)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	return fmt.Errorf("dataset %s: the loaded model %s judges against its baseline: %w", dataset, name, ErrLoaded)
}

func (s *DB) removeRecordBatch(ctx context.Context, id string) (int64, error) {
	var n int64
	err := s.inTx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `DELETE FROM records WHERE id IN
			(SELECT id FROM records WHERE `+inDataset+` LIMIT ?)`, id, removeBatch)
		if err != nil {
			return err
		}
		n, err = res.RowsAffected()
		return err
	})
	return n, err
}

// ActiveDataset returns the dataset marked for automatic resume on daemon restart, "" when none.
func (s *DB) ActiveDataset(ctx context.Context) (string, error) {
	var id string
	err := s.db.QueryRowContext(ctx, `SELECT dataset FROM active_dataset WHERE id = 1`).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return id, err
}

// SetActiveDataset marks id as actively collecting (to resume on restart), or clears it when "".
func (s *DB) SetActiveDataset(ctx context.Context, id string) error {
	return s.inTx(ctx, func(tx *sql.Tx) error {
		if id == "" {
			_, err := tx.ExecContext(ctx, `DELETE FROM active_dataset`)
			return err
		}
		if _, err := loadDataset(ctx, tx, id); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `INSERT OR REPLACE INTO active_dataset (id, dataset) VALUES (1, ?)`, id)
		return err
	})
}
