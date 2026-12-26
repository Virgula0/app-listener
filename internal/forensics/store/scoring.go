package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/Virgula0/app-listener/internal/forensics/doc"
)

// Scoring is how far the loaded model scored a dataset (model.Live's since and Next, wall ns).
type Scoring struct {
	Dataset     string
	Since, Next int64
}

// ScoringStore is what live scoring keeps.
type ScoringStore interface {
	// Scoring is dataset's position; ErrNotFound before the first since the model was loaded.
	Scoring(ctx context.Context, dataset string) (Scoring, error)
	SaveScoring(ctx context.Context, p Scoring) error
	// AttachModel adds a model's scores and reasons to a finding a rule raised; its severity, title
	// and facts stay. A finding that has a model's scores already keeps them.
	AttachModel(ctx context.Context, finding int64, m *doc.ModelScore, score float64, why []doc.Reason) error
	// ModelAlerts counts the episodes since then that model hash put above its threshold, the ones
	// grouped into an earlier finding included.
	ModelAlerts(ctx context.Context, hash string, since time.Time) (int, error)
}

var _ ScoringStore = (*DB)(nil)

func (s *DB) Scoring(ctx context.Context, dataset string) (Scoring, error) {
	p := Scoring{Dataset: dataset}
	err := s.db.QueryRowContext(ctx, `SELECT since, next FROM scoring WHERE dataset = ?`, dataset).Scan(&p.Since, &p.Next)
	if errors.Is(err, sql.ErrNoRows) {
		return Scoring{}, fmt.Errorf("scoring of dataset %s: %w", dataset, ErrNotFound)
	}
	return p, err
}

func (s *DB) SaveScoring(ctx context.Context, p Scoring) error {
	_, err := s.db.ExecContext(ctx, `INSERT OR REPLACE INTO scoring (dataset, since, next) VALUES (?, ?, ?)`,
		p.Dataset, p.Since, p.Next)
	return err
}

func (s *DB) AttachModel(ctx context.Context, finding int64, m *doc.ModelScore, score float64, why []doc.Reason) error {
	return s.inTx(ctx, func(tx *sql.Tx) error {
		var body []byte
		err := tx.QueryRowContext(ctx, `SELECT body FROM findings WHERE id = ?`, finding).Scan(&body)
		if errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("finding %d: %w", finding, ErrNotFound)
		}
		if err != nil {
			return err
		}
		var f doc.Finding
		if err = json.Unmarshal(body, &f); err != nil {
			return fmt.Errorf("finding body: %w", err)
		}
		if f.Model != nil {
			return nil
		}
		f.Model, f.Score, f.Reasons = m, score, append(f.Reasons, why...)
		if !slices.Contains(f.Sources, doc.SourceModel) {
			f.Sources = append(f.Sources, doc.SourceModel)
		}
		if body, err = json.Marshal(&f); err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `UPDATE findings SET body = ?, sources = ? WHERE id = ?`, body, sourcesCol(f.Sources), finding)
		if err != nil {
			return err
		}
		f.ID = finding
		return saveFindingKey(ctx, tx, &f)
	})
}

func (s *DB) ModelAlerts(ctx context.Context, hash string, since time.Time) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `WITH mine AS (SELECT id, wall FROM findings
			WHERE instr(sources, ',model,') > 0 AND json_extract(body, '$.model.hash') = ?1
				AND json_extract(body, '$.model.unscored') IS NULL)
		SELECT (SELECT COUNT(*) FROM mine WHERE wall >= ?2) + (SELECT COUNT(*) FROM finding_repeats r
			JOIN mine ON mine.id = r.finding WHERE r.detector = ?3 AND r.wall >= ?2)`,
		hash, since.UnixNano(), doc.DetectorModel).Scan(&n)
	return n, err
}
