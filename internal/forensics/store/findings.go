package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/Virgula0/app-listener/internal/forensics"
	"github.com/Virgula0/app-listener/internal/forensics/doc"
)

// SaveFinding stores f, setting f.ID. Its time is the episode start (the save time if unset); the
// exes and resources findings ls filters on come from its timeline and episode records.
func (s *DB) SaveFinding(ctx context.Context, f *doc.Finding) (int64, error) {
	rank := f.Severity.Rank()
	if rank == 0 {
		return 0, fmt.Errorf("unknown severity %q", f.Severity)
	}
	if err := checkVerdict(f.Verdict); err != nil {
		return 0, err
	}
	wall := f.Episode.Start
	if wall == 0 {
		wall = s.now().UnixNano()
	}
	err := s.inTx(ctx, func(tx *sql.Tx) error {
		if _, err := loadDataset(ctx, tx, f.Dataset); err != nil {
			return err
		}
		res, err := tx.ExecContext(ctx, `INSERT INTO findings (dataset, severity, sources, wall, body) VALUES (?, ?, ?, ?, '')`,
			f.Dataset, rank, sourcesCol(f.Sources), wall)
		if err != nil {
			return err
		}
		if f.ID, err = res.LastInsertId(); err != nil {
			return err
		}
		// The verdict lives in its own table: the body is what the detector wrote.
		stored := *f
		stored.Verdict = doc.VerdictNone
		body, err := json.Marshal(&stored)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE findings SET body = ? WHERE id = ?`, body, f.ID); err != nil {
			return err
		}
		if err := indexFinding(ctx, tx, f); err != nil {
			return err
		}
		return setVerdict(ctx, tx, f.ID, f.Verdict, s.now().UnixNano())
	})
	if err != nil {
		f.ID = 0
		return 0, err
	}
	return f.ID, nil
}

// sourcesCol is the findings.sources value for srcs: ",rule,model,".
func sourcesCol(srcs []doc.Source) string {
	var b strings.Builder
	b.WriteByte(',')
	for _, src := range srcs {
		b.WriteString(string(src) + ",")
	}
	return b.String()
}

func indexFinding(ctx context.Context, tx *sql.Tx, f *doc.Finding) error {
	recs := make([]forensics.Record, 0, len(f.Timeline))
	for i := range f.Timeline {
		recs = append(recs, f.Timeline[i].Record)
	}
	cited, err := episodeRecords(ctx, tx, f)
	if err != nil {
		return err
	}
	recs = append(recs, cited...)
	for i := range recs {
		if !recs[i].Exe.IsZero() {
			if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO finding_exes (finding, dev, ino) VALUES (?, ?, ?)`,
				f.ID, u64col(recs[i].Exe.Dev), u64col(recs[i].Exe.Ino)); err != nil {
				return err
			}
		}
		if recs[i].Resource != "" {
			if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO finding_resources (finding, resource) VALUES (?, ?)`,
				f.ID, recs[i].Resource); err != nil {
				return err
			}
		}
	}
	return nil
}

// episodeRecords loads the exe and resource of each of f's episode records.
func episodeRecords(ctx context.Context, tx *sql.Tx, f *doc.Finding) ([]forensics.Record, error) {
	if len(f.Episode.Records) == 0 {
		return nil, nil
	}
	ids := make([]string, len(f.Episode.Records))
	for i, id := range f.Episode.Records {
		ids[i] = strconv.FormatInt(id, 10)
	}
	rows, err := tx.QueryContext(ctx, `SELECT exe_dev, exe_ino, resource FROM record_text
		WHERE `+inDataset+` AND id IN (SELECT value FROM json_each(?))`, f.Dataset, "["+strings.Join(ids, ",")+"]")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []forensics.Record
	for rows.Next() {
		var r forensics.Record
		if err := rows.Scan((*u64col)(&r.Exe.Dev), (*u64col)(&r.Exe.Ino), &r.Resource); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

const (
	findingBody    = `f.body`
	findingSummary = `json_remove(f.body, '$.graph', '$.timeline', '$.episode.records', '$.episode.procs')`
)

func findingSelect(body string) string {
	return `SELECT ` + body + `, COALESCE(v.verdict, ''),
	(SELECT COUNT(DISTINCT r.episode) FROM finding_repeats r WHERE r.finding = f.id),
	(SELECT COALESCE(MAX(r.wall), 0) FROM finding_repeats r WHERE r.finding = f.id)
	FROM findings f LEFT JOIN verdicts v ON v.finding = f.id`
}

func scanFinding(sc interface{ Scan(...any) error }) (*doc.Finding, error) {
	var (
		body    []byte
		verdict string
		repeats int
		last    int64
	)
	if err := sc.Scan(&body, &verdict, &repeats, &last); err != nil {
		return nil, err
	}
	f := new(doc.Finding)
	if err := json.Unmarshal(body, f); err != nil {
		return nil, fmt.Errorf("finding body: %w", err)
	}
	f.Verdict, f.Repeats, f.LastRepeat = doc.Verdict(verdict), repeats, last
	return f, nil
}

// Finding returns one finding with its current verdict.
func (s *DB) Finding(ctx context.Context, id int64) (*doc.Finding, error) {
	f, err := scanFinding(s.db.QueryRowContext(ctx, findingSelect(findingBody)+` WHERE f.id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("finding %d: %w", id, ErrNotFound)
	}
	return f, err
}

// Findings lists findings newest first. Severity is a minimum; Exe and Resource match any record
// the finding cites.
func (s *DB) Findings(ctx context.Context, filter FindingFilter) ([]*doc.Finding, error) { //nolint:gocritic // Store signature
	var verdict string
	if filter.Verdict != nil {
		verdict = string(*filter.Verdict)
	}
	where, args := joinConds([]cond{
		{filter.Dataset != "", `f.dataset = ?`, []any{filter.Dataset}},
		{filter.Episode != "", `json_extract(f.body, '$.episode.id') = ?`, []any{filter.Episode}},
		{!filter.Since.IsZero(), `f.wall >= ?`, []any{filter.Since.UnixNano()}},
		{filter.Severity != "", `f.severity >= ?`, []any{filter.Severity.Rank()}},
		{filter.Source != "", `instr(f.sources, ?) > 0`, []any{"," + string(filter.Source) + ","}},
		{!filter.Exe.IsZero(), `EXISTS (SELECT 1 FROM finding_exes x WHERE x.finding = f.id AND x.dev = ? AND x.ino = ?)`,
			[]any{u64col(filter.Exe.Dev), u64col(filter.Exe.Ino)}},
		{filter.Resource != "", `EXISTS (SELECT 1 FROM finding_resources r WHERE r.finding = f.id AND r.resource = ?)`,
			[]any{filter.Resource}},
		{filter.Verdict != nil, `COALESCE(v.verdict, '') = ?`, []any{verdict}},
	})
	if filter.Severity != "" && filter.Severity.Rank() == 0 {
		return nil, fmt.Errorf("unknown severity %q", filter.Severity)
	}
	body := findingBody
	if filter.Summary {
		body = findingSummary
	}
	stmt := findingSelect(body) + where + ` ORDER BY f.wall DESC, f.id DESC` //nolint:gosec // see joinConds
	if filter.Limit > 0 {
		stmt += ` LIMIT ` + strconv.Itoa(filter.Limit)
	}
	rows, err := s.db.QueryContext(ctx, stmt, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*doc.Finding
	for rows.Next() {
		f, err := scanFinding(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, f)
	}
	return out, rows.Err()
}

func checkVerdict(v doc.Verdict) error {
	switch v {
	case doc.VerdictNone, doc.VerdictBenign, doc.VerdictMalicious, doc.VerdictIgnoreExe:
		return nil
	}
	return fmt.Errorf("unknown verdict %q", v)
}

// SetVerdict marks a finding; VerdictNone clears the mark.
func (s *DB) SetVerdict(ctx context.Context, finding int64, v doc.Verdict) error {
	if err := checkVerdict(v); err != nil {
		return err
	}
	return s.inTx(ctx, func(tx *sql.Tx) error {
		var n int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM findings WHERE id = ?`, finding).Scan(&n); err != nil {
			return err
		}
		if n == 0 {
			return fmt.Errorf("finding %d: %w", finding, ErrNotFound)
		}
		return setVerdict(ctx, tx, finding, v, s.now().UnixNano())
	})
}

func setVerdict(ctx context.Context, tx *sql.Tx, finding int64, v doc.Verdict, now int64) error {
	if v == doc.VerdictNone {
		_, err := tx.ExecContext(ctx, `DELETE FROM verdicts WHERE finding = ?`, finding)
		return err
	}
	_, err := tx.ExecContext(ctx, `INSERT OR REPLACE INTO verdicts (finding, verdict, updated_ns) VALUES (?, ?, ?)`,
		finding, string(v), now)
	return err
}

// SaveRepeat groups r into its finding; a second save of the same episode and detector is a no-op.
func (s *DB) SaveRepeat(ctx context.Context, r *Repeat) error {
	ev, err := json.Marshal(r.Evidence)
	if err != nil {
		return err
	}
	return s.inTx(ctx, func(tx *sql.Tx) error {
		var n int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM findings WHERE id = ?`, r.Finding).Scan(&n); err != nil {
			return err
		}
		if n == 0 {
			return fmt.Errorf("finding %d: %w", r.Finding, ErrNotFound)
		}
		_, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO finding_repeats (finding, episode, detector, wall, evidence)
			VALUES (?, ?, ?, ?, ?)`, r.Finding, r.Episode, r.Detector, r.Wall, string(ev))
		return err
	})
}

// Repeats lists dataset's repeats whose wall is at least since, oldest first.
func (s *DB) Repeats(ctx context.Context, dataset string, since int64) ([]Repeat, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT r.finding, r.episode, r.detector, r.wall, r.evidence
		FROM finding_repeats r JOIN findings f ON f.id = r.finding WHERE f.dataset = ? AND r.wall >= ?
		ORDER BY r.wall, r.rowid`, dataset, since)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Repeat
	for rows.Next() {
		var (
			r  Repeat
			ev string
		)
		if err := rows.Scan(&r.Finding, &r.Episode, &r.Detector, &r.Wall, &ev); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(ev), &r.Evidence); err != nil {
			return nil, fmt.Errorf("repeat evidence: %w", err)
		}
		out = append(out, r)
	}
	return out, rows.Err()
}
