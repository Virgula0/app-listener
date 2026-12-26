package store

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"slices"
	"strconv"
	"strings"

	log "github.com/sirupsen/logrus"

	"github.com/Virgula0/app-listener/internal/forensics"
	"github.com/Virgula0/app-listener/internal/forensics/doc"
)

// findingKeysVersion is the schema version that added finding_keys.
const findingKeysVersion = 7

func saveFindingKey(ctx context.Context, tx *sql.Tx, f *doc.Finding) error {
	detector, exe := f.Lead()
	_, err := tx.ExecContext(ctx, `INSERT OR REPLACE INTO finding_keys (finding, detector, exe_dev, exe_ino, score)
		VALUES (?, ?, ?, ?, ?)`, f.ID, detector, u64col(exe.Dev), u64col(exe.Ino), f.Score)
	return err
}

// fillFindingKeys keys the findings an older version stored. One whose body can't be read stays
// without: failing here would keep the daemon from collecting.
func fillFindingKeys(ctx context.Context, tx *sql.Tx) error {
	ids, err := findingIDs(ctx, tx)
	if err != nil {
		return err
	}
	for _, id := range ids {
		var body []byte
		if err := tx.QueryRowContext(ctx, `SELECT body FROM findings WHERE id = ?`, id).Scan(&body); err != nil {
			return err
		}
		var f doc.Finding
		if err := json.Unmarshal(body, &f); err != nil {
			log.Warnf("forensics: finding %d is unreadable: %v", id, err)
			continue
		}
		f.ID = id
		if err := saveFindingKey(ctx, tx, &f); err != nil {
			return err
		}
	}
	return nil
}

func findingIDs(ctx context.Context, tx *sql.Tx) ([]int64, error) {
	rows, err := tx.QueryContext(ctx, `SELECT id FROM findings`)
	if err != nil {
		return nil, err
	}
	return scanIDs(rows)
}

func scanIDs(rows *sql.Rows) ([]int64, error) {
	defer rows.Close()
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

// severityOf is the severity with that rank.
func severityOf(rank int) doc.Severity {
	for _, s := range []doc.Severity{doc.SeverityLow, doc.SeverityMedium, doc.SeverityHigh, doc.SeverityCritical} {
		if s.Rank() == rank {
			return s
		}
	}
	return ""
}

func (s *DB) TallyFindings(ctx context.Context, filter FindingFilter) (Tally, error) { //nolint:gocritic // Store signature
	where, args, err := filter.where()
	if err != nil {
		return Tally{}, err
	}
	stmt := `SELECT f.dataset, f.severity, COUNT(*)` + findingRows + where + //nolint:gosec // see joinConds
		` GROUP BY f.dataset, f.severity ORDER BY f.dataset`
	rows, err := s.db.QueryContext(ctx, stmt, args...)
	if err != nil {
		return Tally{}, err
	}
	defer rows.Close()
	t := Tally{Severities: map[doc.Severity]int{}}
	for rows.Next() {
		var (
			dataset string
			rank, n int
		)
		if err := rows.Scan(&dataset, &rank, &n); err != nil {
			return Tally{}, err
		}
		t.Total += n
		t.Severities[severityOf(rank)] += n
		if !slices.Contains(t.Datasets, dataset) {
			t.Datasets = append(t.Datasets, dataset)
		}
	}
	return t, rows.Err()
}

func (s *DB) FindingGroups(ctx context.Context, filter FindingFilter, limit int, //nolint:gocritic // Store signature
) (groups []FindingGroup, total int, err error) {
	gs, newest, err := s.groupFindings(ctx, &filter)
	if err != nil {
		return nil, 0, err
	}
	slices.SortStableFunc(gs, func(a, b *FindingGroup) int { // stable: then the newest
		return cmp.Or(cmp.Compare(b.Severity.Rank(), a.Severity.Rank()), cmp.Compare(len(b.IDs), len(a.IDs)))
	})
	total = len(gs)
	gs = gs[:min(limit, total)]
	ids := make([]string, len(gs))
	for i, g := range gs {
		ids[i] = strconv.FormatInt(newest[g], 10)
		slices.Sort(g.IDs)
	}
	fs, err := s.scanFindings(ctx, findingSelect(findingSummary)+` WHERE f.id IN (SELECT value FROM json_each(?))`,
		"["+strings.Join(ids, ",")+"]")
	if err != nil {
		return nil, 0, err
	}
	byID := map[int64]*doc.Finding{}
	for _, f := range fs {
		byID[f.ID] = f
	}
	for _, g := range gs {
		if g.Newest = byID[newest[g]]; g.Newest == nil {
			total-- // its dataset was removed since
			continue
		}
		groups = append(groups, *g)
	}
	return groups, total, nil
}

const groupCols = `f.id, f.severity, f.wall, COALESCE(k.detector, ''), COALESCE(k.exe_dev, 0), COALESCE(k.exe_ino, 0), ` +
	findingScore + `, ` + findingMarks

// groupFindings groups what filter selects, newest group first, with each group's newest finding.
func (s *DB) groupFindings(ctx context.Context, filter *FindingFilter) ([]*FindingGroup, map[*FindingGroup]int64, error) {
	where, args, err := filter.where()
	if err != nil {
		return nil, nil, err
	}
	stmt := `SELECT ` + groupCols + findingRows + where + newestFirst //nolint:gosec // see joinConds
	rows, err := s.db.QueryContext(ctx, stmt, args...)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	var (
		out    []*FindingGroup
		byKey  = map[GroupKey]*FindingGroup{}
		newest = map[*FindingGroup]int64{}
	)
	for rows.Next() {
		var (
			key          GroupKey
			id           int64
			wall, last   int64
			rank, repeat int
			verdict      doc.Verdict
			score        float64
		)
		if err := rows.Scan(&id, &rank, &wall, &key.Detector, (*u64col)(&key.Exe.Dev), (*u64col)(&key.Exe.Ino), &score,
			&verdict, &repeat, &last); err != nil {
			return nil, nil, err
		}
		g := byKey[key]
		if g == nil || key.Exe == (forensics.InodeKey{}) {
			g = &FindingGroup{Key: key}
			byKey[key], newest[g] = g, id
			out = append(out, g)
		}
		g.add(id, severityOf(rank), max(wall, last), score, repeat, verdict == doc.VerdictNone)
	}
	return out, newest, rows.Err()
}

func (g *FindingGroup) add(id int64, sev doc.Severity, last int64, score float64, repeats int, unmarked bool) {
	g.IDs = append(g.IDs, id)
	g.Similar += repeats
	g.Last, g.Score = max(g.Last, last), max(g.Score, score)
	if sev.Rank() > g.Severity.Rank() {
		g.Severity = sev
	}
	if unmarked {
		g.Unmarked++
	}
}
