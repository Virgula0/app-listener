package store

import (
	"context"
	"encoding/json/v2"
	"slices"

	"github.com/Virgula0/app-listener/internal/forensics"
)

// Habit reads the baseline segments only, through the exe index.
func (s *DB) Habit(ctx context.Context, q HabitQuery) (Habit, error) {
	resources, err := json.Marshal(q.Resources)
	if err != nil {
		return Habit{}, err
	}
	rows, err := s.db.QueryContext(ctx, `SELECT op, MIN(wall), MAX(outcome <> ? AND kind IN (?, ?) AND
		resource_sid IN (SELECT id FROM strings WHERE s IN (SELECT value FROM json_each(?))))
		FROM record_text WHERE `+inDataset+` AND segment IN (SELECT id FROM segments WHERE phase = ?)
		AND exe_dev = ? AND exe_ino = ? AND wall < ? GROUP BY op`,
		forensics.OutcomeDenied, forensics.KindFile, forensics.KindGuard, string(resources), q.Dataset, PhaseBaseline,
		u64col(q.Exe.Dev), u64col(q.Exe.Ino), q.Before)
	if err != nil {
		return Habit{}, err
	}
	defer rows.Close()
	var h Habit
	for rows.Next() {
		var op string
		var first int64
		var there bool
		if err := rows.Scan(&op, &first, &there); err != nil {
			return Habit{}, err
		}
		if h.First == 0 || first < h.First {
			h.First = first
		}
		if there {
			h.Ops = append(h.Ops, op)
		}
	}
	slices.Sort(h.Ops)
	return h, rows.Err()
}
