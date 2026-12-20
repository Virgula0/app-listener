package store

import (
	"context"
	"fmt"

	"github.com/Virgula0/app-listener/internal/forensics"
)

// VolumeGroup is one group of a dataset's stored rows. Exe is the acting binary's dev:ino (the
// group key); ExePath and Comm are one row's names, display only.
type VolumeGroup struct {
	Kind     forensics.Kind     `json:"kind"`
	Op       string             `json:"op"`
	Exe      forensics.InodeKey `json:"exe,omitzero"`
	ExePath  string             `json:"exe_path,omitempty"`
	Comm     string             `json:"comm,omitempty"`
	Resource string             `json:"resource,omitempty"`
	Rows     int64              `json:"rows"`
}

// Volume is what a dataset's rows are, largest groups first: by kind and op, by acting exe and
// op, and by resource and op.
type Volume struct {
	Rows       int64         `json:"rows"`
	ByOp       []VolumeGroup `json:"by_op"`
	ByExe      []VolumeGroup `json:"by_exe"`
	ByResource []VolumeGroup `json:"by_resource"`
}

// Volume groups dataset's stored rows, at most top groups per list.
func (s *DB) Volume(ctx context.Context, dataset string, top int) (Volume, error) {
	if _, err := s.Dataset(ctx, dataset); err != nil {
		return Volume{}, err
	}
	var v Volume
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM records WHERE `+inDataset, dataset).Scan(&v.Rows); err != nil {
		return Volume{}, err
	}
	var err error
	if v.ByOp, err = s.volumeGroups(ctx, `SELECT kind, op, COUNT(*) FROM record_text WHERE `+inDataset+`
		GROUP BY kind, op ORDER BY 3 DESC LIMIT ?`, dataset, top, func(g *VolumeGroup) []any {
		return []any{&g.Kind, &g.Op, &g.Rows}
	}); err != nil {
		return Volume{}, err
	}
	if v.ByExe, err = s.volumeGroups(ctx, `SELECT kind, op, exe_dev, exe_ino, MAX(exe_path), MAX(comm), COUNT(*)
		FROM record_text WHERE `+inDataset+` GROUP BY kind, op, exe_dev, exe_ino ORDER BY 7 DESC LIMIT ?`, dataset, top,
		func(g *VolumeGroup) []any {
			return []any{&g.Kind, &g.Op, (*u64col)(&g.Exe.Dev), (*u64col)(&g.Exe.Ino), &g.ExePath, &g.Comm, &g.Rows}
		}); err != nil {
		return Volume{}, err
	}
	if v.ByResource, err = s.volumeGroups(ctx, `SELECT kind, op, resource, COUNT(*) FROM record_text
		WHERE `+inDataset+` AND resource != '' GROUP BY kind, op, resource ORDER BY 4 DESC LIMIT ?`, dataset, top,
		func(g *VolumeGroup) []any { return []any{&g.Kind, &g.Op, &g.Resource, &g.Rows} }); err != nil {
		return Volume{}, err
	}
	return v, nil
}

func (s *DB) volumeGroups(ctx context.Context, query, dataset string, top int,
	dest func(*VolumeGroup) []any,
) ([]VolumeGroup, error) {
	rows, err := s.db.QueryContext(ctx, query, dataset, top)
	if err != nil {
		return nil, fmt.Errorf("volume of dataset %s: %w", dataset, err)
	}
	defer rows.Close()
	var out []VolumeGroup
	for rows.Next() {
		var g VolumeGroup
		if err := rows.Scan(dest(&g)...); err != nil {
			return nil, err
		}
		out = append(out, g)
	}
	return out, rows.Err()
}
