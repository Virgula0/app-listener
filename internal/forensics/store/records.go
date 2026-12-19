package store

import (
	"context"
	"strconv"
	"strings"

	"github.com/Virgula0/app-listener/internal/forensics"
	"github.com/Virgula0/app-listener/internal/forensics/integrity"
)

// recordCols is the records column order; encodeRecord hashes the same fields in the same order.
const (
	recordDataCols = `kind, op, wall, ktime, boot_id, pid, start_time, parent_boot_id, parent_pid,
	parent_start_time, uid, exe_dev, exe_ino, exe_path, comm, file_dev, file_ino, path, dest, resource,
	endpoint, proto, domain, bytes, outcome, hook, reason, count`
	recordCols   = `id, ` + recordDataCols
	recordInsert = `INSERT INTO records (segment, dataset, ` + recordDataCols + `) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?,
	?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
)

func recordArgs(r *forensics.Record) []any {
	return []any{
		r.Kind, r.Op, r.Wall, u64col(r.KTime), r.Proc.BootID, r.Proc.PID, u64col(r.Proc.StartTime),
		r.Parent.BootID, r.Parent.PID, u64col(r.Parent.StartTime), r.UID, u64col(r.Exe.Dev), u64col(r.Exe.Ino),
		r.ExePath, r.Comm, u64col(r.File.Dev), u64col(r.File.Ino), r.Path, r.Dest, r.Resource, r.Endpoint,
		r.Proto, r.Domain, r.Bytes, r.Outcome, r.Hook, r.Reason, r.Count,
	}
}

func scanRecord(sc interface{ Scan(...any) error }) (forensics.Record, error) {
	var r forensics.Record
	err := sc.Scan(&r.ID, &r.Kind, &r.Op, &r.Wall, (*u64col)(&r.KTime), &r.Proc.BootID, &r.Proc.PID,
		(*u64col)(&r.Proc.StartTime), &r.Parent.BootID, &r.Parent.PID, (*u64col)(&r.Parent.StartTime), &r.UID,
		(*u64col)(&r.Exe.Dev), (*u64col)(&r.Exe.Ino), &r.ExePath, &r.Comm, (*u64col)(&r.File.Dev),
		(*u64col)(&r.File.Ino), &r.Path, &r.Dest, &r.Resource, &r.Endpoint, &r.Proto, &r.Domain, &r.Bytes,
		&r.Outcome, &r.Hook, &r.Reason, &r.Count)
	return r, err
}

// encodeRecord is the canonical encoding a segment hash covers: every stored column, the id
// included, so an edited, deleted, reordered or renumbered row changes the hash.
func encodeRecord(e *integrity.Encoder, r *forensics.Record) {
	e.Int(r.ID)
	e.Uint(uint64(r.Kind))
	e.String(r.Op)
	e.Int(r.Wall)
	e.Uint(r.KTime)
	encodeProc(e, r.Proc)
	encodeProc(e, r.Parent)
	e.Uint(uint64(r.UID))
	e.Uint(r.Exe.Dev)
	e.Uint(r.Exe.Ino)
	e.String(r.ExePath)
	e.String(r.Comm)
	e.Uint(r.File.Dev)
	e.Uint(r.File.Ino)
	for _, s := range []string{r.Path, r.Dest, r.Resource, r.Endpoint} {
		e.String(s)
	}
	e.Uint(uint64(r.Proto))
	e.String(r.Domain)
	e.Int(r.Bytes)
	e.Uint(uint64(r.Outcome))
	e.String(r.Hook)
	e.String(r.Reason)
	e.Uint(uint64(r.Count))
}

func encodeProc(e *integrity.Encoder, p forensics.ProcKey) {
	e.String(p.BootID)
	e.Uint(uint64(p.PID))
	e.Uint(p.StartTime)
}

type cond struct {
	on   bool
	sql  string
	args []any
}

func (q *Query) where() (where string, args []any) {
	ids := make([]string, len(q.IDs))
	for i, id := range q.IDs {
		ids[i] = strconv.FormatInt(id, 10)
	}
	proc := q.Proc != nil
	var p forensics.ProcKey
	if proc {
		p = *q.Proc
	}
	conds := []cond{
		{q.Dataset != "", `dataset = ?`, []any{q.Dataset}},
		{q.Kind != 0, `kind = ?`, []any{q.Kind}},
		{q.PID != 0, `pid = ?`, []any{q.PID}},
		{q.Resource != "", `resource = ?`, []any{q.Resource}},
		{q.From != 0, `wall >= ?`, []any{q.From}},
		{q.To != 0, `wall <= ?`, []any{q.To}},
		{!q.Exe.IsZero(), `exe_dev = ? AND exe_ino = ?`, []any{u64col(q.Exe.Dev), u64col(q.Exe.Ino)}},
		{!q.File.IsZero(), `file_dev = ? AND file_ino = ?`, []any{u64col(q.File.Dev), u64col(q.File.Ino)}},
		{proc, `boot_id = ? AND pid = ? AND start_time = ?`, []any{p.BootID, p.PID, u64col(p.StartTime)}},
		{q.Endpoint != "", `endpoint = ?`, []any{q.Endpoint}},
		{q.Domain != "", `domain = ?`, []any{q.Domain}},
		{q.Outcome != forensics.OutcomeUnknown, `outcome = ?`, []any{q.Outcome}},
		// json_each keeps a large drill-down to one bound parameter.
		{len(ids) > 0, `id IN (SELECT value FROM json_each(?))`, []any{"[" + strings.Join(ids, ",") + "]"}},
		{q.Phase != nil, `segment IN (SELECT id FROM segments WHERE phase = ?)`, []any{phaseArg(q.Phase)}},
		{q.AfterID != 0, `id > ?`, []any{q.AfterID}},
	}
	return joinConds(conds)
}

// joinConds ANDs the enabled conditions: SQL text only from constant fragments, values bound.
func joinConds(conds []cond) (where string, args []any) {
	var parts []string
	for _, c := range conds {
		if c.on {
			parts = append(parts, c.sql)
			args = append(args, c.args...)
		}
	}
	if len(parts) == 0 {
		return "", nil
	}
	return " WHERE " + strings.Join(parts, " AND "), args
}

// Records returns the records q selects, oldest (lowest id) first.
func (s *DB) Records(ctx context.Context, q Query) ([]forensics.Record, error) { //nolint:gocritic // Store signature
	where, args := q.where()
	stmt := `SELECT ` + recordCols + ` FROM records` + where + ` ORDER BY id` //nolint:gosec // see joinConds
	if q.Limit > 0 {
		stmt += ` LIMIT ` + strconv.Itoa(q.Limit)
	}
	rows, err := s.db.QueryContext(ctx, stmt, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []forensics.Record
	for rows.Next() {
		r, err := scanRecord(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func phaseArg(p *Phase) any {
	if p == nil {
		return nil
	}
	return *p
}
