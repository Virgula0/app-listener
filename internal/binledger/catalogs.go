package binledger

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/Virgula0/app-listener/internal/catalog"
)

// CatalogState is where a downloaded catalog stands. At most one row has each, but rejected.
type CatalogState string

const (
	CatalogActive   CatalogState = "active"
	CatalogPrevious CatalogState = "previous"
	// CatalogStaged was found by the daemon's own check: it waits for the operator, or for the daemon
	// to find that it gives no program access here.
	CatalogStaged CatalogState = "staged"
	// CatalogApproved waits for the daemon, which makes it active (ActivateCatalog) or rejects it.
	CatalogApproved CatalogState = "approved"
	CatalogRejected CatalogState = "rejected"
)

// StoredCatalog is one downloaded release. No active row: the catalog in the binary is in use.
type StoredCatalog struct {
	catalog.Bundle
	State CatalogState
	// Rollback: the operator asked to go back to it, so it may be older than the active one.
	Rollback bool
	// Note is why it was rejected, or what a staged or approved one is waiting for.
	Note      string
	UpdatedAt time.Time
}

// CatalogCheck is the last check for a new catalog release; zero times mean never.
type CatalogCheck struct {
	Serial               int64
	CheckedAt, Succeeded time.Time
	Error                string
}

// Catalogs lists the downloaded catalogs, the last one changed first.
func (l *Ledger) Catalogs() ([]StoredCatalog, error) {
	rows, err := l.db.QueryContext(context.Background(), `SELECT version, state, rollback, index_json, signature, catalog, note, updated_at
		FROM catalogs ORDER BY updated_at DESC, version`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []StoredCatalog
	for rows.Next() {
		var c StoredCatalog
		var at int64
		if err := rows.Scan(&c.Version, &c.State, &c.Rollback, &c.Index, &c.Signature, &c.Catalog, &c.Note, &at); err != nil {
			return nil, err
		}
		c.UpdatedAt = time.Unix(at, 0)
		out = append(out, c)
	}
	return out, rows.Err()
}

// CatalogIn returns the catalog in state, nil when there is none.
func (l *Ledger) CatalogIn(state CatalogState) (*StoredCatalog, error) {
	all, err := l.Catalogs()
	if err != nil {
		return nil, err
	}
	for i := range all {
		if all[i].State == state {
			return &all[i], nil
		}
	}
	return nil, nil
}

// inTx runs steps in one transaction.
func (l *Ledger) inTx(steps func(exec func(query string, args ...any) error) error) error {
	tx, err := l.db.BeginTx(context.Background(), nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck // no-op after Commit
	err = steps(func(query string, args ...any) error {
		_, execErr := tx.ExecContext(context.Background(), query, args...)
		return execErr
	})
	if err != nil {
		return err
	}
	return tx.Commit()
}

// ApproveCatalog stores b for the daemon to apply, in place of any other one waiting. The active
// catalog can't be approved again.
func (l *Ledger) ApproveCatalog(b *catalog.Bundle, rollback bool) error {
	active, err := l.CatalogIn(CatalogActive)
	if err != nil {
		return err
	}
	if active != nil && active.Version == b.Version {
		return fmt.Errorf("catalog %s is already in use", b.Version)
	}
	return l.inTx(func(exec func(string, ...any) error) error {
		if err := exec(`DELETE FROM catalogs WHERE state IN ('staged', 'approved')`); err != nil {
			return err
		}
		return exec(`INSERT OR REPLACE INTO catalogs (version, state, rollback, index_json, signature, catalog, note, updated_at)
			VALUES (?, 'approved', ?, ?, ?, ?, '', ?)`, b.Version, rollback, b.Index, b.Signature, b.Catalog, time.Now().Unix())
	})
}

// StageCatalog keeps b until someone approves it, in place of any other staged one. False: b is stored
// in another state already (in use, approved, or rejected on this host), which stays.
func (l *Ledger) StageCatalog(b *catalog.Bundle) (bool, error) {
	err := l.inTx(func(exec func(string, ...any) error) error {
		if err := exec(`DELETE FROM catalogs WHERE state = 'staged' AND version <> ?`, b.Version); err != nil {
			return err
		}
		return exec(`INSERT INTO catalogs (version, state, index_json, signature, catalog, updated_at)
			VALUES (?, 'staged', ?, ?, ?, ?) ON CONFLICT (version) DO NOTHING`, b.Version, b.Index, b.Signature, b.Catalog, time.Now().Unix())
	})
	if err != nil {
		return false, err
	}
	c, err := l.CatalogIn(CatalogStaged)
	return c != nil && c.Version == b.Version, err
}

// ErrCatalogNotApproved: another command replaced or removed the approved catalog meanwhile.
var ErrCatalogNotApproved = errors.New("the catalog is not approved any more")

// ActivateCatalog makes version, approved or staged, the active one. What it replaces becomes the only
// previous one, or is rejected when the operator rolled back from it.
func (l *Ledger) ActivateCatalog(version string) error {
	c, err := l.waiting(version)
	if err != nil {
		return err
	}
	if c == nil {
		return fmt.Errorf("%s: %w", version, ErrCatalogNotApproved)
	}
	now := time.Now().Unix()
	return l.inTx(func(exec func(string, ...any) error) error {
		if err := exec(`DELETE FROM catalogs WHERE state = 'previous'`); err != nil {
			return err
		}
		demote := `UPDATE catalogs SET state = 'previous', note = '', updated_at = ? WHERE state = 'active'`
		args := []any{now}
		if c.Rollback {
			demote = `UPDATE catalogs SET state = 'rejected', note = ?, updated_at = ? WHERE state = 'active'`
			args = []any{"rolled back to " + version, now}
		}
		if err := exec(demote, args...); err != nil {
			return err
		}
		return exec(`UPDATE catalogs SET state = 'active', rollback = 0, note = '', updated_at = ? WHERE version = ?`, now, version)
	})
}

// waiting returns version while it is approved or staged, else nil.
func (l *Ledger) waiting(version string) (*StoredCatalog, error) {
	for _, state := range []CatalogState{CatalogApproved, CatalogStaged} {
		if c, err := l.CatalogIn(state); err != nil || c != nil && c.Version == version {
			return c, err
		}
	}
	return nil, nil
}

// RejectCatalog marks version as failed because of why. When it was the active one, prev (the version
// in use before it, if stored) takes its place again.
func (l *Ledger) RejectCatalog(version, prev, why string) error {
	active, err := l.CatalogIn(CatalogActive)
	if err != nil {
		return err
	}
	now := time.Now().Unix()
	return l.inTx(func(exec func(string, ...any) error) error {
		if err := exec(`UPDATE catalogs SET state = 'rejected', rollback = 0, note = ?, updated_at = ? WHERE version = ?`, why, now, version); err != nil {
			return err
		}
		if active == nil || active.Version != version {
			return nil
		}
		return exec(`UPDATE catalogs SET state = 'active', note = '', updated_at = ? WHERE version = ?`, now, prev)
	})
}

// NoteCatalog records what the approved or staged version waits for.
func (l *Ledger) NoteCatalog(version, note string) error {
	_, err := l.db.ExecContext(context.Background(), `UPDATE catalogs SET note = ? WHERE version = ? AND state IN ('approved', 'staged')`, note, version)
	return err
}

// DropCatalog forgets version.
func (l *Ledger) DropCatalog(version string) error {
	_, err := l.db.ExecContext(context.Background(), `DELETE FROM catalogs WHERE version = ?`, version)
	return err
}

const catalogSettledKey = "catalog_settled"

// SettledCatalog is the last catalog whose grants reached daemon.conf, "" before the first.
func (l *Ledger) SettledCatalog() (string, error) {
	var v string
	err := l.db.QueryRowContext(context.Background(), `SELECT value FROM meta WHERE key = ?`, catalogSettledKey).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return v, err
}

// SettleCatalog records that version's grants are in daemon.conf, with the rules restricting them.
func (l *Ledger) SettleCatalog(version string) error {
	_, err := l.db.ExecContext(context.Background(), `INSERT OR REPLACE INTO meta (key, value) VALUES (?, ?)`, catalogSettledKey, version)
	return err
}

// LastCatalogCheck reads the last check.
func (l *Ledger) LastCatalogCheck() (CatalogCheck, error) {
	var c CatalogCheck
	var checked, succeeded int64
	err := l.db.QueryRowContext(context.Background(), `SELECT serial, checked_at, succeeded_at, error FROM catalog_check WHERE id = 1`).
		Scan(&c.Serial, &checked, &succeeded, &c.Error)
	if errors.Is(err, sql.ErrNoRows) {
		return CatalogCheck{}, nil
	}
	if err != nil {
		return CatalogCheck{}, err
	}
	c.CheckedAt = time.Unix(checked, 0)
	if succeeded != 0 {
		c.Succeeded = time.Unix(succeeded, 0)
	}
	return c, nil
}

// RecordCatalogCheck records a check that saw the index serial, or failed with checkErr. The serial
// kept never goes down.
func (l *Ledger) RecordCatalogCheck(serial int64, checkErr error) error {
	now, msg, succeeded := time.Now().Unix(), "", int64(0)
	if checkErr != nil {
		msg = checkErr.Error()
	} else {
		succeeded = now
	}
	_, err := l.db.ExecContext(context.Background(), `INSERT INTO catalog_check (id, serial, checked_at, succeeded_at, error) VALUES (1, ?, ?, ?, ?)
		ON CONFLICT (id) DO UPDATE SET serial = max(serial, excluded.serial), checked_at = excluded.checked_at,
			succeeded_at = max(succeeded_at, excluded.succeeded_at), error = excluded.error`, serial, now, succeeded, msg)
	return err
}
