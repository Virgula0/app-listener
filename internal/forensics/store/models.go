package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/mattn/go-sqlite3"

	"github.com/Virgula0/app-listener/internal/forensics/model"
)

// ErrExists: a model with that name is already stored.
var ErrExists = errors.New("forensics: name already in use")

// ModelInfo is a stored model's metadata (`model ls`); the blob and MAC stay in the store.
type ModelInfo struct {
	ID      int64      `json:"id"`
	Name    string     `json:"name"`
	Hash    string     `json:"hash"`
	Card    model.Card `json:"card"`
	Created time.Time  `json:"created"`
	Size    int64      `json:"size"`
	Loaded  bool       `json:"loaded"`
}

// ModelStore keeps fitted models. The store MACs them under its forensics key, which never leaves
// it: a model is only ever handed out verified and decoded.
type ModelStore interface {
	// SaveModel stores blob under its card's name once it decodes on this binary's schema.
	SaveModel(ctx context.Context, blob []byte) (ModelInfo, error)
	Models(ctx context.Context) ([]ModelInfo, error)
	// FindModel is ref's metadata (see OpenModel) without verifying the model.
	FindModel(ctx context.Context, ref string) (ModelInfo, error)
	// OpenModel verifies and decodes the model named ref, or whose hash starts with ref (>= 8 hex).
	OpenModel(ctx context.Context, ref string) (ModelInfo, *model.Container, error)
	// LoadedModel is the model the daemon scores with; ErrNotFound when none is loaded.
	LoadedModel(ctx context.Context) (ModelInfo, *model.Container, error)
	// SetLoaded marks id loaded (unloading any other: one model scores) or unloads it.
	SetLoaded(ctx context.Context, id int64, loaded bool) error
	// RemoveModel deletes id; ErrLoaded while it is loaded.
	RemoveModel(ctx context.Context, id int64) error
}

var _ ModelStore = (*DB)(nil)

// minHashRef is the shortest hash prefix a model or snapshot ref may be.
const minHashRef = 8

const (
	modelCols    = `id, name, hash, card, created, length(blob), loaded`
	openModelSQL = `SELECT ` + modelCols + `, blob, mac FROM models WHERE `
	openByID     = openModelSQL + `id = ?`
	openLoaded   = openModelSQL + `loaded = 1`
)

func (s *DB) SaveModel(ctx context.Context, blob []byte) (ModelInfo, error) {
	c, err := model.Decode(blob)
	if err == nil {
		err = model.CheckSchema(&c.Header)
	}
	if err != nil {
		return ModelInfo{}, err
	}
	card, err := model.CardOf(c)
	if err != nil {
		return ModelInfo{}, err
	}
	if card.Name == "" || strings.ContainsFunc(card.Name, func(r rune) bool { return r < 0x20 || r == 0x7f }) {
		return ModelInfo{}, errors.New("forensics model: the card has no usable name")
	}
	sum := sha256.Sum256(blob)
	m := ModelInfo{Name: card.Name, Hash: hex.EncodeToString(sum[:]), Card: card, Created: s.now(),
		Size: int64(len(blob))}
	res, err := s.db.ExecContext(ctx, `INSERT INTO models (name, hash, card, created, blob, mac) VALUES (?, ?, ?, ?, ?, ?)`,
		m.Name, m.Hash, string(c.Header.Card), m.Created.UnixNano(), blob, model.Seal(s.key, blob))
	var se sqlite3.Error
	if errors.As(err, &se) && se.ExtendedCode == sqlite3.ErrConstraintUnique {
		return ModelInfo{}, fmt.Errorf("model %q: %w", m.Name, ErrExists)
	}
	if err != nil {
		return ModelInfo{}, err
	}
	m.ID, err = res.LastInsertId()
	return m, err
}

// scanModel scans modelCols, then extra (the blob and MAC when selected).
func scanModel(sc interface{ Scan(...any) error }, extra ...any) (ModelInfo, error) {
	var (
		m       ModelInfo
		card    string
		created int64
		loaded  int
	)
	if err := sc.Scan(append([]any{&m.ID, &m.Name, &m.Hash, &card, &created, &m.Size, &loaded}, extra...)...); err != nil {
		return ModelInfo{}, err
	}
	// The card was decoded once at save; a row edited since fails the MAC at open.
	_ = json.Unmarshal([]byte(card), &m.Card)
	m.Created, m.Loaded = time.Unix(0, created), loaded == 1
	return m, nil
}

func (s *DB) Models(ctx context.Context) ([]ModelInfo, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+modelCols+` FROM models ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ModelInfo
	for rows.Next() {
		m, err := scanModel(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

func (s *DB) FindModel(ctx context.Context, ref string) (ModelInfo, error) {
	id, err := s.modelID(ctx, ref)
	if err != nil {
		return ModelInfo{}, err
	}
	return scanModel(s.db.QueryRowContext(ctx, `SELECT `+modelCols+` FROM models WHERE id = ?`, id))
}

func (s *DB) OpenModel(ctx context.Context, ref string) (ModelInfo, *model.Container, error) {
	id, err := s.modelID(ctx, ref)
	if err != nil {
		return ModelInfo{}, nil, err
	}
	return s.openModel(ctx, openByID, id)
}

// isHashRef: ref can only be a hash or a usable prefix of one.
func isHashRef(ref string) bool {
	return len(ref) >= minHashRef && strings.Trim(strings.ToLower(ref), "0123456789abcdef") == ""
}

// modelID resolves ref: an exact name, else a unique hash prefix of at least minHashRef chars.
func (s *DB) modelID(ctx context.Context, ref string) (int64, error) {
	var id int64
	err := s.db.QueryRowContext(ctx, `SELECT id FROM models WHERE name = ?`, ref).Scan(&id)
	if !errors.Is(err, sql.ErrNoRows) {
		return id, err
	}
	if !isHashRef(ref) {
		return 0, fmt.Errorf("model %q: %w", ref, ErrNotFound)
	}
	rows, err := s.db.QueryContext(ctx, `SELECT id FROM models WHERE substr(hash, 1, ?) = ?`, len(ref), strings.ToLower(ref))
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	var ids []int64
	for rows.Next() {
		if err := rows.Scan(&id); err != nil {
			return 0, err
		}
		ids = append(ids, id)
	}
	switch {
	case rows.Err() != nil:
		return 0, rows.Err()
	case len(ids) == 0:
		return 0, fmt.Errorf("model %q: %w", ref, ErrNotFound)
	case len(ids) > 1:
		return 0, fmt.Errorf("model %q matches %d models: give more of the hash", ref, len(ids))
	}
	return ids[0], nil
}

// openModel runs query (openByID or openLoaded) and verifies the row's model.
func (s *DB) openModel(ctx context.Context, query string, args ...any) (ModelInfo, *model.Container, error) {
	var blob, mac []byte
	row := s.db.QueryRowContext(ctx, query, args...)
	info, err := scanModel(row, &blob, &mac)
	if errors.Is(err, sql.ErrNoRows) {
		return ModelInfo{}, nil, fmt.Errorf("model: %w", ErrNotFound)
	}
	if err != nil {
		return ModelInfo{}, nil, err
	}
	c, err := model.Open(s.key, blob, mac)
	if err != nil {
		return ModelInfo{}, nil, err
	}
	// Report the card the MAC covers, not the row's copy.
	if info.Card, err = model.CardOf(c); err != nil {
		return ModelInfo{}, nil, err
	}
	return info, c, nil
}

func (s *DB) LoadedModel(ctx context.Context) (ModelInfo, *model.Container, error) {
	return s.openModel(ctx, openLoaded)
}

func (s *DB) SetLoaded(ctx context.Context, id int64, loaded bool) error {
	return s.inTx(ctx, func(tx *sql.Tx) error {
		var n int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM models WHERE id = ?`, id).Scan(&n); err != nil {
			return err
		}
		if n == 0 {
			return fmt.Errorf("model %d: %w", id, ErrNotFound)
		}
		// The next model scores from its own load on.
		if _, err := tx.ExecContext(ctx, `DELETE FROM scoring`); err != nil {
			return err
		}
		if !loaded {
			_, err := tx.ExecContext(ctx, `UPDATE models SET loaded = 0 WHERE id = ?`, id)
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE models SET loaded = 0 WHERE loaded = 1`); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `UPDATE models SET loaded = 1 WHERE id = ?`, id)
		return err
	})
}

func (s *DB) RemoveModel(ctx context.Context, id int64) error {
	return s.inTx(ctx, func(tx *sql.Tx) error {
		var loaded int
		err := tx.QueryRowContext(ctx, `SELECT loaded FROM models WHERE id = ?`, id).Scan(&loaded)
		switch {
		case errors.Is(err, sql.ErrNoRows):
			return fmt.Errorf("model %d: %w", id, ErrNotFound)
		case err != nil:
			return err
		case loaded == 1:
			return fmt.Errorf("model %d is loaded: %w", id, ErrLoaded)
		}
		_, err = tx.ExecContext(ctx, `DELETE FROM models WHERE id = ?`, id)
		return err
	})
}
