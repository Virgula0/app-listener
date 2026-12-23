package store

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	_ "github.com/mattn/go-sqlite3" // database/sql driver

	"github.com/Virgula0/app-listener/internal/forensics/integrity"
	"github.com/Virgula0/app-listener/internal/forensics/store/embeds"
)

// DB is the sqlite Store.
type DB struct {
	db  *sql.DB
	key *integrity.Key
	now func() time.Time
}

var _ Store = (*DB)(nil)

var schemaFS = embeds.Schema()

// Open opens (creating and migrating) the store at dbPath. master supplies the fscrypt master key
// bytes the MAC key is derived from; a key that can't be read refuses the open.
func Open(dbPath string, master io.Reader) (*DB, error) {
	key, err := integrity.Load(master)
	if err != nil {
		return nil, err
	}
	if perr := preparePath(dbPath); perr != nil {
		return nil, fmt.Errorf("forensics store %s: %w", dbPath, perr)
	}
	dsn := "file:" + dbPath + "?_journal_mode=PERSIST&_busy_timeout=10000&_txlock=immediate&_sync=FULL"
	db, err := sql.Open("sqlite3", dsn)
	if err != nil {
		return nil, err
	}
	// One connection: every read-modify-write runs in an immediate transaction, so they serialize.
	db.SetMaxOpenConns(1)
	if err := migrate(context.Background(), db); err != nil {
		db.Close()
		return nil, fmt.Errorf("forensics store %s: %w", dbPath, err)
	}
	return &DB{db: db, key: key, now: time.Now}, nil
}

// Close closes the database.
func (s *DB) Close() error { return s.db.Close() }

// preparePath creates the directory (0700) and the database and its journal (0600), refusing any
// symlink, a group/other-accessible mode or another owner: forensics.db discloses protected paths.
// The journal is pre-created because the daemon's self guard lets it rewrite files there, never
// create them (binledger does the same).
func preparePath(dbPath string) error {
	abs, err := filepath.Abs(dbPath)
	if err != nil {
		return err
	}
	dir := filepath.Dir(abs)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if resolved, err := filepath.EvalSymlinks(dir); err != nil || resolved != dir {
		return fmt.Errorf("directory %s is reached through a symlink", dir)
	}
	if err := checkPrivate(dir, true); err != nil {
		return err
	}
	for _, p := range []string{abs, abs + "-journal"} {
		f, err := os.OpenFile(p, os.O_CREATE|os.O_EXCL|os.O_WRONLY|syscall.O_NOFOLLOW, 0o600)
		switch {
		case errors.Is(err, os.ErrExist):
		case err != nil:
			return err
		default:
			if err := f.Close(); err != nil {
				return err
			}
		}
		if err := checkPrivate(p, false); err != nil {
			return err
		}
	}
	return nil
}

func checkPrivate(p string, wantDir bool) error {
	fi, err := os.Lstat(p)
	if err != nil {
		return err
	}
	switch {
	case wantDir && !fi.IsDir(), !wantDir && !fi.Mode().IsRegular():
		return fmt.Errorf("%s: unexpected file type %s", p, fi.Mode().Type())
	case fi.Mode().Perm()&0o077 != 0:
		return fmt.Errorf("%s: mode %04o is accessible to group/other", p, fi.Mode().Perm())
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || int(st.Uid) != os.Geteuid() {
		return fmt.Errorf("%s: not owned by uid %d", p, os.Geteuid())
	}
	return nil
}

// migrate applies schema/NNN_*.sql above the database's user_version, each with its version bump
// in one transaction. A database from a newer schema is refused, never downgraded.
func migrate(ctx context.Context, db *sql.DB) error {
	var have int
	if err := db.QueryRowContext(ctx, `PRAGMA user_version`).Scan(&have); err != nil {
		return err
	}
	if have > SchemaVersion {
		return fmt.Errorf("schema v%d is newer than this binary's v%d", have, SchemaVersion)
	}
	files, err := fs.Glob(schemaFS, "schema/*.sql")
	if err != nil {
		return err
	}
	slices.Sort(files)
	for _, f := range files {
		n, err := strconv.Atoi(strings.SplitN(path.Base(f), "_", 2)[0])
		if err != nil || n > SchemaVersion {
			return fmt.Errorf("%s: bad migration number", f)
		}
		if n <= have {
			continue
		}
		if err := applyMigration(ctx, db, f, n); err != nil {
			return fmt.Errorf("%s: %w", f, err)
		}
		have = n
	}
	if have != SchemaVersion {
		return fmt.Errorf("schema at v%d after migrating, want v%d", have, SchemaVersion)
	}
	return nil
}

func applyMigration(ctx context.Context, db *sql.DB, f string, n int) error {
	stmts, err := fs.ReadFile(schemaFS, f)
	if err != nil {
		return err
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck // no-op after Commit
	if _, err := tx.ExecContext(ctx, string(stmts)); err != nil {
		return err
	}
	if n == findingKeysVersion {
		if err := fillFindingKeys(ctx, tx); err != nil {
			return err
		}
	}
	if _, err := tx.ExecContext(ctx, `PRAGMA user_version = `+strconv.Itoa(n)); err != nil {
		return err
	}
	return tx.Commit()
}

// inTx runs fn in one immediate transaction. fn must use tx only: the pool has one connection.
func (s *DB) inTx(ctx context.Context, fn func(tx *sql.Tx) error) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck // no-op after Commit
	if err := fn(tx); err != nil {
		return err
	}
	return tx.Commit()
}

// u64col stores a uint64 bit-cast to INTEGER: sqlite is signed and the driver refuses uint64s
// above 1<<63 (dev keys carry multicall tag bits).
type u64col uint64

func (v u64col) Value() (driver.Value, error) { return int64(v), nil } //nolint:gosec // bit-cast, reversed by Scan

func (v *u64col) Scan(src any) error {
	n, ok := src.(int64)
	if !ok {
		return fmt.Errorf("forensics store: integer column holds %T", src)
	}
	*v = u64col(n) //nolint:gosec // bit-cast of Value
	return nil
}
