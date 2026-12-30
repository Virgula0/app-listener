package binledger

import (
	"context"
	"database/sql"
	"encoding/binary"
	"errors"
	"fmt"
	"path/filepath"
	"strings"

	ebpf "github.com/Virgula0/app-listener/internal/infrastructure"
)

// LeftBehind returns the files saved for every guarded path (guard.LeftBehindFiles).
func (l *Ledger) LeftBehind() (map[string][]ebpf.InodeGen, error) {
	rows, err := l.db.QueryContext(context.Background(), `SELECT path, ino, gen FROM left_behind`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string][]ebpf.InodeGen{}
	for rows.Next() {
		var path string
		var ino, gen int64
		if err := rows.Scan(&path, &ino, &gen); err != nil {
			return nil, err
		}
		out[path] = append(out[path], ebpf.InodeGen{Ino: uint64(ino), Gen: uint32(gen)}) //nolint:gosec // stored bit-cast
	}
	return out, rows.Err()
}

// LeftBehindAt returns the files saved for path; below adds those of every path under it.
func (l *Ledger) LeftBehindAt(path string, below bool) ([]ebpf.InodeGen, error) {
	all, err := l.LeftBehind()
	if err != nil {
		return nil, fmt.Errorf("reading the files %s left behind: %w", path, err)
	}
	path = filepath.Clean(path)
	files := all[path]
	if below {
		for p, list := range all {
			if strings.HasPrefix(p, path+"/") {
				files = append(files, list...)
			}
		}
	}
	return files, nil
}

// AddLeftBehind adds files to path's rows.
func (l *Ledger) AddLeftBehind(path string, files []ebpf.InodeGen) error {
	return l.inTx(func(exec func(query string, args ...any) error) error {
		return insertLeftBehind(exec, filepath.Clean(path), files)
	})
}

func insertLeftBehind(exec func(query string, args ...any) error, path string, files []ebpf.InodeGen) error {
	for _, f := range files {
		if err := exec(`INSERT OR REPLACE INTO left_behind (path, ino, gen) VALUES (?, ?, ?)`,
			path, int64(f.Ino), int64(f.Gen)); err != nil { //nolint:gosec // bit-cast
			return err
		}
	}
	return nil
}

// SaveLeftBehind makes files the rows of the paths it names. Any other path keeps its own: a section
// taken out of the config and put back later finds them.
func (l *Ledger) SaveLeftBehind(files map[string][]ebpf.InodeGen) error {
	return l.inTx(func(exec func(query string, args ...any) error) error {
		for path, list := range files {
			if err := exec(`DELETE FROM left_behind WHERE path = ?`, path); err != nil {
				return err
			}
			if err := insertLeftBehind(exec, path, list); err != nil {
				return err
			}
		}
		return nil
	})
}

const vaultFileSize = 12

// VaultFiles returns what the vault at root held when it was last saved; ok is false when nothing is.
func (l *Ledger) VaultFiles(root string) (files []ebpf.InodeGen, ok bool, err error) {
	var b []byte
	err = l.db.QueryRowContext(context.Background(), `SELECT files FROM vault_files WHERE root = ?`, filepath.Clean(root)).Scan(&b)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, false, nil
	}
	if err == nil && len(b)%vaultFileSize != 0 {
		err = errors.New("malformed row")
	}
	if err != nil {
		return nil, false, fmt.Errorf("reading what the vault %s held: %w", root, err)
	}
	files = make([]ebpf.InodeGen, 0, len(b)/vaultFileSize)
	for ; len(b) > 0; b = b[vaultFileSize:] {
		files = append(files, ebpf.InodeGen{Ino: binary.BigEndian.Uint64(b), Gen: binary.BigEndian.Uint32(b[8:])})
	}
	return files, true, nil
}

// SaveVaultFiles records what the vault at root holds.
func (l *Ledger) SaveVaultFiles(root string, files []ebpf.InodeGen) error {
	b := make([]byte, 0, len(files)*vaultFileSize)
	for _, f := range files {
		b = binary.BigEndian.AppendUint64(b, f.Ino)
		b = binary.BigEndian.AppendUint32(b, f.Gen)
	}
	return l.inTx(func(exec func(query string, args ...any) error) error {
		return exec(`INSERT OR REPLACE INTO vault_files (root, files) VALUES (?, ?)`, filepath.Clean(root), b)
	})
}

// DropVaultFiles forgets what the vault at root held.
func (l *Ledger) DropVaultFiles(root string) error {
	return l.inTx(func(exec func(query string, args ...any) error) error {
		return exec(`DELETE FROM vault_files WHERE root = ?`, filepath.Clean(root))
	})
}

// VaultDirs returns where the vaults of the last run really are, by root.
func (l *Ledger) VaultDirs() (map[string]ebpf.DirRef, error) {
	rows, err := l.db.QueryContext(context.Background(), `SELECT root, dev, ino, gen, name FROM vault_dirs`)
	if err != nil {
		return nil, fmt.Errorf("reading where the vaults are: %w", err)
	}
	defer rows.Close()
	out := map[string]ebpf.DirRef{}
	for rows.Next() {
		var root string
		var ref ebpf.DirRef
		var dev, ino, gen int64
		if err := rows.Scan(&root, &dev, &ino, &gen, &ref.Name); err != nil {
			return nil, fmt.Errorf("reading where the vaults are: %w", err)
		}
		ref.Dev, ref.Dir = uint64(dev), ebpf.InodeGen{Ino: uint64(ino), Gen: uint32(gen)} //nolint:gosec // stored bit-cast
		out[root] = ref
	}
	return out, rows.Err()
}

// SaveVaultDir records where the vault at root really is.
func (l *Ledger) SaveVaultDir(root string, ref ebpf.DirRef) error {
	return l.inTx(func(exec func(query string, args ...any) error) error {
		return exec(`INSERT OR REPLACE INTO vault_dirs (root, dev, ino, gen, name) VALUES (?, ?, ?, ?, ?)`,
			filepath.Clean(root), int64(ref.Dev), int64(ref.Dir.Ino), int64(ref.Dir.Gen), ref.Name) //nolint:gosec // bit-cast
	})
}

// DropVaultDir forgets where the vault at root is.
func (l *Ledger) DropVaultDir(root string) error {
	return l.inTx(func(exec func(query string, args ...any) error) error {
		return exec(`DELETE FROM vault_dirs WHERE root = ?`, filepath.Clean(root))
	})
}
