package binledger

import (
	"context"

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

// SaveLeftBehind makes files the rows of the paths it names. Any other path keeps its own: a section
// taken out of the config and put back later finds them.
func (l *Ledger) SaveLeftBehind(files map[string][]ebpf.InodeGen) error {
	return l.inTx(func(exec func(query string, args ...any) error) error {
		for path, list := range files {
			if err := exec(`DELETE FROM left_behind WHERE path = ?`, path); err != nil {
				return err
			}
			for _, f := range list {
				if err := exec(`INSERT OR REPLACE INTO left_behind (path, ino, gen) VALUES (?, ?, ?)`,
					path, int64(f.Ino), int64(f.Gen)); err != nil { //nolint:gosec // bit-cast
					return err
				}
			}
		}
		return nil
	})
}
