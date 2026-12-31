package guard

import (
	"errors"
	"fmt"
	"os"

	cilium "github.com/cilium/ebpf"
	log "github.com/sirupsen/logrus"
	"golang.org/x/sys/unix"

	ebpf "github.com/Virgula0/app-listener/internal/infrastructure"
)

// remounted takes back key, f's, superseded because its filesystem was unmounted (guard_sb_delete):
// the whitelisted path resolves to it again with the content this guard pinned. Read afresh: a hash
// cached by inode and times may be another image's. f keeps the filesystem mounted meanwhile. A user's
// FUSE server can answer each read differently: never one of those.
func (g *Guard) remounted(path string, f *os.File, key GuardInodeKey) bool {
	if mark, ok := supersededMark(key); !ok || mark.Freed != exeFreedSB {
		return false
	}
	g.mu.Lock()
	st := g.binaryVerifyStates[path]
	pinned := st != nil && st.hashed && !st.demoted
	var want [32]byte
	if pinned {
		want = st.hash
	}
	g.mu.Unlock()
	var fs unix.Statfs_t
	if !pinned || unix.Fstatfs(int(f.Fd()), &fs) != nil || fs.Type == unix.FUSE_SUPER_MAGIC {
		return false
	}
	entry, err := ebpf.ComputeBinaryEntryFile(f, path)
	if err != nil || entry.Hash != want {
		return false
	}
	supersede.mu.Lock()
	defer supersede.mu.Unlock()
	maps, err := supersedeMaps()
	if err != nil {
		return false
	}
	if err := maps[GuardMapExeSuperseded].Delete(key); err != nil && !errors.Is(err, cilium.ErrKeyNotExist) {
		log.Warnf("guard %s: taking back %s after its filesystem was mounted again: %v", g.path, path, err)
		return false
	}
	log.Infof("guard %s: %s is back, its filesystem mounted again (inode %d)", g.path, path, key.Ino)
	return true
}

// NoteSubvolume records in m (exe_subvols) the superblock of the btrfs subvolume that key, f's, names:
// its unmount is only reported by the superblock's device. Nothing to do on other filesystems.
func NoteSubvolume(m *cilium.Map, f *os.File, dev uint64) error {
	if dev>>20 != 0 {
		return nil // a block device's: the superblock's own
	}
	sbdev, err := ebpf.SuperblockDev(int(f.Fd()))
	if err != nil {
		return fmt.Errorf("superblock of %s: %w", f.Name(), err)
	}
	if sbdev == dev {
		return nil
	}
	return m.Put(dev, sbdev)
}

func noteSubvolume(f *os.File, key GuardInodeKey) {
	maps, err := supersedeMaps()
	if err == nil {
		err = NoteSubvolume(maps[GuardMapExeSubvols], f, key.Real().Dev)
	}
	if err != nil {
		log.Warnf("guard: %v: an unmount of its filesystem won't be noticed", err)
	}
}

func noteSubvolumeOf(path string, key GuardInodeKey) {
	if key.Real().Dev>>20 != 0 {
		return
	}
	f, err := ebpf.OpenConfined(path)
	if err != nil {
		return // gone since it was resolved: nothing runs from there
	}
	defer f.Close()
	if dev, ino, err := ebpf.StatFile(f); err == nil && (GuardInodeKey{Dev: dev, Ino: ino}) == key.Real() {
		noteSubvolume(f, key)
	}
}
