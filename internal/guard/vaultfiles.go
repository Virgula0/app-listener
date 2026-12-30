package guard

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	log "github.com/sirupsen/logrus"
	"golang.org/x/sys/unix"

	ebpf "github.com/Virgula0/app-listener/internal/infrastructure"
)

// fscrypt lets a locked vault's owner link a file out of it and remove the name inside, with no key: while no
// guard is attached nothing refuses it, and afterwards nothing in the vault tells of it. So the daemon lists
// what each vault holds before its guards go, and a file missing from the locked vault at the next start is
// marked left behind (guard_left_behind) before the unlock.

// WithVaultFiles gives what the vault at the root held when its last guard went, for ClaimLockedTree.
func WithVaultFiles(files []ebpf.InodeGen) GuardOption {
	return func(g *Guard) { g.vaultFiles = files }
}

// LockedVaultFiles lists every regular file of the vault at root, locked or not. Files of another filesystem
// mounted in it are left out: they are not the vault's.
func LockedVaultFiles(root string) ([]ebpf.InodeGen, error) {
	dev, _, err := ebpf.StatInode(root)
	if err != nil {
		return nil, err
	}
	var files []ebpf.InodeGen
	err = filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err == nil && d.Type().IsRegular() {
			var st unix.Stat_t
			if err = unix.Lstat(p, &st); err == nil && ebpf.KernelDev(unix.Major(st.Dev), unix.Minor(st.Dev)) == dev {
				var f ebpf.InodeGen
				if f, err = ebpf.StatInodeGen(p); err == nil {
					files = append(files, f)
				}
			}
		}
		if p != root && errors.Is(err, os.ErrNotExist) {
			return nil // a whitelisted program may delete one meanwhile
		}
		return err
	})
	if err != nil {
		return nil, fmt.Errorf("listing the vault %s: %w", root, err)
	}
	return files, nil
}

// markTakenOut marks left behind every file of g.vaultFiles that a full walk of the locked vault (held) didn't
// meet and that still exists somewhere. The guard is attached: none can leave after the walk.
func (g *Guard) markTakenOut(root *rootHandle, held map[GuardInodeKey]struct{}) error {
	dir, err := unix.Open(root.proc, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("opening the locked %s: %w", g.path, err)
	}
	defer unix.Close(dir)
	var taken []ebpf.InodeGen
	for _, f := range g.vaultFiles {
		key := GuardInodeKey{Dev: root.key.Dev, Ino: f.Ino}
		if _, ok := held[key]; ok || f.Gone(dir) {
			continue
		}
		mark := GuardLeftMark{ResId: g.resID, Gen: f.Gen, Restored: 1}
		if err := g.objs().GuardLeftBehind.Put(key, mark); errors.Is(err, unix.E2BIG) {
			return fmt.Errorf("too many files were taken out of the locked %s to guard them all: %w", g.path, err)
		} else if err != nil {
			return fmt.Errorf("marking inode %d, taken out of the locked %s: %w", f.Ino, g.path, err)
		}
		taken = append(taken, f)
	}
	g.mu.Lock()
	g.takenOut = taken
	g.mu.Unlock()
	if len(taken) > 0 {
		leftEdits.Add(1)
		log.Warnf("guard %s: SECURITY: %d file(s) were taken out of the locked vault while no guard protected it: denied under "+
			"any other name they have", g.path, len(taken))
	}
	return nil
}

// TakenOut is what ClaimLockedTree marked: a short-lived guard's marks go with it, so its caller saves them.
func (g *Guard) TakenOut() []ebpf.InodeGen {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.takenOut
}
