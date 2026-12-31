package guard

import (
	"errors"
	"fmt"
	"os"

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

// LockedVaultFiles lists every regular file of the vault dir, locked or not. Files of another filesystem mounted in
// it are left out: they are not the vault's. Directories are opened by handle, not by path: their owner can nest
// them deeper than any path may be long. ebpf.ErrNoInodeGen: the filesystem can't tell its files apart.
func LockedVaultFiles(dir *os.File) ([]ebpf.InodeGen, error) {
	mount := int(dir.Fd())
	self, err := statFD(mount)
	if err != nil {
		return nil, fmt.Errorf("listing the vault %s: %w", dir.Name(), err)
	}
	w := vaultWalk{dev: self.key.Dev}
	err = w.dir(dir)
	for err == nil && len(w.dirs) > 0 {
		h := w.dirs[len(w.dirs)-1]
		w.dirs = w.dirs[:len(w.dirs)-1]
		err = w.byHandle(mount, h)
	}
	if err != nil {
		return nil, fmt.Errorf("listing the vault %s: %w", dir.Name(), err)
	}
	return w.files, nil
}

type vaultWalk struct {
	dev   uint64
	files []ebpf.InodeGen
	dirs  []ebpf.InodeGen // still to list
}

func (w *vaultWalk) byHandle(mount int, h ebpf.InodeGen) error {
	fd, err := h.Open(mount, unix.O_RDONLY|unix.O_DIRECTORY)
	if errors.Is(err, unix.ESTALE) {
		return nil // deleted meanwhile
	}
	if err != nil {
		return fmt.Errorf("directory inode %d: %w", h.Ino, err)
	}
	d := os.NewFile(uintptr(fd), fmt.Sprintf("directory inode %d", h.Ino))
	defer d.Close()
	return w.dir(d)
}

func (w *vaultWalk) dir(d *os.File) error {
	names, err := d.Readdirnames(-1)
	if err != nil {
		return err
	}
	at := int(d.Fd())
	for _, name := range names {
		var st unix.Stat_t
		err := unix.Fstatat(at, name, &st, unix.AT_SYMLINK_NOFOLLOW)
		kind := st.Mode & unix.S_IFMT
		if err == nil && (kind == unix.S_IFREG || kind == unix.S_IFDIR) &&
			ebpf.KernelDev(unix.Major(st.Dev), unix.Minor(st.Dev)) == w.dev {
			var f ebpf.InodeGen
			if f, err = ebpf.InodeGenAt(at, name); err == nil && kind == unix.S_IFDIR {
				w.dirs = append(w.dirs, f)
			} else if err == nil {
				w.files = append(w.files, f)
			}
		}
		if err != nil && !errors.Is(err, unix.ENOENT) { // a whitelisted program may delete one meanwhile
			return fmt.Errorf("%s: %w", d.Name(), err)
		}
	}
	return nil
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
