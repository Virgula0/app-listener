package ebpf

import (
	"errors"
	"fmt"
	"os"

	"golang.org/x/sys/unix"
)

// DirRef names a directory by its inode, wherever it was moved: its path belongs to whoever owns a directory above.
// Name is set for a single file and is its name in that directory.
type DirRef struct {
	Dev  uint64 // KernelDev
	Dir  InodeGen
	Name string
}

// ErrDirGone: the directory was deleted, or its filesystem is mounted nowhere.
var ErrDirGone = errors.New("the directory no longer exists or its filesystem is not mounted")

// RefDir returns the DirRef of the open directory d. ErrNoInodeGen: its filesystem has none.
func RefDir(d *os.File) (DirRef, error) {
	dev, err := devOf(int(d.Fd()))
	if err != nil {
		return DirRef{}, err
	}
	gen, err := InodeGenAt(int(d.Fd()), ".")
	if err != nil {
		return DirRef{}, fmt.Errorf("%s: %w", d.Name(), err)
	}
	return DirRef{Dev: dev, Dir: gen}, nil
}

// Open opens the directory through any mount of its filesystem. A mount can be hidden under another one, a user's
// FUSE too, so only ErrDirGone means there is nothing left to open.
func (r DirRef) Open() (*os.File, error) {
	mounts, err := ReadMountinfo()
	if err != nil {
		return nil, err
	}
	err = ErrDirGone
	for _, m := range mounts {
		if uint64(m.Dev) != r.Dev {
			continue
		}
		mount, mountErr := openMount(m.Mountpoint, r.Dev)
		if mountErr != nil {
			err = fmt.Errorf("no usable mount of its filesystem: %w", mountErr)
			continue
		}
		fd, openErr := r.Dir.Open(int(mount.Fd()), unix.O_RDONLY|unix.O_DIRECTORY)
		mount.Close()
		if errors.Is(openErr, unix.ESTALE) {
			return nil, ErrDirGone
		}
		if openErr != nil {
			return nil, fmt.Errorf("opening directory inode %d: %w", r.Dir.Ino, openErr)
		}
		return os.NewFile(uintptr(fd), fmt.Sprintf("/proc/self/fd/%d", fd)), nil
	}
	return nil, err
}

func openMount(path string, dev uint64) (*os.File, error) {
	fd, err := unix.Open(path, unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	defer unix.Close(fd)
	if got, err := devOf(fd); err != nil || got != dev { // before a real open, which a FUSE server could hold up
		return nil, errors.Join(fmt.Errorf("%s: another filesystem is mounted over it", path), err)
	}
	return os.OpenFile(fmt.Sprintf("/proc/self/fd/%d", fd), os.O_RDONLY|unix.O_DIRECTORY, 0)
}

func devOf(fd int) (uint64, error) {
	var sx unix.Statx_t
	if err := unix.Statx(fd, "", unix.AT_EMPTY_PATH|unix.AT_STATX_DONT_SYNC, unix.STATX_INO, &sx); err != nil {
		return 0, err
	}
	return KernelDev(sx.Dev_major, sx.Dev_minor), nil
}
