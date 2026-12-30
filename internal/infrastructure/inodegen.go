package ebpf

import (
	"encoding/binary"
	"errors"
	"fmt"

	"golang.org/x/sys/unix"
)

// InodeGen names a file on one filesystem across reboots: a reused number gets another generation.
type InodeGen struct {
	Ino uint64
	Gen uint32
}

// fileidIno32Gen is the kernel's FILEID_INO32_GEN: a handle of two native-endian u32, inode and generation.
// ext4 and f2fs, the filesystems a vault can lie on, use it.
const fileidIno32Gen = 1

// ErrNoInodeGen: the filesystem's file handles name no inode generation, or it has none.
var ErrNoInodeGen = errors.New("its filesystem's file handles name no inode generation")

// InodeGenAt reads the InodeGen of path, relative to the directory dirFD (never following a symlink), from its file
// handle: a locked fscrypt file can't be opened for FS_IOC_GETVERSION.
func InodeGenAt(dirFD int, path string) (InodeGen, error) {
	h, _, err := unix.NameToHandleAt(dirFD, path, 0)
	if errors.Is(err, unix.EOPNOTSUPP) {
		return InodeGen{}, fmt.Errorf("%s: %w", path, ErrNoInodeGen)
	}
	if err != nil {
		return InodeGen{}, fmt.Errorf("reading the file handle of %s: %w", path, err)
	}
	b := h.Bytes()
	if h.Type() != fileidIno32Gen || len(b) != 8 {
		return InodeGen{}, fmt.Errorf("%s: %w (type %d)", path, ErrNoInodeGen, h.Type())
	}
	return InodeGen{Ino: uint64(binary.NativeEndian.Uint32(b)), Gen: binary.NativeEndian.Uint32(b[4:])}, nil
}

// Open opens f on the filesystem dirFD (not O_PATH) is on. unix.ESTALE: it no longer exists.
func (f InodeGen) Open(dirFD, flags int) (fd int, err error) {
	if f.Ino > 1<<32-1 {
		return -1, fmt.Errorf("inode %d fits no file handle", f.Ino)
	}
	b := binary.NativeEndian.AppendUint32(nil, uint32(f.Ino))
	b = binary.NativeEndian.AppendUint32(b, f.Gen)
	return unix.OpenByHandleAt(dirFD, unix.NewFileHandle(fileidIno32Gen, b), flags|unix.O_CLOEXEC)
}

// Gone reports that f no longer exists on the filesystem dirFD (not O_PATH) is on: no name and no descriptor is
// left. Anything but the kernel's word for it counts as still there.
func (f InodeGen) Gone(dirFD int) bool {
	fd, err := f.Open(dirFD, unix.O_PATH)
	if err != nil {
		return errors.Is(err, unix.ESTALE)
	}
	unix.Close(fd)
	return false
}
