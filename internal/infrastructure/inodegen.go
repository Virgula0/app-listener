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

// StatInodeGen reads path's InodeGen (never following a symlink) from its file handle: a locked fscrypt file
// can't be opened for FS_IOC_GETVERSION.
func StatInodeGen(path string) (InodeGen, error) {
	h, _, err := unix.NameToHandleAt(unix.AT_FDCWD, path, 0)
	if err != nil {
		return InodeGen{}, fmt.Errorf("reading the file handle of %s: %w", path, err)
	}
	b := h.Bytes()
	if h.Type() != fileidIno32Gen || len(b) != 8 {
		return InodeGen{}, fmt.Errorf("%s: its filesystem's handles (type %d) name no inode generation", path, h.Type())
	}
	return InodeGen{Ino: uint64(binary.NativeEndian.Uint32(b)), Gen: binary.NativeEndian.Uint32(b[4:])}, nil
}

// Gone reports that f no longer exists on the filesystem dirFD (not O_PATH) is on: no name and no descriptor is
// left. Anything but the kernel's word for it counts as still there.
func (f InodeGen) Gone(dirFD int) bool {
	if f.Ino > 1<<32-1 {
		return false
	}
	b := binary.NativeEndian.AppendUint32(nil, uint32(f.Ino))
	b = binary.NativeEndian.AppendUint32(b, f.Gen)
	fd, err := unix.OpenByHandleAt(dirFD, unix.NewFileHandle(fileidIno32Gen, b), unix.O_PATH|unix.O_CLOEXEC)
	if err != nil {
		return errors.Is(err, unix.ESTALE)
	}
	unix.Close(fd)
	return false
}
