package fscrypt

import (
	"errors"
	"fmt"
	"os"
	"slices"

	log "github.com/sirupsen/logrus"
	"golang.org/x/sys/unix"

	"github.com/Virgula0/app-listener/internal/repository"
)

// A guard judges opens, reads and new mappings; a page fault runs no hook. So a mapping of the sealed file made while
// nothing guarded it would show the plaintext an unlock writes to the same inode, with its descriptor long closed.

// leaseFilesystems are those where a write lease tells of every mapping. Not overlayfs or FUSE passthrough: a mapping
// there holds the file of the filesystem below, and a lease is on theirs.
var leaseFilesystems = []int64{
	unix.EXT4_SUPER_MAGIC, unix.BTRFS_SUPER_MAGIC, unix.XFS_SUPER_MAGIC, unix.F2FS_SUPER_MAGIC, unix.TMPFS_MAGIC,
}

// soleOpener reports whether f is certainly the only open file of its inode; a mapping keeps its file open. The
// kernel grants a write lease only then. With the guard attached nothing unjudged can follow.
func soleOpener(f *os.File) bool {
	var fs unix.Statfs_t
	if err := unix.Fstatfs(int(f.Fd()), &fs); err != nil || !slices.Contains(leaseFilesystems, fs.Type) {
		return false
	}
	if _, err := unix.FcntlInt(f.Fd(), unix.F_SETLEASE, unix.F_WRLCK); err != nil {
		return false
	}
	_, err := unix.FcntlInt(f.Fd(), unix.F_SETLEASE, unix.F_UNLCK)
	return err == nil
}

// unlockFileUnderGuard is unlockFileInPlace for f, the file vault u that g holds, on an inode nobody has mapped.
// Never a refusal instead: any process of the user's could then keep the daemon from starting.
func unlockFileUnderGuard(f *os.File, u *unlockedVault, g repository.VaultGuard) error {
	if !soleOpener(f) {
		fresh, err := replaceSealed(f, u, g)
		if err != nil {
			return fmt.Errorf("another process may have it mapped, and it can't be replaced: %w", err)
		}
		if fresh != nil {
			defer fresh.Close()
			f = fresh
		}
	}
	return g.WithSelfVaultAccess(func() error { return unlockFileInPlace(f, u.file()) })
}

// replaceSealed puts a sealed copy of f, on an inode of its own, in its place under g and returns it; nil if f is not
// sealed. The copy is root's alone until the guard is on it, so nobody has it open.
func replaceSealed(f *os.File, u *unlockedVault, g repository.VaultGuard) (fresh *os.File, err error) {
	record, err := sealedContent(f, u.file())
	if err != nil || record == nil {
		return nil, err
	}
	tmp, err := sealedTemp(u, record)
	if err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			tmp.Close()
		}
	}()
	err = g.ReplaceRoot(func() error {
		if renameErr := os.Rename(tmp.Name(), u.file()); renameErr != nil {
			_ = os.Remove(tmp.Name())
			return renameErr
		}
		return stampFile(f, tmp)
	})
	if err != nil {
		return nil, err
	}
	// The directory's owner may have put another file at the copy's name, or at the vault's.
	if err = g.HoldsRoot(tmp); err != nil { //nolint:gocritic // the deferred close reads the named result
		return nil, err
	}
	log.Infof("fscrypt: %s was open elsewhere, or its filesystem can't tell: unlocking a copy put in its place", u.name)
	return tmp, nil
}

// sealedTemp writes record to a new file of root's beside u.
func sealedTemp(u *unlockedVault, record []byte) (*os.File, error) {
	tmp, err := os.CreateTemp(procFD(u.parent), "."+u.name+".app_listener.*.new") // 0600, O_EXCL
	if err != nil {
		return nil, err
	}
	if _, err = tmp.Write(record); err == nil {
		err = tmp.Sync()
	}
	if err != nil {
		_ = os.Remove(tmp.Name())
		tmp.Close()
		return nil, err
	}
	return tmp, nil
}

// sealedContent is the sealed record of what f, the vault at path, holds, or held before an interrupted transform.
// nil: f is not sealed, so an unlock has nothing to write.
func sealedContent(f *os.File, path string) ([]byte, error) {
	content, recovered, err := currentContent(f, path)
	switch {
	case err != nil || looksLikeFileVaultRecord(content):
		return content, err
	case !recovered:
		wipe(content)
		return nil, nil
	}
	defer wipe(content)
	return sealFileVaultWithMasterKey(content)
}

// stampFile gives dst the owner, mode and xattrs of src, by descriptor: both are in a directory their user owns.
func stampFile(src, dst *os.File) error {
	var st unix.Stat_t
	if err := unix.Fstat(int(src.Fd()), &st); err != nil {
		return err
	}
	xattrErr := copyFileXattrs(src, dst)
	if xattrErr != nil {
		log.Warnf("fscrypt: the extended attributes of %s were not kept: %v", src.Name(), xattrErr)
	}
	return errors.Join(dst.Chown(int(st.Uid), int(st.Gid)), dst.Chmod(os.FileMode(st.Mode&0o777)))
}
