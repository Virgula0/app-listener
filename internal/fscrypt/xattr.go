// Xattr preservation for in-place migrations: copying between plaintext and encrypted copies would
// drop SELinux labels, file capabilities and user.* xattrs. Best-effort: failed reads/writes are
// logged and skipped.
package fscrypt

import (
	"bytes"
	"errors"
	"fmt"
	"os"

	log "github.com/sirupsen/logrus"
	"golang.org/x/sys/unix"
)

// xattrCalls are the *xattr(2) calls to use: those of a path's own entry, or those of what it leads to.
type xattrCalls struct {
	list func(path string, dest []byte) (int, error)
	get  func(path, name string, dest []byte) (int, error)
	set  func(path, name string, value []byte, flags int) error
}

var (
	entryXattrs  = xattrCalls{unix.Llistxattr, unix.Lgetxattr, unix.Lsetxattr}
	followXattrs = xattrCalls{unix.Listxattr, unix.Getxattr, unix.Setxattr}
)

// copyFileXattrs copies by descriptor: neither file's name is looked at.
func copyFileXattrs(src, dst *os.File) error { return followXattrs.copy(procFD(src), procFD(dst)) }

// copy copies every xattr of src onto dst; ENOTSUP means nothing to copy.
func (x xattrCalls) copy(src, dst string) error {
	names, err := x.names(src)
	if err != nil {
		if errors.Is(err, unix.ENOTSUP) {
			return nil
		}
		return fmt.Errorf("list xattrs of %s: %w", src, err)
	}
	for _, name := range names {
		size, err := x.get(src, name, nil)
		if err != nil {
			log.Warnf("reading xattr %q of %s: %v (skipped)", name, src, err)
			continue
		}
		value := make([]byte, size)
		n, err := x.get(src, name, value)
		if err != nil {
			log.Warnf("reading xattr %q of %s: %v (skipped)", name, src, err)
			continue
		}
		if err := x.set(dst, name, value[:n], 0); err != nil {
			log.Warnf("setting xattr %q on %s: %v (skipped)", name, dst, err)
		}
	}
	return nil
}

// names returns path's xattr names, growing the buffer on ERANGE
// so concurrent additions cannot truncate the list.
func (x xattrCalls) names(path string) ([]string, error) {
	size := 256
	for {
		buf := make([]byte, size)
		n, err := x.list(path, buf)
		if err == nil {
			return splitXattrNames(buf[:n]), nil
		}
		if !errors.Is(err, unix.ERANGE) {
			return nil, err
		}
		size *= 2
	}
}

// splitXattrNames decodes the NUL-separated listxattr(2) name list.
func splitXattrNames(buf []byte) []string {
	var names []string
	for len(buf) > 0 {
		i := bytes.IndexByte(buf, 0)
		if i < 0 {
			break
		}
		names = append(names, string(buf[:i]))
		buf = buf[i+1:]
	}
	return names
}
