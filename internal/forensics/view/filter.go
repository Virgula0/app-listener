package view

import (
	"errors"
	"strconv"
	"strings"

	"github.com/Virgula0/app-listener/internal/forensics"
)

// ParseInodeKey reads an exe filter as typed: "dev:ino" (decimal), "" for none. Never a path:
// identity is the inode.
func ParseInodeKey(s string) (forensics.InodeKey, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return forensics.InodeKey{}, nil
	}
	dev, ino, ok := strings.Cut(s, ":")
	d, derr := strconv.ParseUint(dev, 10, 64)
	i, ierr := strconv.ParseUint(ino, 10, 64)
	if !ok || derr != nil || ierr != nil {
		return forensics.InodeKey{}, errors.New("an exe is dev:ino, two decimal numbers (e.g. 259:1838)")
	}
	return forensics.InodeKey{Dev: d, Ino: i}, nil
}
