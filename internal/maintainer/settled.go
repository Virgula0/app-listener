package maintainer

import (
	"errors"
	"os"
	"path"

	"golang.org/x/sys/unix"
)

// dropSettled removes the ops the lib_dirs already reflect, so Changes counts real changes: a run
// re-creates what it pins every time and overlayfs stages every entry it touches, a commit's own
// output included. Read through the same RESOLVE_BENEATH walk as Apply: a path it can't reach
// stays in the plan.
func (p *Plan) dropSettled() error {
	libs := p.libs[:0]
	for _, lp := range p.libs {
		root, err := openDir(lp.dir)
		if err != nil {
			return err
		}
		ops := lp.ops[:0]
		for i := range lp.ops {
			if !p.settled(root, &lp.ops[i]) {
				ops = append(ops, lp.ops[i])
			}
		}
		unix.Close(root)
		if len(ops) > 0 {
			lp.ops = ops
			libs = append(libs, lp)
		}
	}
	p.libs = libs
	return nil
}

// settled reports whether applying o would leave the lib_dir as it is (Apply's checks, read-only).
func (p *Plan) settled(root int, o *op) bool {
	if o.rel == "." {
		return holdsOnly(root, o.names)
	}
	dir, name := path.Split(o.rel)
	parent := root
	if dir != "" {
		fd, err := openBeneath(root, dir[:len(dir)-1], unix.O_RDONLY|unix.O_DIRECTORY)
		if err != nil {
			return o.kind == opDelete && errors.Is(err, unix.ENOENT)
		}
		defer unix.Close(fd)
		parent = fd
	}
	var st unix.Stat_t
	err := unix.Fstatat(parent, name, &st, unix.AT_SYMLINK_NOFOLLOW)
	if o.kind == opDelete {
		return errors.Is(err, unix.ENOENT)
	}
	return err == nil && st.Uid == p.uid && st.Gid == p.gid && entryMatches(parent, name, &st, o)
}

// entryMatches reports whether name, stat'd as st, already is what o would make of it.
func entryMatches(parent int, name string, st *unix.Stat_t, o *op) bool {
	switch o.kind {
	case opLink:
		cur, err := readlinkat(parent, name)
		return st.Mode&unix.S_IFMT == unix.S_IFLNK && err == nil && cur == o.target
	case opDir:
		return st.Mode&unix.S_IFMT == unix.S_IFDIR && st.Mode&0o7777 == o.mode && (!o.opaque || dirHoldsOnly(parent, name, o.names))
	default:
		return st.Mode&unix.S_IFMT == unix.S_IFREG && st.Mode&0o7777 == o.mode && fileHolds(parent, name, o)
	}
}

func dirHoldsOnly(parent int, name string, names map[string]bool) bool {
	fd, err := openBeneath(parent, name, unix.O_RDONLY|unix.O_DIRECTORY)
	if err != nil {
		return false
	}
	defer unix.Close(fd)
	return holdsOnly(fd, names)
}

func fileHolds(parent int, name string, o *op) bool {
	fd, err := openBeneath(parent, name, unix.O_RDONLY|unix.O_NONBLOCK)
	if err != nil {
		return false
	}
	f := os.NewFile(uintptr(fd), name)
	defer f.Close()
	return holds(f, o)
}

// holdsOnly reports whether every entry of dir is in names: clearExcept would remove none.
func holdsOnly(dir int, names map[string]bool) bool {
	fd, err := unix.Openat(dir, ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return false
	}
	f := os.NewFile(uintptr(fd), ".")
	defer f.Close()
	have, err := f.Readdirnames(-1)
	if err != nil {
		return false
	}
	for _, n := range have {
		if !names[n] {
			return false
		}
	}
	return true
}
