package daemon

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"slices"
	"syscall"

	log "github.com/sirupsen/logrus"

	"github.com/Virgula0/app-listener/internal/guard"
	"github.com/Virgula0/app-listener/internal/install"
)

// fuseSuperMagic is FUSE_SUPER_MAGIC (linux/magic.h).
const fuseSuperMagic = 0x65735546

// pinnedAnchor is an anchored root opened for reservation; made: the daemon created it, root's and
// 0700 until handOver.
type pinnedAnchor struct {
	home, root *os.File
	user       install.User
	made       bool
}

func (p *pinnedAnchor) close() {
	p.home.Close()
	p.root.Close()
}

// handOver gives a root the daemon made to its user, once reserved: before, the user could plant in
// a directory no reservation covers yet, and the reservation would adopt the plant.
func (p *pinnedAnchor) handOver() {
	if !p.made {
		return
	}
	if err := p.root.Chown(int(p.user.UID), int(p.user.GID)); err != nil {
		log.Errorf("trust guard: handing %s to %s: %v", p.root.Name(), p.user.Name, err)
	}
}

// pinAnchored adds each anchored root to r as /proc/self/fd/N, with its home child, and returns them
// open until r is applied. One that can't be vetted stays unreserved: its anchored names are then
// refused to their writers everywhere (trust_input_misplaced).
func pinAnchored(r *guard.GlobReservations, roots []anchoredRoot) []*pinnedAnchor {
	var open []*pinnedAnchor
	r.Children = slices.Clone(r.Children)
	for i := range roots {
		a := &roots[i]
		p, err := openAnchoredRoot(a)
		if err != nil {
			log.Errorf("trust guard: %s/%s is not reserved (%v): its apps' startup files there are refused "+
				"until a reload can reserve it", a.user.Home, a.rel, err)
			continue
		}
		open = append(open, p)
		r.Roots[fdPath(p.root)] |= a.bits
		r.Children = append(r.Children, guard.GlobChild{Parent: fdPath(p.home), Name: a.rel, Bits: a.bits})
	}
	return open
}

func fdPath(f *os.File) string { return fmt.Sprintf("/proc/self/fd/%d", f.Fd()) }

// openAnchoredRoot opens a.user's home and a.rel in it, making a.rel when missing. It refuses a.rel
// as a symlink, a non-directory or a FUSE mount: the inode opened is the one reserved, and a FUSE
// root serves whatever its same-user daemon chooses, a plant included.
func openAnchoredRoot(a *anchoredRoot) (*pinnedAnchor, error) {
	hr, err := os.OpenRoot(a.user.Home)
	if err != nil {
		return nil, err
	}
	defer hr.Close()
	home, err := hr.OpenFile(".", os.O_RDONLY|syscall.O_DIRECTORY, 0)
	if err != nil {
		return nil, err
	}
	root, made, err := openOrMakeDir(hr, a.rel)
	if err == nil {
		err = notFUSE(root)
	}
	if err != nil {
		home.Close()
		if root != nil {
			root.Close()
		}
		return nil, err
	}
	return &pinnedAnchor{home: home, root: root, user: a.user, made: made}, nil
}

// openOrMakeDir opens rel, or makes it root's and 0700 (handOver gives it to the user once
// reserved): one a failed Mkdir finds was made meanwhile, maybe with a plant in it, is refused.
func openOrMakeDir(hr *os.Root, rel string) (f *os.File, made bool, err error) {
	f, err = openDirNoFollow(hr, rel)
	if err == nil || !errors.Is(err, fs.ErrNotExist) {
		if err != nil {
			return nil, false, fmt.Errorf("not a directory (a symlink?): %w", err)
		}
		return f, false, nil
	}
	if mkErr := hr.Mkdir(rel, 0o700); mkErr != nil {
		return nil, false, mkErr
	}
	if f, err = openDirNoFollow(hr, rel); err != nil {
		return nil, false, err
	}
	if err = checkFreshDir(f); err != nil {
		f.Close()
		return nil, false, err
	}
	return f, true, nil
}

func notFUSE(f *os.File) error {
	var st syscall.Statfs_t
	if err := syscall.Fstatfs(int(f.Fd()), &st); err != nil {
		return err
	}
	if st.Type == fuseSuperMagic {
		return errors.New("a FUSE mount")
	}
	return nil
}
