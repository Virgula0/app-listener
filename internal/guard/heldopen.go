package guard

import (
	"errors"
	"fmt"
	"os"
	"sync"

	log "github.com/sirupsen/logrus"
	"golang.org/x/sys/unix"

	ebpf "github.com/Virgula0/app-listener/internal/infrastructure"
)

// A writable fd or mapping opened before the trust guard protected a binary (guard_trusted_files) is
// not covered by that protection: its holder could rewrite the program, close it and run it, all
// between two hash checks. So once the rows are in force, which stops every later foreign open, a
// binary somebody still holds open for writing is blocked until they let go and its content is what
// was admitted. Nothing is lost meanwhile: the kernel refuses to exec a file open for writing.
var heldOpen struct {
	mu   sync.Mutex
	keys map[GuardInodeKey]*heldBinary
}

type heldBinary struct {
	free bool            // seen closed, unchanged: a guard built from now on admits it
	back map[*Guard]bool // the guards that admitted it again
}

func isHeldOpen(k GuardInodeKey) bool {
	heldOpen.mu.Lock()
	defer heldOpen.mu.Unlock()
	h := heldOpen.keys[k.Real()]
	return h != nil && !h.free
}

func (g *Guard) awaitsRelease(k GuardInodeKey) bool {
	heldOpen.mu.Lock()
	defer heldOpen.mu.Unlock()
	h := heldOpen.keys[k.Real()]
	return h != nil && !h.back[g]
}

func setHeldOpen(k GuardInodeKey) {
	heldOpen.mu.Lock()
	defer heldOpen.mu.Unlock()
	if heldOpen.keys == nil {
		heldOpen.keys = map[GuardInodeKey]*heldBinary{}
	}
	heldOpen.keys[k] = &heldBinary{back: map[*Guard]bool{}}
}

func (g *Guard) released(k GuardInodeKey) {
	heldOpen.mu.Lock()
	defer heldOpen.mu.Unlock()
	if h := heldOpen.keys[k.Real()]; h != nil {
		h.free = true
		h.back[g] = true
	}
}

// openForWriting reports whether anything holds f's file open or mapped for writing: the kernel
// refuses a read lease then. A filesystem without leases answers false.
func openForWriting(f *os.File) (bool, error) {
	fd, err := unix.Open(fmt.Sprintf("/proc/self/fd/%d", f.Fd()), unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if errors.Is(err, unix.ENOKEY) {
		return false, nil // in a locked vault: nobody can write it
	}
	if err != nil {
		return false, err
	}
	defer unix.Close(fd)
	_, err = unix.FcntlInt(uintptr(fd), unix.F_SETLEASE, unix.F_RDLCK)
	if errors.Is(err, unix.EAGAIN) {
		return true, nil
	}
	if err == nil {
		_, _ = unix.FcntlInt(uintptr(fd), unix.F_SETLEASE, unix.F_UNLCK)
	}
	return false, nil
}

// blockHeldOpen runs after the trusted rows of paths are written.
func blockHeldOpen(paths []string) {
	for _, p := range paths {
		f, err := ebpf.OpenConfined(p)
		if err != nil {
			continue
		}
		dev, ino, err := ebpf.StatFile(f)
		held := false
		if err == nil {
			held, err = openForWriting(f)
		}
		f.Close()
		if (err == nil && !held) || (dev == 0 && ino == 0) {
			continue // no identity to block: no guard can admit it either
		}
		k := GuardInodeKey{Dev: dev, Ino: ino}
		if err != nil {
			log.Warnf("guard: can't tell whether %s is held open for writing: %v: blocked until that is known", p, err)
		} else {
			log.Warnf("guard: whitelisted binary %s is held open for writing by another process: blocked until it is "+
				"closed and its content is unchanged", p)
		}
		setHeldOpen(k)
		sharedEngine.blockExe(k)
	}
}

// blockExe demotes k in every guard that deploys it; one admitting it later asks isHeldOpen.
func (e *engine) blockExe(k GuardInodeKey) {
	e.mu.Lock()
	guards := e.guardsLocked()
	e.mu.Unlock()
	for _, g := range guards {
		g.mu.Lock()
		var keys []GuardInodeKey
		for _, d := range g.deployed {
			if d.Real() == k {
				keys = append(keys, d)
			}
		}
		g.mu.Unlock()
		for _, d := range keys {
			if err := g.putExeAction(d, uint8(GUARD_BLOCK)); err != nil {
				log.Errorf("guard %s: blocking binary inode %d, held open for writing: %v", g.path, k.Ino, err)
			}
		}
	}
}

// takeBackHeld admits st's binary again once nobody holds it open for writing and it still is what was
// admitted. False: leave it blocked.
func (g *Guard) takeBackHeld(canonical string, st *binaryVerifyState) bool {
	f, err := ebpf.OpenConfined(canonical)
	if err != nil {
		return false
	}
	defer f.Close()
	dev, ino, err := ebpf.StatFile(f)
	if err != nil || (GuardInodeKey{Dev: dev, Ino: ino}) != st.key.Real() {
		return false
	}
	if held, heldErr := openForWriting(f); heldErr != nil || held {
		return false
	}
	entry, err := ebpf.ComputeBinaryEntryFile(f, canonical)
	if err != nil {
		return false
	}
	if entry.Hash != st.hash {
		g.demoteInPlace(canonical, st)
		return false
	}
	if err := g.putExeAction(st.key, uint8(GUARD_ALLOW)); err != nil {
		log.Errorf("guard %s: admitting %s again: %v", g.path, canonical, err)
		return false
	}
	g.released(st.key)
	log.Infof("guard %s: %s is no longer held open for writing and is unchanged: admitted", g.path, canonical)
	return true
}
