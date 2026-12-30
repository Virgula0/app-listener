package guard

import (
	"cmp"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"sync/atomic"

	cilium "github.com/cilium/ebpf"
	log "github.com/sirupsen/logrus"
	"golang.org/x/sys/unix"

	ebpf "github.com/Virgula0/app-listener/internal/infrastructure"
)

// leftEdits counts this process's changes to guard_left_behind, as guard_left_seq does the kernel's.
var leftEdits atomic.Uint64

// WithLeftBehind restores the guard_left_behind marks an earlier run saved for this path. saved: list
// this path in LeftBehindFiles, i.e. it is a config section and not a short-lived guard.
func WithLeftBehind(files []ebpf.InodeGen, saved bool) GuardOption {
	return func(g *Guard) {
		g.leftBehind = files
		g.leftSaved = saved
	}
}

// restoreLeftBehind puts g's saved marks in the kernel. The live guard a reload replaces has the current
// ones, and hands them over. The files are on the root's filesystem: a hard link never leaves it.
func (e *engine) restoreLeftBehind(g *Guard) error {
	g.mu.Lock()
	dev := g.rootKey.Dev
	g.mu.Unlock()
	e.mu.Lock()
	defer e.mu.Unlock()
	if twin := e.pathTwinLocked(g.resID); twin == 0 || !e.slots[twin].leftTracked.Load() {
		for _, f := range g.leftBehind {
			key := GuardInodeKey{Dev: dev, Ino: f.Ino}
			var cur GuardLeftMark
			err := e.objs.GuardLeftBehind.Lookup(key, &cur)
			if err != nil && !errors.Is(err, cilium.ErrKeyNotExist) {
				return fmt.Errorf("reading the left-behind mark of inode %d: %w", f.Ino, err)
			}
			// This run's own mark is the newer one; a short-lived guard's goes with it.
			if err == nil && cur.ResId < GuardMaxRes && e.slots[cur.ResId] != nil && e.slots[cur.ResId].leftTracked.Load() {
				continue
			}
			mark := GuardLeftMark{ResId: g.resID, Gen: f.Gen, Restored: 1}
			if err := e.objs.GuardLeftBehind.Put(key, mark); err != nil {
				return fmt.Errorf("restoring the left-behind mark of inode %d: %w", f.Ino, err)
			}
		}
	}
	g.leftTracked.Store(g.leftSaved)
	return nil
}

// leftMarks returns resID's guard_left_behind rows. Few: a delete that leaves another name is rare.
func (e *engine) leftMarks(resID uint32) (map[GuardInodeKey]GuardLeftMark, error) {
	out := map[GuardInodeKey]GuardLeftMark{}
	var key GuardInodeKey
	var mark GuardLeftMark
	it := e.objs.GuardLeftBehind.Iterate()
	for it.Next(&key, &mark) {
		if mark.ResId == resID {
			out[key] = mark
		}
	}
	if err := it.Err(); err != nil {
		return nil, fmt.Errorf("listing left-behind files: %w", err)
	}
	return out, nil
}

// releaseLeftBehindLocked hands resID's marks to the live guard on the same path, the other side of a
// reload, committed or rolled back: no scan finds those files again. Without one the path is no longer
// guarded, and they go.
func (e *engine) releaseLeftBehindLocked(resID uint32) error {
	marks, err := e.leftMarks(resID)
	if err != nil {
		return err
	}
	if len(marks) == 0 {
		return nil
	}
	defer leftEdits.Add(1)
	heir := e.pathTwinLocked(resID)
	for k, mark := range marks {
		if heir != 0 {
			mark.ResId = heir
			err = e.objs.GuardLeftBehind.Put(k, mark)
		} else if err = e.objs.GuardLeftBehind.Delete(k); errors.Is(err, cilium.ErrKeyNotExist) {
			err = nil
		}
		if err != nil {
			return fmt.Errorf("releasing left-behind inode %d: %w", k.Ino, err)
		}
	}
	return nil
}

// pathTwinLocked returns the newest other live slot guarding id's path, 0 if none.
func (e *engine) pathTwinLocked(id uint32) uint32 {
	if id >= GuardMaxRes || e.slots[id] == nil {
		return 0
	}
	if next := e.successor[id]; next != 0 && next < GuardMaxRes && e.slots[next] != nil {
		return next
	}
	path := filepath.Clean(e.slots[id].path)
	for other := uint32(1); other < GuardMaxRes; other++ {
		if o := e.slots[other]; other != id && o != nil && filepath.Clean(o.path) == path {
			return other
		}
	}
	return 0
}

// dropMootMark forgets the mark of a file whose only name is path, in the tree (an app saved it with link +
// unlink), once it has its row: a descriptor may still hold a removed outside name.
func (g *Guard) dropMootMark(path, logical string, key GuardInodeKey) {
	var st unix.Stat_t
	if unix.Lstat(path, &st) != nil || st.Nlink != 1 || st.Mode&unix.S_IFMT != unix.S_IFREG ||
		st.Ino != key.Ino || ebpf.KernelDev(unix.Major(st.Dev), unix.Minor(st.Dev)) != key.Dev {
		return
	}
	if err := sharedEngine.claimInode(g, logical, path, key, false); err != nil {
		log.Warnf("guard %s: keeping the left-behind mark of inode %d: %v", g.path, key.Ino, err)
		return
	}
	if err := g.objs().GuardLeftBehind.Delete(key); err != nil && !errors.Is(err, cilium.ErrKeyNotExist) {
		log.Warnf("guard %s: dropping the left-behind mark of inode %d: %v", g.path, key.Ino, err)
	}
	leftEdits.Add(1)
}

// LeftBehindSeq changes with every change to the marks; ok is false while no engine runs. Read it before
// LeftBehindFiles.
func LeftBehindSeq() (seq uint64, ok bool, err error) {
	e := &sharedEngine
	e.mu.Lock()
	defer e.mu.Unlock()
	if !e.started {
		return 0, false, nil
	}
	if err := e.objs.GuardLeftSeq.Lookup(uint32(0), &seq); err != nil {
		return 0, false, fmt.Errorf("reading the left-behind counter: %w", err)
	}
	return seq + leftEdits.Load(), true, nil
}

// LeftBehindFiles lists the marks by guarded path, for the next run's WithLeftBehind: a path guarded now
// has an entry, empty if it left no file behind. Files of another filesystem or btrfs subvolume below the
// root are left out: their device number names nothing after a restart.
func LeftBehindFiles() (map[string][]ebpf.InodeGen, error) {
	e := &sharedEngine
	e.mu.Lock()
	guards := e.guardsLocked()
	e.mu.Unlock()
	// Not under e.mu: Stop takes it holding g.mu.
	devs := make(map[uint32]uint64, len(guards))
	for _, g := range guards {
		g.mu.Lock()
		devs[g.resID] = g.rootKey.Dev
		g.mu.Unlock()
	}

	e.mu.Lock()
	defer e.mu.Unlock()
	out := map[string][]ebpf.InodeGen{}
	if !e.started {
		return out, nil
	}
	for _, g := range guards {
		if e.slots[g.resID] == g && g.leftTracked.Load() {
			out[filepath.Clean(g.path)] = nil
		}
	}
	var key GuardInodeKey
	var mark GuardLeftMark
	it := e.objs.GuardLeftBehind.Iterate()
	seen := map[GuardInodeKey]struct{}{} // the walk may restart when a row goes
	for it.Next(&key, &mark) {
		if mark.ResId >= GuardMaxRes || e.slots[mark.ResId] == nil {
			continue
		}
		path := filepath.Clean(e.slots[mark.ResId].path)
		_, listed := out[path]
		if _, dup := seen[key]; dup || !listed {
			continue
		}
		seen[key] = struct{}{}
		if key.Dev != devs[mark.ResId] {
			log.Debugf("guard %s: left-behind inode %d is on another device, not kept over a restart", path, key.Ino)
			continue
		}
		out[path] = append(out[path], ebpf.InodeGen{Ino: key.Ino, Gen: mark.Gen})
	}
	if err := it.Err(); err != nil {
		return nil, fmt.Errorf("listing left-behind files: %w", err)
	}
	for _, files := range out { // comparable with the last save's
		slices.SortFunc(files, func(a, b ebpf.InodeGen) int { return cmp.Compare(a.Ino, b.Ino) })
	}
	return out, nil
}
