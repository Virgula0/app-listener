package guard

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	cilium "github.com/cilium/ebpf"

	ebpf "github.com/Virgula0/app-listener/internal/infrastructure"
)

// ErrOwnerUnknown: the run that left the guards kept no record of its process (guard_owner).
var ErrOwnerUnknown = errors.New("the run that left the guards kept no record of its process")

// LeftGuards is what runs before this one left enforced under a pin base, as it was when listed: the guards of a
// daemon that starts later are not in it, whatever is found out meanwhile.
type LeftGuards struct {
	base   string
	shared []string // generations with the maps every resource shares
	res    []leftResource
}

type leftResource struct{ gen, prefix string }

// FindLeftGuards lists the guards pinned under base. Call it before this process's own are.
func FindLeftGuards(base string) (*LeftGuards, error) {
	l := &LeftGuards{base: base}
	if base == "" {
		return l, nil
	}
	entries, err := os.ReadDir(base)
	if errors.Is(err, os.ErrNotExist) {
		return l, nil
	}
	if err != nil {
		return nil, err
	}
	for _, e := range entries {
		name := e.Name()
		gen := genOfPinFile(name)
		switch {
		case gen == "":
		case name == sharedPinName(gen)+ExeActionsPinName:
			l.shared = append(l.shared, gen)
		case strings.HasSuffix(name, ResIDPinName) && !strings.HasPrefix(name, sharedPinName(gen)):
			l.res = append(l.res, leftResource{gen, filepath.Join(base, strings.TrimSuffix(name, ResIDPinName))})
		}
	}
	return l, nil
}

// OwnerGone returns nil once every process that attached these guards is gone, waiting up to wait for one that just
// died. The kernel tells, not a pid file: ErrOwnerUnknown if one of the runs kept no record.
func (l *LeftGuards) OwnerGone(wait time.Duration) error {
	deadline := time.Now().Add(wait)
	for _, gen := range l.shared {
		m, err := cilium.LoadPinnedMap(SharedPinPrefix(l.base, gen)+ownerPinName, &cilium.LoadPinOptions{ReadOnly: true})
		if errors.Is(err, os.ErrNotExist) {
			return ErrOwnerUnknown
		}
		if err != nil {
			return fmt.Errorf("loading the owner of the guards of generation %s: %w", gen, err)
		}
		err = awaitEmpty(m, deadline)
		m.Close()
		if err != nil {
			return fmt.Errorf("the guards of generation %s: %w", gen, err)
		}
	}
	return nil
}

func awaitEmpty(m *cilium.Map, deadline time.Time) error {
	for {
		var k struct {
			Start uint64
			Tgid  uint32
			Pad   uint32
		}
		err := m.NextKey(nil, &k)
		if errors.Is(err, cilium.ErrKeyNotExist) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("reading their owner: %w", err)
		}
		if !time.Now().Before(deadline) {
			return fmt.Errorf("the daemon that attached them still exists (host pid %d)", k.Tgid)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// Knows reports whether every resource left has a row for this process's exe already.
func (l *LeftGuards) Knows() (bool, error) {
	known := true
	err := l.each(func(rows *selfRows, r leftResource) error {
		has, err := rows.has(r.prefix)
		known = known && has
		return err
	})
	return known, err
}

// AdmitSelf admits this process's exe on every resource left, root-gated with events, as an update changed its inode;
// with every event on those named in full. The caller has made sure that the owner is gone. A row it already has
// stays: one the tamper detector demoted, too.
func (l *LeftGuards) AdmitSelf(events []ebpf.EventType, full []string) error {
	return l.each(func(rows *selfRows, r leftResource) error {
		if slices.ContainsFunc(full, func(name string) bool { return PinPrefix(l.base, r.gen, name) == r.prefix }) {
			return rows.admit(r.prefix, nil, false)
		}
		return rows.admit(r.prefix, events, false)
	})
}

// each calls fn for every resource with the maps its slot is in. A reload moves the shared pins to its own
// generation and leaves the self guards' resource pins in the first: those belong to any that has maps.
func (l *LeftGuards) each(fn func(rows *selfRows, r leftResource) error) error {
	var errs []error
	for _, gen := range l.shared {
		rows, err := openSelfRows(SharedPinPrefix(l.base, gen))
		if err != nil {
			errs = append(errs, err)
			continue
		}
		for _, r := range l.res {
			if r.gen == gen || !slices.Contains(l.shared, r.gen) {
				errs = append(errs, fn(rows, r))
			}
		}
		rows.close()
	}
	return errors.Join(errs...)
}

// selfRows writes this process's rows in one generation's pinned whitelist maps. The key is always
// /proc/self/exe's, never a parameter.
type selfRows struct {
	exe            GuardInodeKey
	actions, masks *cilium.Map
}

func openSelfRows(shared string) (*selfRows, error) {
	dev, ino, err := ebpf.StatInode("/proc/self/exe")
	if err != nil {
		return nil, fmt.Errorf("resolving own executable: %w", err)
	}
	r := &selfRows{exe: GuardInodeKey{Dev: dev, Ino: ino}}
	if r.actions, err = cilium.LoadPinnedMap(shared+ExeActionsPinName, nil); err != nil {
		return nil, fmt.Errorf("loading the pinned %s: %w", ExeActionsPinName, err)
	}
	if r.masks, err = cilium.LoadPinnedMap(shared+ExeEventsPinName, nil); err != nil {
		r.actions.Close()
		return nil, fmt.Errorf("loading the pinned %s: %w", ExeEventsPinName, err)
	}
	return r, nil
}

func (r *selfRows) close() {
	r.actions.Close()
	r.masks.Close()
}

func (r *selfRows) key(prefix string) (GuardResInodeKey, error) {
	resID, err := readPinnedResID(prefix)
	return GuardResInodeKey{ResId: resID, Ino: r.exe}, err
}

func (r *selfRows) has(prefix string) (bool, error) {
	key, err := r.key(prefix)
	if err != nil {
		return false, err
	}
	var action uint8
	err = r.actions.Lookup(key, &action)
	if errors.Is(err, cilium.ErrKeyNotExist) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("reading this binary's row on pinned slot %d: %w", key.ResId, err)
	}
	return true, nil
}

// admit gives this process's exe its row on the resource pinned at prefix, no events allowing every one; replace:
// over a row it has.
func (r *selfRows) admit(prefix string, events []ebpf.EventType, replace bool) error {
	key, err := r.key(prefix)
	if err != nil {
		return err
	}
	if !replace {
		var has bool
		if has, err = r.has(prefix); err != nil || has {
			return err // its mask stays too: none allows every event
		}
	}
	// The mask first: a row without one allows every event.
	if len(events) == 0 {
		if err = r.masks.Delete(key); errors.Is(err, cilium.ErrKeyNotExist) {
			err = nil
		}
	} else {
		var mask uint32
		if mask, err = eventMask(events); err == nil {
			err = r.masks.Put(key, mask)
		}
	}
	if err == nil {
		err = r.actions.Put(key, uint8(GUARD_ALLOW_ROOT))
	}
	if err != nil {
		return fmt.Errorf("admitting this binary on pinned slot %d: %w", key.ResId, err)
	}
	return nil
}
