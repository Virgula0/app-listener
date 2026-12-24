package guard

import (
	"github.com/Virgula0/app-listener/internal/daemonconfig"
	ebpf "github.com/Virgula0/app-listener/internal/infrastructure"
)

// CapReviewed limits the events (none = all) of a catalog line about to be ADDED at path to what the
// user's reviews left that file, under this name or another one; false: it stays out.
func CapReviewed(reviewed []daemonconfig.ReviewedLine, path string, events []ebpf.EventType) ([]ebpf.EventType, bool) {
	if len(reviewed) == 0 {
		return events, true
	}
	key, keyErr := LineKey(path)
	mask, matched := grantMask(events), false
	for _, r := range reviewed {
		if r.Path != path {
			other, err := LineKey(r.Path)
			if err != nil || keyErr != nil || other != key {
				continue
			}
		}
		matched = true
		if len(r.Events) == 0 {
			return nil, false
		}
		mask &= grantMask(r.Events)
	}
	if !matched {
		return events, true
	}
	left := maskEvents(mask)
	return left, len(left) > 0
}

// LineKey is the identity a whitelist line for path has now, the confined way the guard resolves it.
func LineKey(path string) (GuardInodeKey, error) {
	f, err := ebpf.OpenConfined(path)
	if err != nil {
		return GuardInodeKey{}, err
	}
	defer f.Close()
	dev, ino, err := ebpf.StatFile(f)
	if err != nil {
		return GuardInodeKey{}, err
	}
	return ExeKey(path, f, GuardInodeKey{Dev: dev, Ino: ino})
}

// WithinEvents reports whether a line granting events grants nothing that one granting limit
// doesn't, and whether it grants less. No events is every event.
func WithinEvents(events, limit []ebpf.EventType) (within, less bool) {
	a, b := grantMask(events), grantMask(limit)
	return a&^b == 0, a&^b == 0 && a != b
}

// grantMask is the guard's mask for a line's events; none is every event, one it can't encode nothing.
func grantMask(events []ebpf.EventType) uint32 {
	if len(events) == 0 {
		events = ebpf.EventTypes()
	}
	mask, err := eventMask(events)
	if err != nil {
		return 0
	}
	return mask
}

// maskEvents is the shortest event list with mask: what READ, WRITE or MMAP imply is left out.
func maskEvents(mask uint32) []ebpf.EventType {
	const implying = 1<<uint(ebpf.EventRead) | 1<<uint(ebpf.EventWrite) | 1<<uint(ebpf.EventMmap)
	if mask&implying != 0 {
		mask &^= 1<<uint(ebpf.EventOpen) | 1<<uint(ebpf.EventStat)
	}
	var out []ebpf.EventType
	for _, e := range ebpf.EventTypes() {
		if mask&(1<<uint(e)) != 0 {
			out = append(out, e)
		}
	}
	return out
}
