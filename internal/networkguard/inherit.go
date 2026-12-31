package networkguard

import (
	"errors"
	"fmt"

	cilium "github.com/cilium/ebpf"

	"github.com/Virgula0/app-listener/internal/guard"
)

// Option configures NewNetGuard.
type Option func(*NetGuard)

// WithSuspectsFrom starts the guard with prev's code-suspect marks. A guard that replaces a running
// one must not clear marks /proc no longer shows (a library mapped, then unmapped). prev must still
// be running: a mark that can't be handed over refuses the start.
func WithSuspectsFrom(prev *NetGuard) Option {
	return func(g *NetGuard) { g.inheritFrom = prev }
}

// inheritSuspects copies prev's marks. It runs after this guard's lifecycle hooks attach, so a
// copied process that exits is dropped by task_free here.
func (g *NetGuard) inheritSuspects() error {
	prev := g.inheritFrom
	if prev == nil {
		return nil
	}
	prev.mu.Lock()
	defer prev.mu.Unlock()
	if prev.stop {
		return errors.New("the guard to take code-suspect marks from has stopped")
	}
	// Snapshots first: one prev settles meanwhile is then among its rows.
	var (
		child uint64
		pend  GuardNetSuspectPend
	)
	it := prev.objs.SuspectPending.Iterate()
	for it.Next(&child, &pend) {
		pend.Stamped = 0 // prev's stamps, not this guard's
		if err := g.objs.SuspectPending.Update(child, pend, cilium.UpdateNoExist); err != nil && !errors.Is(err, cilium.ErrKeyExist) {
			return fmt.Errorf("carrying a forked process's code-suspect mark: %w", err)
		}
	}
	if err := it.Err(); err != nil {
		return fmt.Errorf("reading the previous guard's forked processes: %w", err)
	}
	var (
		proc GuardNetProcKey
		why  uint64
	)
	it = prev.objs.TrustCodeSuspect.Iterate()
	for it.Next(&proc, &why) {
		if err := guard.MarkSuspect(g.objs.NetgMark, guard.ProcRec{Tgid: proc.Tgid, Start: proc.Start}, uint32(why)); err != nil {
			return fmt.Errorf("carrying the code-suspect mark of tgid %d: %w", proc.Tgid, err)
		}
	}
	if err := it.Err(); err != nil {
		return fmt.Errorf("reading the previous guard's code-suspect marks: %w", err)
	}
	return nil
}
