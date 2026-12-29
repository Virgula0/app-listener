package guard

import (
	"encoding/binary"
	"fmt"
	"io"

	cilium "github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	log "github.com/sirupsen/logrus"
)

// noteAllowUntraced is noteAllow for a row about to admit exe. The first time any resource admits it,
// processes already running it under a tracer or perf event are refused (guard_refuse_traced), before the caller
// writes the row. Serialized: a guard admitting the same exe meanwhile waits for that.
func (e *engine) noteAllowUntraced(res uint32, exe GuardInodeKey, action uint8) error {
	e.tracedMu.Lock()
	defer e.tracedMu.Unlock()
	var prev uint32
	known := e.objs.GuardExeUnion.Lookup(exe, &prev) == nil
	if err := e.noteAllow(res, exe, action); err != nil || known {
		return err
	}
	return refuseTraced(e.objs.GuardRefuseTraced)
}

func refuseTraced(prog *cilium.Program) error {
	b, err := runIter(prog)
	if err != nil {
		return fmt.Errorf("looking for traced processes: %w", err)
	}
	const failed = 1 << 31
	for ; len(b) >= 4; b = b[4:] {
		v := binary.LittleEndian.Uint32(b)
		if v&failed != 0 {
			return fmt.Errorf("tgid %d runs a newly whitelisted binary under a tracer or perf event and can't be marked: stop it first",
				v&^failed)
		}
		log.Warnf("guard: tgid %d runs a whitelisted binary under a tracer or perf event attached before that: it is refused every "+
			"protected file until it is restarted", v)
	}
	return nil
}

// runIter runs an iterator program once and returns what it wrote.
func runIter(prog *cilium.Program) ([]byte, error) {
	it, err := link.AttachIter(link.IterOptions{Program: prog})
	if err != nil {
		return nil, fmt.Errorf("attaching the task iterator: %w", err)
	}
	defer it.Close()
	rd, err := it.Open()
	if err != nil {
		return nil, fmt.Errorf("opening the task iterator: %w", err)
	}
	defer rd.Close()
	b, err := io.ReadAll(rd)
	if err != nil {
		return nil, fmt.Errorf("reading the task iterator: %w", err)
	}
	return b, nil
}
