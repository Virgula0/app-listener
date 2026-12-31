package guard

import (
	"encoding/binary"
	"fmt"

	cilium "github.com/cilium/ebpf"
)

// ProcRec is one procs_iter.h record: a thread group by its pid in this process's pid namespace, and
// the tgid and leader start time the kernel keys it by.
type ProcRec struct {
	NSPid, Tgid uint32
	Start       uint64
}

const procRecSize = 16

func parseProcs(b []byte) ([]ProcRec, error) {
	if len(b)%procRecSize != 0 {
		return nil, fmt.Errorf("task iterator returned %d bytes, not whole %d-byte records", len(b), procRecSize)
	}
	out := make([]ProcRec, 0, len(b)/procRecSize)
	for ; len(b) > 0; b = b[procRecSize:] {
		out = append(out, ProcRec{NSPid: binary.LittleEndian.Uint32(b), Tgid: binary.LittleEndian.Uint32(b[4:]),
			Start: binary.LittleEndian.Uint64(b[8:])})
	}
	return out, nil
}

// VisibleProcs runs prog, a procs_iter program, once.
func VisibleProcs(prog *cilium.Program) ([]ProcRec, error) {
	b, err := runIter(prog)
	if err != nil {
		return nil, err
	}
	return parseProcs(b)
}

// suspectReq mirrors struct suspect_req (proc_state.h).
type suspectReq struct {
	Start uint64
	Tgid  uint32
	Pad   uint32
	Why   uint64
}

// MarkSuspect marks p code-suspect through prog, a suspect_request program.
func MarkSuspect(prog *cilium.Program, p ProcRec, why uint32) error {
	return runSyscall(prog, suspectReq{Start: p.Start, Tgid: p.Tgid, Why: uint64(why)})
}

// runSyscall runs a SEC("syscall") program on arg; nonzero is a refusal.
func runSyscall(prog *cilium.Program, arg any) error {
	ret, err := prog.Run(&cilium.RunOptions{Context: arg})
	if err == nil && ret != 0 {
		err = fmt.Errorf("refused (%d)", ret)
	}
	return err
}
