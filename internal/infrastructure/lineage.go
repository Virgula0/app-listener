package ebpf

// LineageType is a process lifecycle record kind.
type LineageType uint8

const (
	LineageExec LineageType = 1 + iota
	LineageFork
	LineageExit
)

func (t LineageType) String() string {
	switch t {
	case LineageExec:
		return "EXEC"
	case LineageFork:
		return "FORK"
	case LineageExit:
		return "EXIT"
	default:
		return unknownLabel
	}
}

// LineageEvent is one process lifecycle record (sched_process_exec/fork/exit). PIDs are tgids;
// (boot id, PID, StartTime) names a process across pid reuse, the boot id being added in userspace.
// For FORK, PID/StartTime are the child and PPID/ParentStartTime the parent.
type LineageEvent struct {
	Type            LineageType
	PID             uint32
	PPID            uint32
	UID             uint32
	StartTime       uint64
	ParentStartTime uint64
	// ExeDev/ExeIno: the process's executable after the event (EXEC: the new image).
	ExeDev uint64
	ExeIno uint64
	// ExecName is EXEC's bprm->filename; Comm the task comm. Both display only.
	ExecName  string
	Comm      string
	ExitCode  int32
	KTime     uint64
	Timestamp int64
}
