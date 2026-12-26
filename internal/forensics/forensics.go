// Package forensics is the detection-only provenance layer (issue #139): the daemon records
// kernel-observed activity around protected resources as Records, which are rebuilt into a graph,
// grouped into episodes and explained as findings. Nothing here may change a guard decision or
// write a guard map row; identities are always dev:ino, paths and comms are display only.
package forensics

import (
	"strconv"
	"time"
)

// Dir and DBPath are the forensics store, root-only and self-guarded by the daemon.
const (
	Dir    = "/var/lib/app-listener/forensics"
	DBPath = Dir + "/forensics.db"
)

// Defaults for a new dataset; every one is configurable per dataset.
const (
	DefaultRetention      = 90 * 24 * time.Hour
	DefaultMaxDatasetSize = 16 << 30
	// DefaultAlertBudget is calibration's target findings per day (phase 3).
	DefaultAlertBudget = 3
	// DefaultBaselineMax caps a dataset's baseline time; past it collection switches to detection.
	DefaultBaselineMax = 7 * 24 * time.Hour
	// BaselineWarnBelow: ending a shorter baseline warns that most programs are still unseen.
	BaselineWarnBelow = 24 * time.Hour
)

// InodeKey is a dev:ino identity (dev encoded like a guard key, multicall tag bits kept).
type InodeKey struct {
	Dev uint64 `json:"dev"`
	Ino uint64 `json:"ino"`
}

func (k InodeKey) IsZero() bool { return k.Dev == 0 && k.Ino == 0 }

func (k InodeKey) String() string {
	return strconv.FormatUint(k.Dev, 10) + ":" + strconv.FormatUint(k.Ino, 10)
}

// ProcKey names one process: pids are reused, (boot, pid, start time) are not.
// StartTime 0 = not reported by the source; resolve it against lineage records by (pid, time).
type ProcKey struct {
	BootID    string `json:"boot_id"`
	PID       uint32 `json:"pid"`
	StartTime uint64 `json:"start_time"`
}

// Kind is which engine produced a Record.
type Kind uint8

const (
	KindFile    Kind = 1 + iota // monitor kprobes
	KindNet                     // network monitor
	KindGuard                   // guard LSM tap (allowed and denied)
	KindLineage                 // EXEC / FORK / EXIT
)

func (k Kind) String() string {
	switch k {
	case KindFile:
		return "file"
	case KindNet:
		return "net"
	case KindGuard:
		return "guard"
	case KindLineage:
		return "lineage"
	default:
		return "unknown"
	}
}

// Outcome is what happened to the operation. Monitor and network events that completed are
// Allowed; a guard denial is Denied; Failed is a syscall error not caused by the guard.
type Outcome uint8

const (
	OutcomeUnknown Outcome = iota
	OutcomeAllowed
	OutcomeDenied
	OutcomeFailed
)

func (o Outcome) String() string {
	switch o {
	case OutcomeAllowed:
		return "allowed"
	case OutcomeDenied:
		return "denied"
	case OutcomeFailed:
		return "failed"
	default:
		return "unknown"
	}
}

// Record is one stored event: the unit every fact line cites by ID.
type Record struct {
	// ID is assigned by the store on append (0 before); stable within a dataset.
	ID   int64 `json:"id"`
	Kind Kind  `json:"kind"`
	// Op is the event label: an ebpf.EventType / NetEventType / LineageType string, or a gate
	// ("PTRACE", "PROC_MEM", "RAW_DEVICE", ...) or suspect mark ("PRELOADED", ...).
	Op string `json:"op"`
	// Wall (ns) is the event's wall time, from KTime where the record has one (else the receive
	// time). KTime is the kernel CLOCK_BOOTTIME (ns), 0 when the record lacks it (guard rows of
	// older datasets): only KTime deltas may be stated as exact intervals.
	Wall  int64  `json:"wall"`
	KTime uint64 `json:"ktime,omitempty"`

	Proc ProcKey `json:"proc"`
	// Parent is set on lineage records (FORK: the parent; EXEC/EXIT: the current parent if known).
	Parent  ProcKey  `json:"parent,omitzero"`
	UID     uint32   `json:"uid"`
	Exe     InodeKey `json:"exe"`
	ExePath string   `json:"exe_path,omitempty"`
	Comm    string   `json:"comm,omitempty"`

	// File / Path / Dest: the object of a file op (Dest for rename/link/symlink targets).
	File InodeKey `json:"file,omitzero"`
	Path string   `json:"path,omitempty"`
	Dest string   `json:"dest,omitempty"`
	// Resource is the catalog resource or watch label the event belongs to ("" outside them).
	Resource string `json:"resource,omitempty"`

	// Endpoint is "ip:port" for network ops, Domain the name of a DNS event.
	Endpoint string `json:"endpoint,omitempty"`
	Proto    uint32 `json:"proto,omitempty"`
	Domain   string `json:"domain,omitempty"`

	// Bytes: transferred size, 0 when unknown (see ebpf.FileEvent.Bytes).
	Bytes   int64   `json:"bytes,omitempty"`
	Outcome Outcome `json:"outcome"`
	// Hook is the LSM hook / kprobe that observed it, Reason a denial's gate or suspect label.
	Hook   string `json:"hook,omitempty"`
	Reason string `json:"reason,omitempty"`
	// Count > 1 when identical consecutive events were coalesced at collection.
	Count uint32 `json:"count,omitempty"`
}
