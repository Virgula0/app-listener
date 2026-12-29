// Package collector turns the daemon's kernel event streams (guard tap, monitor, network monitor,
// lineage) into forensics Records and stores them in the open segment. Detection only: nothing
// here writes a guard map row or changes a decision. Identity fields come from the kernel
// (dev:ino, pid, start time); paths and comms are display only.
package collector

import (
	"path/filepath"
	"strconv"
	"sync"
	"time"

	"golang.org/x/sys/unix"

	"github.com/Virgula0/app-listener/internal/forensics"
	"github.com/Virgula0/app-listener/internal/forensics/graph"
	"github.com/Virgula0/app-listener/internal/guard"
	ebpf "github.com/Virgula0/app-listener/internal/infrastructure"
)

// Env resolves what an event leaves to userspace.
type Env struct {
	BootID string
	// FileKey names a path's inode (dev encoded like a guard key; zero when it can't) and whether
	// it is a directory: a stat after the fact, for events that carry no kernel file key (guard
	// events, user-string monitor events). Graph identity only, never policy.
	FileKey func(path string) (key forensics.InodeKey, dir bool)
	// ResourceOf is the resource a path belongs to, "" outside every one.
	ResourceOf func(path string) string
	// Clock reads now; nil keeps every receive time.
	Clock func() ClockSample

	offset wallOffset
}

// ClockSample is the wall clock (ns) read between two CLOCK_BOOTTIME reads (ns): the wall-boot
// offset lies within [Wall-After, Wall-Before], however long the reader was preempted. Zero when
// the clock can't be read.
type ClockSample struct {
	Wall          int64
	Before, After uint64
}

func (e *Env) proc(pid uint32, start uint64) forensics.ProcKey {
	return forensics.ProcKey{BootID: e.BootID, PID: pid, StartTime: start}
}

const (
	// stepSlack is how far the wall clock may move before its offset is measured again: slewing moves
	// CLOCK_BOOTTIME alike, so only a step (or a suspend's rounding) changes the offset at all.
	stepSlack = int64(time.Millisecond)
	// offsetTries bounds the samples a new offset is taken from, the narrowest wins.
	offsetTries = 5
)

// wallOffset is the one wall-boot offset every event is stamped with. Measuring it per event would
// move a single event by however long that reader was preempted, past its process's neighbors.
type wallOffset struct {
	mu    sync.Mutex
	known bool
	ns    int64
}

func (s *ClockSample) width() uint64 { return s.After - s.Before }

// at is the offset, measured anew only when now's sample rules the held one out; false when the
// clock can't be read or ktime is ahead of it.
func (o *wallOffset) at(ktime uint64, clock func() ClockSample) (int64, bool) {
	// The sample is taken under the lock: one from before a step must not undo a newer offset.
	o.mu.Lock()
	defer o.mu.Unlock()
	s := clock()
	if s.Before == 0 || s.After < ktime {
		return 0, false
	}
	lo, hi := s.Wall-int64(s.After), s.Wall-int64(s.Before) //nolint:gosec // boottime fits int64
	if o.known && o.ns >= lo-stepSlack && o.ns <= hi+stepSlack {
		return o.ns, true
	}
	for range offsetTries - 1 {
		if n := clock(); n.Before != 0 && n.width() < s.width() {
			s = n
		}
	}
	o.known, o.ns = true, s.Wall-int64(s.Before+s.width()/2) //nolint:gosec // boottime fits int64
	return o.ns, true
}

// wall is a kernel-stamped event's wall time, from its KTime. Each ring is drained with its own
// lag, so receive times misorder records across rings (a read after the connect it preceded).
// Without a KTime or a clock it is the receive time.
func (e *Env) wall(ktime uint64, received int64) int64 {
	if ktime == 0 || e.Clock == nil {
		return received
	}
	offset, ok := e.offset.at(ktime, e.Clock)
	if !ok {
		return received
	}
	return offset + int64(ktime) //nolint:gosec // boottime fits int64
}

func (e *Env) file(path string) (forensics.InodeKey, bool) {
	if e.FileKey == nil || !filepath.IsAbs(path) {
		return forensics.InodeKey{}, false
	}
	return e.FileKey(path)
}

func (e *Env) resource(path string) string {
	if e.ResourceOf == nil {
		return ""
	}
	return e.ResourceOf(path)
}

// FromFileEvent maps a monitor event. A negative Bytes is the call's -errno: OutcomeFailed with
// the errno name as Reason, never a size. A read of a directory is READDIR (enumeration), not a
// file read.
func FromFileEvent(ev *ebpf.FileEvent, env *Env) forensics.Record {
	r := forensics.Record{
		Kind: forensics.KindFile, Op: ev.Type.String(), Wall: env.wall(ev.KTime, ev.Timestamp), KTime: ev.KTime,
		Proc: env.proc(ev.PID, ev.StartTime), UID: ev.UID, Exe: forensics.InodeKey{Dev: ev.ExeDev, Ino: ev.ExeIno},
		ExePath: ev.Exe, Comm: ev.Comm, Path: ev.Path, Dest: ev.Dest, Resource: env.resource(ev.Path),
		Outcome: forensics.OutcomeAllowed, Hook: ev.Hook,
	}
	var dir bool
	r.File, dir = env.file(ev.Path)
	// The kernel's key wins: a stat after the fact misses an unlinked file and may name a newer one.
	if kernel := (forensics.InodeKey{Dev: ev.FileDev, Ino: ev.FileIno}); !kernel.IsZero() {
		dir = dir && r.File == kernel
		r.File = kernel
	}
	if dir && ev.Type == ebpf.EventRead {
		r.Op = string(graph.EdgeReaddir)
	}
	switch {
	case ev.Bytes > 0:
		r.Bytes = ev.Bytes
	case ev.Bytes < 0:
		r.Outcome = forensics.OutcomeFailed
		r.Reason = unix.ErrnoName(unix.Errno(-ev.Bytes))
	}
	return r
}

// FromNetEvent maps a network monitor event. Endpoint is the remote address (the local one for
// BIND/LISTEN); Size is bytes only for SEND/RECV (LISTEN's is the backlog). Domain is a DNS
// query's name: the sender's bytes (escaped by the monitor), display only.
func FromNetEvent(ev *ebpf.NetEvent, env *Env) forensics.Record {
	r := forensics.Record{
		Kind: forensics.KindNet, Op: ev.Type.String(), Wall: env.wall(ev.KTime, ev.Timestamp), KTime: ev.KTime,
		Proc: env.proc(ev.PID, ev.StartTime), UID: ev.UID, Exe: forensics.InodeKey{Dev: ev.ExeDev, Ino: ev.ExeIno},
		Comm: ev.Comm, Endpoint: ev.DstAddr, Proto: ev.Protocol, Domain: ev.DNSQuery, Outcome: forensics.OutcomeAllowed,
	}
	switch ev.Type {
	case ebpf.NetBind, ebpf.NetListen:
		r.Endpoint = ev.SrcAddr
	case ebpf.NetSend, ebpf.NetRecv:
		r.Bytes = int64(ev.Size)
	}
	if r.Endpoint == "" {
		r.Endpoint = ev.SrcAddr
	}
	return r
}

const hookPtrace = "ptrace"

// gateHooks names the syscall path behind a gate denial: the rules' bypass classes key on it
// (rules.BypassClass), and a guard event knows only its gate.
var gateHooks = map[string]string{
	"PTRACE": hookPtrace, "TRACED_EXEC": hookPtrace, "PROC_MEM": "process_vm_readv", "COREDUMP": "cred_prepare",
	"PERF":                       hookPtrace,
	guard.RawDeviceResourceLabel: "file_open", guard.BtrfsIoctlResourceLabel: "file_ioctl",
}

// gateReasons are the gate labels graph.GateOf matches for the fs gates.
var gateReasons = map[string]string{
	guard.RawDeviceResourceLabel: graph.GateRawDevice, guard.BtrfsIoctlResourceLabel: graph.GateBtrfsIoctl,
}

// typeHooks is the LSM hook behind an event type, where one hook alone emits it.
var typeHooks = map[ebpf.EventType]string{
	ebpf.EventOpen: "file_open", ebpf.EventRead: "file_permission", ebpf.EventMmap: "mmap_file",
	ebpf.EventRename: "path_rename", ebpf.EventSymlink: "path_symlink", ebpf.EventHardlink: "path_link",
	ebpf.EventMkdir: "path_mkdir", ebpf.EventMknod: "path_mknod",
}

// FromGuardEvent maps an event from resource's guard tap. The guard reports no start time:
// Proc.StartTime stays 0 for graph.ResolveProcs to fill from lineage, by KTime.
func FromGuardEvent(resource string, ev *guard.GuardEvent, env *Env) forensics.Record {
	r := forensics.Record{
		Kind: forensics.KindGuard, Op: ev.Op(), Wall: env.wall(ev.KTime, ev.Timestamp), KTime: ev.KTime,
		Proc: env.proc(ev.PID, 0), UID: ev.UID,
		Exe: forensics.InodeKey{Dev: ev.Exe.Dev, Ino: ev.Exe.Ino}, ExePath: ev.FileEvent.Exe, Comm: ev.Comm,
		Path: ev.Path, Dest: ev.Dest, Resource: ev.ResourceLabel(resource), Outcome: forensics.OutcomeAllowed,
		Hook: typeHooks[ev.Type],
	}
	if ev.Blocked {
		r.Outcome = forensics.OutcomeDenied
	}
	switch {
	case ev.Process != "":
		// Path names the other task ("pid=<n> comm=<name>"), not a file.
		r.Reason, r.Hook = ev.Process, gateHooks[ev.Process]
		return r
	case ev.FsGate != "":
		r.Reason = ev.FsGate
		if g, ok := gateReasons[ev.FsGate]; ok {
			r.Reason = g
		}
		if h, ok := gateHooks[ev.FsGate]; ok {
			r.Hook = h
		}
		return r
	case ev.Suspect != "":
		r.Reason = ev.Suspect
	}
	var dir bool
	r.File, dir = env.file(ev.Path)
	if dir && ev.Type == ebpf.EventRead {
		r.Op = string(graph.EdgeReaddir)
	}
	return r
}

// FromLineage maps an EXEC/FORK/EXIT record. Parent is FORK's parent, and EXEC/EXIT's when the
// kernel reported one.
func FromLineage(ev *ebpf.LineageEvent, env *Env) forensics.Record {
	r := forensics.Record{
		Kind: forensics.KindLineage, Op: ev.Type.String(), Wall: env.wall(ev.KTime, ev.Timestamp), KTime: ev.KTime,
		Proc: env.proc(ev.PID, ev.StartTime), UID: ev.UID, Exe: forensics.InodeKey{Dev: ev.ExeDev, Ino: ev.ExeIno},
		Comm: ev.Comm, Outcome: forensics.OutcomeAllowed,
	}
	if ev.PPID != 0 {
		r.Parent = env.proc(ev.PPID, ev.ParentStartTime)
	}
	switch ev.Type {
	case ebpf.LineageExec:
		r.ExePath = ev.ExecName
	case ebpf.LineageExit:
		r.Reason = "exit=" + strconv.Itoa(int(ev.ExitCode))
	}
	return r
}
