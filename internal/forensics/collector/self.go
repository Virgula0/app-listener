package collector

import (
	"os"
	"strconv"

	"golang.org/x/sys/unix"

	"github.com/Virgula0/app-listener/internal/forensics"
	ebpf "github.com/Virgula0/app-listener/internal/infrastructure"
)

// initPidNSIno is the init pid namespace's fixed inode (PROC_PID_INIT_INO); every other namespace
// is numbered from 0xF0000000.
const initPidNSIno = 0xEFFFFFFC

// hostPID is getpid() when this process runs in the init pid namespace, whose pids are the ones the
// probes report; 0 elsewhere: a container's getpid() is some other host process's pid.
func hostPID() uint32 {
	var st unix.Stat_t
	if unix.Stat("/proc/self/ns/pid", &st) != nil || st.Ino != initPidNSIno {
		return 0
	}
	return uint32(os.Getpid()) //nolint:gosec // a pid
}

// learnSelf is this process's kernel pid as the monitor learned it (0 = unknown). The open is
// one of our own events, which the monitor skips and so learns the pid from.
func learnSelf(fs FileSource) uint32 {
	if f, err := os.Open("/proc/self/ns/pid"); err == nil {
		_ = f.Close()
	}
	return fs.OwnPID()
}

// procIsKernel: /proc's pids are the probes' (self is this process's kernel pid), so /proc/<pid>
// names the process an event reported. Not so in a container with its own /proc.
func procIsKernel(self uint32) bool {
	if self == 0 {
		return false
	}
	link, err := os.Readlink("/proc/self")
	return err == nil && link == strconv.FormatUint(uint64(self), 10)
}

// procExe is pid's exe key read from /proc, as the kernel keys it (zero if unreadable): for a
// process no lineage record named, one started before the segment. A memfd or deleted exe still
// stats through the magic link.
func procExe(pid uint32) forensics.InodeKey {
	var st unix.Stat_t
	if unix.Stat("/proc/"+strconv.FormatUint(uint64(pid), 10)+"/exe", &st) != nil {
		return forensics.InodeKey{}
	}
	return forensics.InodeKey{Dev: ebpf.KernelDev(unix.Major(st.Dev), unix.Minor(st.Dev)), Ino: st.Ino}
}
