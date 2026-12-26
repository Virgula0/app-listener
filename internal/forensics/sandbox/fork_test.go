package sandbox

import (
	"syscall"

	"golang.org/x/sys/unix"
)

// forkErrno tries a plain fork (clone without CLONE_THREAD); a child exits at once.
//
//go:norace
func forkErrno() syscall.Errno {
	pid, _, e := syscall.RawSyscall6(unix.SYS_CLONE, uintptr(syscall.SIGCHLD), 0, 0, 0, 0, 0)
	if e == 0 && pid == 0 {
		for {
			syscall.RawSyscall(unix.SYS_EXIT, 0, 0, 0)
		}
	}
	return e
}
