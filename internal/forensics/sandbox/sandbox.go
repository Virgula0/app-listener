// Package sandbox runs this binary again as an unprivileged worker: without files or network for code
// that parses attacker-influenced data (the forensics models), with both to download (RoleFetch).
// jail.c confines the worker before the Go runtime starts: while the process has one thread, so every
// later thread inherits the jail. A jail that can't be completed exits instead of running the worker.
package sandbox

/*
#cgo CFLAGS: -Wall -Wextra -Werror
#cgo ci CFLAGS: -DAL_JAIL_CI
#include "jail.h"
*/
import "C"

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// Roles: RoleScore scores a batch of episodes; RoleTrain fits models, niced, with more memory and
// CPU time; RoleFetch downloads a file.
const (
	RoleScore = "score"
	RoleTrain = "train"
	RoleFetch = "fetch"
)

const (
	// argv0Prefix + role is the worker's argv[0], the only thing jail.c acts on.
	argv0Prefix = "app-listener-worker:"
	// FailedJail is the exit status of a worker whose jail could not be completed.
	FailedJail = 113
	// inFD and outFD are the worker's only channels (stdin and stdout are /dev/null: libraries print).
	inFD, outFD = 3, 4
	maxStderr   = 1 << 10
	stopGrace   = 500 * time.Millisecond
)

// Role is the role this process is jailed for, "" for an ordinary process. Only a completed jail
// sets it, so code behind it never runs unconfined.
func Role() string { return C.GoString(C.al_jail_role) }

// Pipes are the jailed worker's request and reply ends.
func Pipes() (in, out *os.File) {
	return os.NewFile(inFD, "requests"), os.NewFile(outFD, "replies")
}

// Worker is a running jailed process. In and Out take deadlines.
type Worker struct {
	In, Out *os.File
	cmd     *exec.Cmd
	stderr  headBuffer
	once    sync.Once
	err     error
}

// Start runs role in a new jail, with env as its whole environment. The caller must Stop it.
func Start(role string, env ...string) (*Worker, error) {
	err := checkOOMPolicy()
	if err != nil {
		return nil, err
	}
	return start(role, env)
}

func start(role string, env []string) (*Worker, error) {
	inR, inW, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	outR, outW, err := os.Pipe()
	if err != nil {
		return nil, errors.Join(err, inR.Close(), inW.Close())
	}
	w := &Worker{In: inW, Out: outR}
	// The running inode, never a path: an updated binary on disk speaks another protocol version.
	w.cmd = exec.CommandContext(context.Background(), "/proc/self/exe") // ended by Stop
	w.cmd.Args[0] = argv0Prefix + role
	w.cmd.Env = append([]string{}, env...)
	w.cmd.Dir = "/"
	w.cmd.ExtraFiles = []*os.File{inR, outW}
	w.cmd.Stderr = &w.stderr
	w.cmd.SysProcAttr = &syscall.SysProcAttr{
		Setsid: true,
		Cloneflags: unix.CLONE_NEWNS | unix.CLONE_NEWIPC | unix.CLONE_NEWPID | unix.CLONE_NEWUTS |
			unix.CLONE_NEWCGROUP,
		Pdeathsig: syscall.SIGKILL,
	}
	if role != RoleFetch {
		w.cmd.SysProcAttr.Cloneflags |= unix.CLONE_NEWNET
	}
	err = w.cmd.Start()
	_ = inR.Close()
	_ = outW.Close()
	if err != nil {
		return nil, errors.Join(fmt.Errorf("starting the %s worker: %w", role, err), inW.Close(), outR.Close())
	}
	return w, nil
}

// Stop ends the worker, reaps it and says how it had failed: nil when it was fine or had to be
// killed, else its status with the start of its stderr (untrusted text). Closing its pipes ends an
// idle worker, and one that is crashing gets stopGrace to say why.
func (w *Worker) Stop() error {
	w.once.Do(func() {
		_ = w.In.Close()
		_ = w.Out.Close()
		var killed atomic.Bool
		t := time.AfterFunc(stopGrace, func() {
			killed.Store(true)
			_ = w.cmd.Process.Kill()
		})
		err := w.cmd.Wait()
		t.Stop()
		if err != nil && !killed.Load() {
			w.err = fmt.Errorf("worker: %w: %s", err, w.stderr.String())
		}
	})
	return w.err
}

// headBuffer keeps the first maxStderr bytes: a crash names its cause before its trace.
type headBuffer struct {
	mu sync.Mutex
	b  []byte
}

func (t *headBuffer) Write(p []byte) (int, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.b = append(t.b, p[:min(len(p), maxStderr-len(t.b))]...)
	return len(p), nil
}

func (t *headBuffer) String() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return string(t.b)
}
