package guard

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	log "github.com/sirupsen/logrus"
	"golang.org/x/sys/unix"

	ebpf "github.com/Virgula0/app-listener/internal/infrastructure"
	"github.com/Virgula0/app-listener/internal/logging"
)

// PriorLaunches is what the kernel judged launches of some binaries by before SetTrusted.
type PriorLaunches struct {
	paths []string
	rules map[GuardInodeKey]uint64
}

// PriorLaunches records the launch rules now in force for the binaries at paths. A launch is judged
// once, at exec: with the binary not trusted yet, or by fewer rules, whoever starts it with a denied
// flag before it gains access would keep that access after.
func (t *TrustGuard) PriorLaunches(paths []string) *PriorLaunches {
	p := &PriorLaunches{paths: paths, rules: map[GuardInodeKey]uint64{}}
	for k := range t.keysOf(paths) {
		var id uint64
		if t.trusts(k) && t.objs.GuardBinRules.Lookup(GuardTrustInodeKey{Dev: k.Dev, Ino: k.Ino}, &id) == nil {
			p.rules[k] = id
		}
	}
	return p
}

func (t *TrustGuard) keysOf(paths []string) map[GuardInodeKey]string {
	out := map[GuardInodeKey]string{}
	for _, p := range paths {
		if dev, ino, err := ebpf.StatConfined(p); err == nil {
			out[GuardInodeKey{Dev: dev, Ino: ino}] = p
		}
	}
	return out
}

// RefusePrior refuses every protected file to the processes running one of p's binaries that these
// rules didn't judge, until they restart. Call it after SetTrusted, which judges every later exec, and
// before a guard admits the binaries. An error means one may be left: don't admit them.
func (t *TrustGuard) RefusePrior(p *PriorLaunches) error {
	unjudged := map[GuardInodeKey]string{}
	for k, path := range t.keysOf(p.paths) {
		var id uint64
		if err := t.objs.GuardBinRules.Lookup(GuardTrustInodeKey{Dev: k.Dev, Ino: k.Ino}, &id); err != nil {
			return fmt.Errorf("reading the launch rules of %s: %w", path, err)
		}
		if was, judged := p.rules[k]; !judged || was != id {
			unjudged[k] = path
		}
	}
	return t.refuseUnjudged(unjudged, nil)
}

// refuseUnjudged refuses every protected file to the processes running one of unjudged, but those pass lets go
// (nil: none).
func (t *TrustGuard) refuseUnjudged(unjudged map[GuardInodeKey]string, pass func(pid uint32) bool) error {
	if len(unjudged) == 0 {
		return nil
	}
	var st unix.Stat_t
	if err := unix.Stat("/proc/self/ns/pid", &st); err != nil {
		return fmt.Errorf("reading the pid namespace: %w", err)
	}
	return refuseRunning(hostProc{}, unjudged, priorScanTimeout, func(pid uint32, path string) error {
		if pass != nil && pass(pid) {
			return nil
		}
		if st.Ino != initPidNSIno {
			// /proc's pids are not the kernel's: the mark would land on another process.
			return fmt.Errorf("pid %d already runs %s: stop it first", pid, path)
		}
		log.Warnf("trust guard: pid %d ran %s before its launch rules were loaded: it is refused every protected file until it "+
			"is restarted", pid, logging.SanitizeText(path))
		procs, err := VisibleProcs(t.objs.TrustProcs)
		if err != nil {
			return err
		}
		for _, r := range procs {
			if r.NSPid == pid {
				return MarkSuspect(t.objs.TrustMark, r, suspectPreload)
			}
		}
		return nil // exited: a later look finds whatever it left behind
	})
}

const (
	priorScanTimeout = 10 * time.Second
	priorScanPause   = 5 * time.Millisecond
)

// rootProcess: pid runs with root's uids and nothing else, so root started it.
func rootProcess(pid uint32) bool {
	status, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
	if err != nil {
		return false
	}
	for line := range strings.Lines(string(status)) {
		if uids, ok := strings.CutPrefix(line, "Uid:"); ok {
			return slices.Equal(strings.Fields(uids), []string{"0", "0", "0", "0"})
		}
	}
	return false
}

// procView is /proc as refuseRunning needs it.
type procView interface {
	// forks counts the processes started since boot.
	forks() (string, error)
	// exes maps each process to its exe, unreadableExe when that can't be told, but for those known has
	// one of already.
	exes(known map[uint32]GuardInodeKey) (map[uint32]GuardInodeKey, error)
}

// No file has inode 0. kernelThread never runs an exe without an exec. exitedExe had no thread left
// running when looked at: a later look doesn't take that for known.
var unreadableExe, kernelThread, exitedExe = GuardInodeKey{}, GuardInodeKey{Dev: 1}, GuardInodeKey{Dev: 2}

// refuseRunning calls refuse for each process running one of exes, until none is left. Later execs are
// judged, so only a fork can make another unjudged process, and it inherits its parent's mark. Each
// round looks at every process, then at the ones started meanwhile: if nothing forked during that
// second look, every process alive was seen, and none unjudged goes unrefused. The look is short, so
// a busy host settles too. (A pid isn't reused within a round: pids are handed out in a cycle.)
func refuseRunning(proc procView, exes map[GuardInodeKey]string, timeout time.Duration, refuse func(pid uint32, path string) error) error {
	refused := map[uint32]bool{}
	for deadline := time.Now().Add(timeout); ; time.Sleep(priorScanPause) {
		known, err := proc.exes(nil)
		if err != nil {
			return err
		}
		if _, err = refuseNew(known, exes, refused, refuse); err != nil {
			return err
		}
		before, err := proc.forks()
		if err != nil {
			return err
		}
		late, err := proc.exes(known)
		if err != nil {
			return err
		}
		found, err := refuseNew(late, exes, refused, refuse)
		if err != nil {
			return err
		}
		after, err := proc.forks()
		if err != nil {
			return err
		}
		if !found && before == after {
			return nil
		}
		if time.Now().After(deadline) {
			return errors.New("too many processes start at once to tell which ones already run the new programs")
		}
	}
}

// refuseNew refuses the running processes of exes not in refused yet, reporting whether there was one.
func refuseNew(running map[uint32]GuardInodeKey, exes map[GuardInodeKey]string, refused map[uint32]bool,
	refuse func(pid uint32, path string) error) (found bool, err error) {
	for pid, k := range running {
		path, ok := exes[k]
		if k == unreadableExe {
			path, ok = "an unreadable program", true // it may be one of them
		}
		if !ok || refused[pid] {
			continue
		}
		if refuseErr := refuse(pid, path); refuseErr != nil {
			return found, refuseErr
		}
		refused[pid], found = true, true
	}
	return found, nil
}

type hostProc struct{}

func (hostProc) forks() (string, error) {
	data, err := os.ReadFile("/proc/stat")
	if err != nil {
		return "", err
	}
	for line := range strings.Lines(string(data)) {
		if n, ok := strings.CutPrefix(line, "processes "); ok {
			return n, nil
		}
	}
	return "", errors.New("/proc/stat has no fork count")
}

func (hostProc) exes(known map[uint32]GuardInodeKey) (map[uint32]GuardInodeKey, error) {
	dir, err := os.Open("/proc")
	if err != nil {
		return nil, err
	}
	defer dir.Close()
	names, err := dir.Readdirnames(-1)
	if err != nil {
		return nil, err
	}
	out := map[uint32]GuardInodeKey{}
	for _, name := range names {
		n, err := strconv.ParseUint(name, 10, 32)
		if err != nil {
			continue
		}
		pid := uint32(n)
		if k, ok := known[pid]; ok && k != exitedExe {
			continue
		}
		out[pid] = processExe("/proc/" + name)
	}
	return out, nil
}

// processExe reads the exe of the process at proc. One whose main thread called exit(2) has none under
// its own pid while its other threads run on with it, so each thread is asked. fork counts new
// threads too: with none started meanwhile, no live one is missed.
func processExe(proc string) GuardInodeKey {
	k := exeAt(proc)
	if k != exitedExe {
		return k
	}
	if isKernelThread(proc) {
		return kernelThread
	}
	tasks, err := os.ReadDir(proc + "/task")
	if err != nil {
		if gone(err) {
			return exitedExe
		}
		return unreadableExe
	}
	for _, t := range tasks {
		if k := exeAt(proc + "/task/" + t.Name()); k != exitedExe {
			return k
		}
	}
	return exitedExe
}

// exeAt is the exe of one task, exitedExe when it has none.
func exeAt(task string) GuardInodeKey {
	dev, ino, err := ebpf.StatInode(task + "/exe")
	switch {
	case err == nil:
		return GuardInodeKey{Dev: dev, Ino: ino}
	case gone(err):
		return exitedExe
	}
	return unreadableExe
}

func gone(err error) bool { return errors.Is(err, unix.ENOENT) || errors.Is(err, unix.ESRCH) }

// pfKthread is PF_KTHREAD (include/linux/sched.h), which no process can set on itself.
const pfKthread = 0x00200000

func isKernelThread(proc string) bool {
	stat, err := os.ReadFile(proc + "/stat")
	if err != nil {
		return false
	}
	// "pid (comm) state ppid pgrp session tty tpgid flags": comm is the process's own text.
	_, rest, _ := bytes.Cut(stat[max(0, bytes.LastIndexByte(stat, ')')):], []byte(" "))
	fields := strings.Fields(string(rest))
	if len(fields) < 7 {
		return false
	}
	flags, err := strconv.ParseUint(fields[6], 10, 64)
	return err == nil && flags&pfKthread != 0
}
