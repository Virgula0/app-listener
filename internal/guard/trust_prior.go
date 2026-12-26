package guard

import (
	"errors"
	"fmt"
	"os"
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
	if len(unjudged) == 0 {
		return nil
	}
	var st unix.Stat_t
	if err := unix.Stat("/proc/self/ns/pid", &st); err != nil {
		return fmt.Errorf("reading the pid namespace: %w", err)
	}
	return refuseRunning(hostProc{}, unjudged, priorScanTimeout, func(pid uint32, path string) error {
		if st.Ino != initPidNSIno {
			// /proc's pids are not the kernel's: the mark would land on another process.
			return fmt.Errorf("pid %d already runs %s: stop it first", pid, path)
		}
		log.Warnf("trust guard: pid %d ran %s before it was whitelisted: it is refused every protected file until it "+
			"is restarted", pid, logging.SanitizeText(path))
		return t.objs.TrustCodeSuspect.Put(pid, uint8(suspectPreload))
	})
}

const (
	priorScanTimeout = 10 * time.Second
	priorScanPause   = 5 * time.Millisecond
)

// procView is /proc as refuseRunning needs it.
type procView interface {
	// forks counts the processes started since boot.
	forks() (string, error)
	// exes maps each process not in known to its exe, unreadableExe when that can't be told.
	exes(known map[uint32]GuardInodeKey) (map[uint32]GuardInodeKey, error)
}

// No file has inode 0. noExe is a kernel thread or a process that exited.
var unreadableExe, noExe = GuardInodeKey{}, GuardInodeKey{Dev: 1}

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
		if _, ok := known[pid]; ok {
			continue
		}
		dev, ino, err := ebpf.StatInode("/proc/" + name + "/exe")
		switch {
		case err == nil:
			out[pid] = GuardInodeKey{Dev: dev, Ino: ino}
		case errors.Is(err, unix.ENOENT), errors.Is(err, unix.ESRCH):
			out[pid] = noExe
		default:
			out[pid] = unreadableExe
		}
	}
	return out, nil
}
