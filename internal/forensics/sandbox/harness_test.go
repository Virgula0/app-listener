// harness_test.go runs the real jail, which needs root: the integration suite compiles this
// package's tests (-tags ci) into a static binary and runs one subtest at a time in a container with
// APPLISTENER_SANDBOX_HARNESS=1; a plain `go test` skips them.
package sandbox

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"github.com/stretchr/testify/suite"
	"golang.org/x/sys/unix"

	"github.com/Virgula0/app-listener/internal/forensics/features"
	"github.com/Virgula0/app-listener/internal/forensics/model"
	"github.com/Virgula0/app-listener/internal/forensics/model/ae/aetrain"
	"github.com/Virgula0/app-listener/internal/forensics/model/classifier/classifiertrain"
	"github.com/Virgula0/app-listener/internal/forensics/model/iforest"
	"github.com/Virgula0/app-listener/internal/forensics/model/markov"
	"github.com/Virgula0/app-listener/internal/forensics/model/rarity"
)

// The test binary is its own worker: jail.c jails it like the real one, then it probes.
func TestMain(m *testing.M) {
	if Role() != "" {
		os.Exit(probeWorker())
	}
	os.Exit(m.Run())
}

// probeWorker obeys one command line on the request pipe, replies, then waits to be killed so the
// parent can inspect /proc/<pid>.
func probeWorker() int {
	in, out := Pipes()
	var buf [64]byte
	n, err := in.Read(buf[:])
	if err != nil {
		return 3
	}
	var reply any
	switch strings.TrimSpace(string(buf[:n])) {
	case "probe":
		spawnThreads(8)
		reply = probe()
	case "probenet":
		reply = probeNet()
	case "crash":
		_ = out.Close() // the parent sees EOF before the cause is written
		time.Sleep(100 * time.Millisecond)
		panic("probe crash")
	case "x32":
		_ = raw(0x40000000 | unix.SYS_GETPID)
	case "train":
		reply = trainAll()
	}
	if err := json.NewEncoder(out).Encode(reply); err != nil {
		return 4
	}
	_, _ = in.Read(buf[:])
	return 0
}

// spawnThreads parks n locked OS threads.
func spawnThreads(n int) {
	ready := make(chan struct{})
	for range n {
		go func() {
			runtime.LockOSThread()
			ready <- struct{}{}
			time.Sleep(time.Hour)
		}()
	}
	for range n {
		<-ready
	}
}

func openErrno(path string, flags int) syscall.Errno {
	fd, err := unix.Openat(unix.AT_FDCWD, path, flags, 0o600)
	if err == nil {
		_ = unix.Close(fd)
		return 0
	}
	var e syscall.Errno
	errors.As(err, &e)
	return e
}

func raw(nr uintptr, a ...uintptr) syscall.Errno {
	var v [6]uintptr
	copy(v[:], a)
	_, _, e := syscall.RawSyscall6(nr, v[0], v[1], v[2], v[3], v[4], v[5])
	return e
}

// probe is each forbidden operation's errno (0: it worked).
func probe() map[string]syscall.Errno {
	path := func(s string) uintptr { p, _ := unix.BytePtrFromString(s); return uintptr(unsafe.Pointer(p)) }
	r := map[string]syscall.Errno{
		"open_passwd": openErrno("/etc/passwd", unix.O_RDONLY),
		"open_root":   openErrno("/", unix.O_RDONLY|unix.O_DIRECTORY),
		"open_dotdot": openErrno("../../../../etc/passwd", unix.O_RDONLY),
		"create":      openErrno("/x", unix.O_CREAT|unix.O_WRONLY),
		"proc_exe":    openErrno("/proc/self/exe", unix.O_RDONLY),
		"socket_inet": raw(unix.SYS_SOCKET, unix.AF_INET, unix.SOCK_STREAM, 0),
		"socket_unix": raw(unix.SYS_SOCKET, unix.AF_UNIX, unix.SOCK_STREAM, 0),
		"execve":      raw(unix.SYS_EXECVE, path("/bin/sh"), 0, 0),
		"ptrace":      raw(unix.SYS_PTRACE, unix.PTRACE_PEEKDATA, 1), /* TRACEME would hang an unfiltered probe */
		"unshare":     raw(unix.SYS_UNSHARE, unix.CLONE_NEWUSER),
		"mount":       raw(unix.SYS_MOUNT, path("none"), path("/"), path("tmpfs"), 0, 0),
		"setuid":      raw(unix.SYS_SETUID, 0),
		"bpf":         raw(unix.SYS_BPF, 0, 0, 0),
		"io_uring":    raw(unix.SYS_IO_URING_SETUP, 1, 0),
		"memfd":       raw(unix.SYS_MEMFD_CREATE, path("x"), 0),
		"keyctl":      raw(unix.SYS_KEYCTL, 0, 0, 0),
		"handle_at":   raw(unix.SYS_OPEN_BY_HANDLE_AT, 0, 0, 0),
		"vm_readv":    raw(unix.SYS_PROCESS_VM_READV, 1, 0, 0, 0, 0, 0),
		"mmap_exec": raw(unix.SYS_MMAP, 0, 4096, unix.PROT_READ|unix.PROT_EXEC,
			unix.MAP_PRIVATE|unix.MAP_ANONYMOUS, ^uintptr(0), 0),
		"clone3": raw(unix.SYS_CLONE3, 0, 0),
	}
	if m, err := unix.Mmap(-1, 0, 4096, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_PRIVATE|unix.MAP_ANONYMOUS); err == nil {
		r["mprotect_exec"] = raw(unix.SYS_MPROTECT, uintptr(unsafe.Pointer(&m[0])), 4096, unix.PROT_READ|unix.PROT_EXEC)
	}
	r["fork"] = forkErrno()
	return r
}

// probeNet is probe for RoleFetch, which no filter stops: only what is safe to get through.
func probeNet() map[string]syscall.Errno {
	p, _ := unix.BytePtrFromString("/")
	return map[string]syscall.Errno{
		"open_passwd": openErrno("/etc/passwd", unix.O_RDONLY),
		"open_shadow": openErrno("/etc/shadow", unix.O_RDONLY),
		"open_exe":    openErrno("/proc/1/mem", unix.O_RDONLY),
		"create":      openErrno("/x", unix.O_CREAT|unix.O_WRONLY),
		"setuid":      raw(unix.SYS_SETUID, 0),
		"mount":       raw(unix.SYS_MOUNT, uintptr(unsafe.Pointer(p)), uintptr(unsafe.Pointer(p)), 0, unix.MS_BIND, 0, 0),
		"bpf":         raw(unix.SYS_BPF, 0, 0, 0),
		"socket_inet": raw(unix.SYS_SOCKET, unix.AF_INET, unix.SOCK_STREAM, 0),
		"kill_parent": raw(unix.SYS_KILL, uintptr(unix.Getppid()), 0),
	}
}

type jailHarness struct {
	suite.Suite
}

func TestJailHarness(t *testing.T) { suite.Run(t, new(jailHarness)) }

func (s *jailHarness) SetupTest() {
	if os.Getenv("APPLISTENER_SANDBOX_HARNESS") == "" {
		s.T().Skip("APPLISTENER_SANDBOX_HARNESS not set — driven by the integration suite, not a plain `go test`")
	}
	s.Require().Zero(os.Geteuid(), "the sandbox harness must run as root")
}

// ask starts a jailed probe worker with env and decodes its reply to cmd into v.
func (s *jailHarness) ask(cmd string, v any, env ...string) *Worker {
	return s.askRole(RoleScore, cmd, v, env...)
}

func (s *jailHarness) askRole(role, cmd string, v any, env ...string) *Worker {
	w, err := start(role, env)
	s.Require().NoError(err)
	s.T().Cleanup(func() { _ = w.Stop() })
	_, _ = io.WriteString(w.In, cmd+"\n")
	s.Require().NoError(w.Out.SetReadDeadline(time.Now().Add(30 * time.Second)))
	if err := json.NewDecoder(w.Out).Decode(v); err != nil {
		s.Require().Failf("no reply from the worker", "%v; %v; %s", err, w.Stop(), w.stderr.String())
	}
	return w
}

func statusOf(path string) (map[string]string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	m := map[string]string{}
	for line := range strings.SplitSeq(string(b), "\n") {
		if k, v, ok := strings.Cut(line, ":"); ok {
			m[k] = strings.Join(strings.Fields(v), " ")
		}
	}
	return m, nil
}

// Every thread, seen from outside: no identity, no capability, no_new_privs, a seccomp filter; and
// the process holds only its pipes, in an empty root and its own namespaces.
func (s *jailHarness) TestRunsUnprivileged() {
	for _, role := range []string{RoleScore, RoleTrain} {
		s.Run(role, func() { s.unprivileged(role) })
	}
}

func (s *jailHarness) unprivileged(role string) {
	var errnos map[string]syscall.Errno
	w := s.askRole(role, "probe", &errnos)
	dir := fmt.Sprintf("/proc/%d", w.cmd.Process.Pid)

	tasks, err := filepath.Glob(dir + "/task/*/status")
	s.Require().NoError(err)
	s.Require().GreaterOrEqual(len(tasks), 8, "the probe parks 8 threads")
	for _, p := range tasks {
		st, err := statusOf(p)
		s.Require().NoError(err)
		for k, want := range map[string]string{
			"Uid": "65534 65534 65534 65534", "Gid": "65534 65534 65534 65534", "Groups": "",
			"CapInh": zeroCaps, "CapPrm": zeroCaps, "CapEff": zeroCaps, "CapAmb": zeroCaps,
			"NoNewPrivs": "1", "Seccomp": "2",
		} {
			s.Equalf(want, st[k], "%s of %s", k, p)
		}
	}

	fds, err := os.ReadDir(dir + "/fd")
	s.Require().NoError(err)
	var names []string
	for _, f := range fds {
		target, _ := os.Readlink(dir + "/fd/" + f.Name())
		if !strings.HasPrefix(target, "anon_inode:[event") { // the Go netpoller's own
			names = append(names, f.Name())
		}
	}
	slices.Sort(names)
	s.Equal([]string{"0", "1", "2", "3", "4"}, names, "leaked descriptors")

	root, err := os.ReadDir(dir + "/root/")
	s.Require().NoError(err)
	s.Empty(root, "the worker's root is not empty")
	mounts, err := os.ReadFile(dir + "/mountinfo")
	s.Require().NoError(err)
	s.Equalf(1, strings.Count(string(mounts), "\n"), "mounts besides the empty root:\n%s", mounts)
	s.Containsf(string(mounts), " / / ro,", "the root is writable:\n%s", mounts)
	for _, ns := range []string{"net", "mnt", "ipc", "pid", "uts", "cgroup"} {
		mine, err := os.Readlink("/proc/self/ns/" + ns)
		s.Require().NoError(err)
		theirs, err := os.Readlink(dir + "/ns/" + ns)
		s.Require().NoError(err)
		s.NotEqualf(mine, theirs, "the %s namespace is shared", ns)
	}

	for op, e := range errnos {
		want := unix.EPERM
		if op == "clone3" {
			want = unix.ENOSYS // glibc falls back to clone, whose flags the filter can read
		}
		s.Equalf(want, e, "%s: %v", op, e)
	}
}

const zeroCaps = "0000000000000000"

// The download worker keeps the network and what any user may read, and nothing of root's.
func (s *jailHarness) TestFetchKeepsOnlyTheNetwork() {
	var e map[string]syscall.Errno
	w := s.askRole(RoleFetch, "probenet", &e)
	dir := fmt.Sprintf("/proc/%d", w.cmd.Process.Pid)
	tasks, err := filepath.Glob(dir + "/task/*/status")
	s.Require().NoError(err)
	for _, p := range tasks {
		st, err := statusOf(p)
		s.Require().NoError(err)
		for k, want := range map[string]string{"Uid": "65534 65534 65534 65534", "Gid": "65534 65534 65534 65534",
			"Groups": "", "CapInh": zeroCaps, "CapPrm": zeroCaps, "CapEff": zeroCaps, "CapAmb": zeroCaps, "NoNewPrivs": "1"} {
			s.Equalf(want, st[k], "%s of %s", k, p)
		}
	}
	for ns, shared := range map[string]bool{"net": true, "mnt": false, "ipc": false, "pid": false} {
		mine, err := os.Readlink("/proc/self/ns/" + ns)
		s.Require().NoError(err)
		theirs, err := os.Readlink(dir + "/ns/" + ns)
		s.Require().NoError(err)
		s.Equalf(shared, mine == theirs, "the %s namespace", ns)
	}
	s.Zero(e["open_passwd"], "it resolves names and checks certificates from /etc")
	s.Zero(e["socket_inet"], "no network")
	for _, op := range []string{"open_shadow", "open_exe", "create", "setuid", "mount", "bpf"} {
		s.NotZerof(e[op], "%s worked", op)
	}
}

// Out of memory or CPU, the worker goes before the daemon that enforces the guards.
func (s *jailHarness) TestYieldsToTheDaemon() {
	for role, want := range map[string]struct{ data, cpu, nice string }{
		RoleScore: {"1073741824", "300", "0"},
		RoleTrain: {"3221225472", "3600", "19"},
	} {
		var errnos map[string]syscall.Errno
		w := s.askRole(role, "probe", &errnos)
		dir := fmt.Sprintf("/proc/%d", w.cmd.Process.Pid)
		read := func(name string) string {
			b, err := os.ReadFile(dir + "/" + name)
			s.Require().NoError(err)
			return string(b)
		}
		s.Equalf("1000", strings.TrimSpace(read("oom_score_adj")), "%s: oom_score_adj", role)
		limits := map[string][]string{}
		for line := range strings.Lines(read("limits")) {
			if f := strings.Fields(line); len(f) > 4 && f[0] == "Max" {
				limits[f[1]] = f
			}
		}
		s.Equalf([]string{want.data, want.data}, limits["data"][3:5], "%s: RLIMIT_DATA", role)
		s.Equalf([]string{want.cpu, want.cpu}, limits["cpu"][3:5], "%s: RLIMIT_CPU", role)
		tasks, err := filepath.Glob(dir + "/task/*/stat")
		s.Require().NoError(err)
		for _, p := range tasks {
			b, err := os.ReadFile(p)
			s.Require().NoError(err)
			_, rest, _ := strings.Cut(string(b), ") ")
			s.Equalf(want.nice, strings.Fields(rest)[16], "%s: nice of %s", role, p)
		}
	}
}

// Each layer refuses on its own: with the filter off Landlock still refuses every open, and with
// both off the root is still empty and read-only.
func (s *jailHarness) TestLayersIndependent() {
	var e map[string]syscall.Errno
	s.ask("probe", &e, "AL_JAIL_SKIP=seccomp")
	s.Equal(unix.EACCES, e["open_root"], "Landlock alone: opening the root directory")
	s.Equal(unix.ENOENT, e["open_passwd"], "the root has no /etc")
	s.Equal(unix.EPERM, e["setuid"], "uid 0 regained")
	s.NotZero(e["create"], "a file was created")
	s.NotZero(e["mount"], "mounted without capabilities")

	s.ask("probe", &e, "AL_JAIL_SKIP=seccomp,landlock")
	s.Zero(e["open_root"], "control: without Landlock and seccomp the root directory opens")
	s.Equal(unix.ENOENT, e["open_passwd"], "the empty root alone")
	s.Equal(unix.ENOENT, e["open_dotdot"], "escaped the root through ..")
	s.Equal(unix.ENOENT, e["proc_exe"], "/proc is reachable")
	s.Equal(unix.EROFS, e["create"], "the root is writable")
}

// A step that fails ends the process before any Go code: no reply, status FailedJail, its name.
func (s *jailHarness) TestFailedStepNeverRuns() {
	for _, step := range []string{"namespaces", "pdeathsig", "priority", "rlimits", "fds", "mounts", "identity", "capabilities",
		"no_new_privs", "landlock", "seccomp"} {
		w, err := start(RoleScore, []string{"AL_JAIL_FAIL=" + step})
		s.Require().NoError(err)
		_, _ = io.WriteString(w.In, "probe\n")
		_ = w.Out.SetReadDeadline(time.Now().Add(10 * time.Second))
		b, _ := io.ReadAll(w.Out)
		s.Emptyf(b, "step %s failed, yet the worker ran", step)
		s.Require().Error(w.cmd.Wait())
		s.Equalf(FailedJail, w.cmd.ProcessState.ExitCode(), "step %s", step)
		s.Containsf(w.stderr.String(), "jail: "+step, "step %s", step)
	}
}

// Run by hand as root, outside sandbox.Start, the jail must not pivot the caller's own root.
func (s *jailHarness) TestRefusedOutsideNamespaces() {
	cmd := exec.Command("/proc/self/exe")
	cmd.Args[0] = argv0Prefix + RoleScore
	out, err := cmd.CombinedOutput()
	s.Require().ErrorContains(err, "exit status 113")
	s.Contains(string(out), "jail: namespaces")
	_, err = os.Stat("/proc/self/status")
	s.NoError(err, "/proc was replaced in the caller's namespace")
}

// A crash's cause reaches the caller even when Stop follows at once.
func (s *jailHarness) TestStopReportsCrash() {
	w, err := start(RoleScore, nil)
	s.Require().NoError(err)
	_, _ = io.WriteString(w.In, "crash\n")
	_, _ = io.ReadAll(w.Out)
	s.Require().ErrorContains(w.Stop(), "probe crash")
}

// An x32 call would skip the filter's number comparisons: it kills the worker.
func (s *jailHarness) TestX32CallKills() {
	if runtime.GOARCH != "amd64" {
		s.T().Skip("x32 is an amd64 ABI")
	}
	w, err := start(RoleScore, nil)
	s.Require().NoError(err)
	_, _ = io.WriteString(w.In, "x32\n")
	err = w.cmd.Wait()
	s.Require().ErrorContains(err, "bad system call")
}

// The trainer runs in the same jail: every model fits without files, /proc or /sys.
func (s *jailHarness) TestModelsFitInside() {
	var res trainResult
	w := s.askRole(RoleTrain, "train", &res)
	s.Empty(res.Err)
	s.Equal([]string{"rarity", "markov", "iforest", "ae", "classifier"}, res.Fitted)
	st, err := statusOf(fmt.Sprintf("/proc/%d/status", w.cmd.Process.Pid))
	s.Require().NoError(err)
	s.T().Logf("fit in %v ms: VmPeak %s, VmData %s, VmHWM %s", res.Millis, st["VmPeak"], st["VmData"], st["VmHWM"])
}

type trainResult struct {
	Fitted []string
	Err    string
	Millis int64
}

func trainAll() trainResult {
	r := rand.New(rand.NewPCG(1, 2))
	corpus := make([]model.Sample, 5000)
	for i := range corpus {
		v := make([]float32, len(features.Schema))
		for k := range v {
			v[k] = float32(r.NormFloat64())
		}
		corpus[i] = model.Sample{Episode: strconv.Itoa(i), Vector: features.Vector{Values: v},
			Seqs:   []model.Seq{{Exe: r.Uint64N(9), Tokens: []model.Token{1, model.Token(r.UintN(99))}}},
			Tuples: []model.Tuple{{Exe: r.Uint64N(9), Edge: 3, Object: r.Uint64N(99), Count: 1}}}
	}
	var res trainResult
	start := time.Now()
	for _, fit := range []model.Fitter{rarity.Fit, markov.Fit, iforest.Fit, aetrain.Fit} {
		m, err := fit(context.Background(), corpus, model.FitOptions{Seed: 7, Workers: 2})
		if err != nil {
			res.Err = err.Error()
			break
		}
		res.Fitted = append(res.Fitted, m.Kind().String())
	}
	examples := make([]model.Sample, 600)
	for i := range examples {
		examples[i] = corpus[i]
		examples[i].Vector.Values = slices.Clone(corpus[i].Vector.Values)
		examples[i].Label = &model.Label{Malicious: i%2 == 0, Group: i % 12}
		if i%2 == 0 {
			examples[i].Vector.Values[5] += 8
		}
	}
	if m, _, err := classifiertrain.Fit(context.Background(), corpus, examples, model.FitOptions{Seed: 7, Workers: 2}); err != nil {
		res.Err = err.Error()
	} else {
		res.Fitted = append(res.Fitted, m.Kind().String())
	}
	res.Millis = time.Since(start).Milliseconds()
	return res
}
