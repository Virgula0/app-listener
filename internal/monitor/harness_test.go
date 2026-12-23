// harness_test.go holds monitor checks that load BPF (root). Like internal/networkguard's
// TestNetGuardHarness, the integration suite compiles this package's tests into a static binary
// (monitorTestAmd64Bin) and runs one subtest at a time in a container with
// APPLISTENER_MONITOR_HARNESS=1; a plain `go test` skips them.
package monitor

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/suite"
	"golang.org/x/sys/unix"

	"github.com/Virgula0/app-listener/internal/infrastructure"
)

type monitorHarness struct {
	suite.Suite
}

func TestMonitorHarness(t *testing.T) {
	suite.Run(t, new(monitorHarness))
}

func (s *monitorHarness) SetupTest() {
	if os.Getenv("APPLISTENER_MONITOR_HARNESS") == "" {
		s.T().Skip("APPLISTENER_MONITOR_HARNESS not set — driven by the integration suite, not a plain `go test`")
	}
	s.Require().Zero(os.Geteuid(), "the monitor harness must run as root")
}

func bootNow() uint64 {
	var ts unix.Timespec
	_ = unix.ClockGettime(unix.CLOCK_BOOTTIME, &ts)
	return uint64(ts.Nano())
}

// selfStartTicks is /proc/self/stat's starttime: the group leader's start_boottime in USER_HZ ticks.
func (s *monitorHarness) selfStartTicks() uint64 {
	raw, err := os.ReadFile("/proc/self/stat")
	s.Require().NoError(err)
	fields := strings.Fields(string(raw[bytes.LastIndexByte(raw, ')')+2:]))
	v, err := strconv.ParseUint(fields[19], 10, 64)
	s.Require().NoError(err)
	return v
}

func (s *monitorHarness) awaitFile(m *Monitor, what string, match func(ebpf.FileEvent) bool) ebpf.FileEvent {
	deadline := time.After(10 * time.Second)
	var seen []string
	for {
		select {
		case ev := <-m.Events():
			if match(ev) {
				return ev
			}
			seen = append(seen, ev.Type.String()+" "+ev.Path+" bytes="+strconv.FormatInt(ev.Bytes, 10))
		case <-deadline:
			s.FailNow("no "+what+" event", "seen:\n%s", strings.Join(seen, "\n"))
			return ebpf.FileEvent{}
		}
	}
}

// keepOwn reports the harness's own I/O, which the kernel otherwise skips.
var keepOwn Option = func(o *options) { o.keepOwn = true }

// The harness does the I/O itself (keepOwn): one read(2), one write(2), one failed read(2), each
// with a size the test chose.
func (s *monitorHarness) TestReadEventCarriesBytes() {
	dir := s.T().TempDir()
	secret := filepath.Join(dir, "secret")
	s.Require().NoError(os.WriteFile(secret, bytes.Repeat([]byte("k"), 411), 0o600))
	sub := filepath.Join(dir, "sub")
	s.Require().NoError(os.Mkdir(sub, 0o700))

	m, err := NewMonitor([]ebpf.Target{{Path: dir, Dir: dir, IsDir: true}}, true, 0, keepOwn)
	s.Require().NoError(err)
	defer m.Stop()
	s.Require().NoError(m.Start())

	before := bootNow()
	fd, err := syscall.Open(secret, syscall.O_RDONLY|syscall.O_CLOEXEC, 0)
	s.Require().NoError(err)
	n, err := syscall.Read(fd, make([]byte, 4096))
	s.Require().NoError(err)
	s.Require().Equal(411, n)
	_ = syscall.Close(fd)
	after := bootNow()

	read := s.awaitFile(m, "READ of 411 B", func(ev ebpf.FileEvent) bool {
		return ev.Type == ebpf.EventRead && ev.Path == secret && ev.Bytes == 411
	})
	s.Require().Equal(s.selfStartTicks(), read.StartTime/(uint64(time.Second)/100),
		"StartTime must be this process's start_boottime")
	s.Require().GreaterOrEqual(read.KTime, before, "KTime is CLOCK_BOOTTIME at the event")
	s.Require().LessOrEqual(read.KTime, after)

	out := filepath.Join(dir, "out")
	fd, err = syscall.Open(out, syscall.O_WRONLY|syscall.O_CREAT|syscall.O_CLOEXEC, 0o600)
	s.Require().NoError(err)
	n, err = syscall.Write(fd, bytes.Repeat([]byte("w"), 100))
	s.Require().NoError(err)
	s.Require().Equal(100, n)
	_ = syscall.Close(fd)
	s.awaitFile(m, "WRITE of 100 B", func(ev ebpf.FileEvent) bool {
		return ev.Type == ebpf.EventWrite && ev.Path == out && ev.Bytes == 100
	})

	fd, err = syscall.Open(sub, syscall.O_RDONLY|syscall.O_CLOEXEC, 0)
	s.Require().NoError(err)
	_, err = syscall.Read(fd, make([]byte, 16))
	s.Require().ErrorIs(err, syscall.EISDIR)
	_ = syscall.Close(fd)
	s.awaitFile(m, "failed READ (-EISDIR)", func(ev ebpf.FileEvent) bool {
		return ev.Type == ebpf.EventRead && ev.Path == sub && ev.Bytes == -int64(syscall.EISDIR)
	})
	st := m.Stats()
	s.Require().GreaterOrEqualf(st.Passed, uint64(3), "reader stats %+v: the three events passed", st)
	s.Require().GreaterOrEqualf(st.Read, st.Passed, "reader stats %+v: read counts every record", st)
	s.Require().Positivef(st.Busy, "reader stats %+v: processing time is counted", st)
}

// io_uring's READV completes inline here: its size comes from req->cqe.res, not io_read's return.
// APPLISTENER_MONITOR_IOURING is integrationtests/exploits/io_uring (open + one READV of 4 KiB).
func (s *monitorHarness) TestIoUringReadCarriesBytes() {
	probe := os.Getenv("APPLISTENER_MONITOR_IOURING")
	s.Require().NotEmpty(probe, "APPLISTENER_MONITOR_IOURING names the io_uring probe")
	dir := s.T().TempDir()
	secret := filepath.Join(dir, "secret")
	s.Require().NoError(os.WriteFile(secret, bytes.Repeat([]byte("u"), 411), 0o600))

	m, err := NewMonitor([]ebpf.Target{{Path: dir, Dir: dir, IsDir: true}}, true, 0)
	s.Require().NoError(err)
	defer m.Stop()
	s.Require().NoError(m.Start())

	if out, err := exec.Command(probe, secret).CombinedOutput(); err != nil {
		s.T().Skipf("io_uring unavailable here: %v: %s", err, out)
	}
	s.awaitFile(m, "io_uring READ of 411 B", func(ev ebpf.FileEvent) bool {
		return ev.Type == ebpf.EventRead && ev.Path == secret && ev.Bytes == 411
	})
}

// APPLISTENER_MONITOR_SENDFILE_FDSWAP is integrationtests/exploits/sendfile_fdswap: its sendfile
// blocks on a full pipe while another thread dup2()s a decoy over in_fd. The READ must still name
// the secret it copied, with the call's byte count.
func (s *monitorHarness) TestSendfileFdSwapStillReported() {
	probe := os.Getenv("APPLISTENER_MONITOR_SENDFILE_FDSWAP")
	s.Require().NotEmpty(probe, "APPLISTENER_MONITOR_SENDFILE_FDSWAP names the sendfile probe")
	dir := s.T().TempDir()
	secret := filepath.Join(dir, "secret")
	s.Require().NoError(os.WriteFile(secret, bytes.Repeat([]byte("S"), 411), 0o600))
	decoy := filepath.Join(s.T().TempDir(), "decoy")
	s.Require().NoError(os.WriteFile(decoy, bytes.Repeat([]byte("D"), 411), 0o600))

	m, err := NewMonitor([]ebpf.Target{{Path: dir, Dir: dir, IsDir: true}}, true, 0)
	s.Require().NoError(err)
	defer m.Stop()
	s.Require().NoError(m.Start())

	out, err := exec.Command(probe, secret, decoy).CombinedOutput()
	s.Require().NoErrorf(err, "%s", out)
	s.Require().Contains(string(out), "sent=411 payload=SSSSSSSS", "the kernel copied the secret, not the decoy")
	s.awaitFile(m, "sendfile READ of the secret", func(ev ebpf.FileEvent) bool {
		return ev.Type == ebpf.EventRead && ev.Path == secret && ev.Bytes == 411
	})
}

// opensOf collects the OPEN events on path until a second passes without one.
func (s *monitorHarness) opensOf(m *Monitor, path string) []string {
	var seen []string
	quiet := time.NewTimer(3 * time.Second)
	for {
		select {
		case ev := <-m.Events():
			if ev.Type == ebpf.EventOpen && ev.Path == path {
				seen = append(seen, fmt.Sprintf("%s %d", ev.Hook, ev.Bytes))
				quiet.Reset(time.Second)
			}
		case <-quiet.C:
			return seen
		}
	}
}

// WithHandleOpens names open_by_handle_at's opens and carries a failed one's errno, one record per
// open; a path open, and every open without the option, stays vfs_open.
func (s *monitorHarness) TestHandleOpensNamed() {
	dir := s.T().TempDir() // overlayfs has no file handles
	s.Require().NoError(unix.Mount("tmpfs", dir, "tmpfs", 0, ""))
	defer func() { s.NoError(unix.Unmount(dir, unix.MNT_DETACH)) }()
	secret, fifo := filepath.Join(dir, "secret"), filepath.Join(dir, "fifo")
	s.Require().NoError(os.WriteFile(secret, []byte("SSSS"), 0o600))
	s.Require().NoError(unix.Mkfifo(fifo, 0o600))

	dirFD, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY, 0)
	s.Require().NoError(err)
	defer func() { _ = unix.Close(dirFD) }()
	open := func(path string, flags int) error {
		h, _, err := unix.NameToHandleAt(unix.AT_FDCWD, path, 0)
		s.Require().NoError(err)
		fd, err := unix.OpenByHandleAt(dirFD, h, flags)
		if err == nil {
			_ = unix.Close(fd)
		}
		return err
	}
	watch := func(opts ...Option) *Monitor {
		m, err := NewMonitor([]ebpf.Target{{Path: dir, Dir: dir, IsDir: true}}, true, 0, append(opts, keepOwn)...)
		s.Require().NoError(err)
		s.Require().NotContains(m.Degraded(), handleOpenHook)
		s.Require().NoError(m.Start())
		return m
	}

	m := watch(WithHandleOpens())
	s.Require().NoError(open(secret, unix.O_RDONLY))
	_, err = os.ReadFile(secret)
	s.Require().NoError(err)
	s.Equal([]string{"open_by_handle_at 0", "vfs_open 0"}, s.opensOf(m, secret))
	// A FIFO without a reader fails inside vfs_open, where the guard's EPERM comes from too.
	s.Require().ErrorIs(open(fifo, unix.O_WRONLY|unix.O_NONBLOCK), unix.ENXIO)
	s.Equal([]string{fmt.Sprintf("open_by_handle_at %d", -int(unix.ENXIO))}, s.opensOf(m, fifo))
	m.Stop()

	m = watch()
	defer m.Stop()
	s.Require().NoError(open(secret, unix.O_RDONLY))
	s.Equal([]string{"vfs_open 0"}, s.opensOf(m, secret))
}

func (s *monitorHarness) awaitLineage(m *Monitor, what string, match func(ebpf.LineageEvent) bool) ebpf.LineageEvent {
	deadline := time.After(10 * time.Second)
	var seen []string
	for {
		select {
		case ev := <-m.Lineage():
			if match(ev) {
				return ev
			}
			if len(seen) < 50 {
				seen = append(seen, fmt.Sprintf("%+v", ev))
			}
		case <-deadline:
			s.FailNow("no "+what+" lineage record", "seen:\n%s", strings.Join(seen, "\n"))
			return ebpf.LineageEvent{}
		}
	}
}

// One child: FORK names this process as its parent, EXEC its new image by inode, EXIT its wait
// status, all under the child's one (pid, start time). Threads started meanwhile are no FORK.
// Records carry init-namespace pids, not the container's: the FORK is found by our start time.
func (s *monitorHarness) TestLineageForkExecExitRecorded() {
	plain, err := NewMonitor(nil, true, 0)
	s.Require().NoError(err)
	s.Require().Nil(plain.Lineage(), "lineage is opt-in")
	plain.Stop()

	m, err := NewMonitor(nil, true, 0, WithLineage())
	s.Require().NoError(err)
	defer m.Stop()
	s.Require().NoError(m.Start())

	sh, err := filepath.EvalSymlinks("/bin/sh")
	s.Require().NoError(err)
	shDev, shIno, err := ebpf.StatInode(sh)
	s.Require().NoError(err)
	tick := uint64(time.Second) / 100
	selfStart := s.selfStartTicks()

	threads := make(chan struct{})
	for range 8 {
		go func() {
			runtime.LockOSThread()
			<-threads
		}()
	}
	cmd := exec.Command("/bin/sh", "-c", "exit 3")
	err = cmd.Run()
	close(threads)
	var exitErr *exec.ExitError
	s.Require().ErrorAs(err, &exitErr)

	// Go's runtime may clone a probe child of its own first: the FORK is the one that exec'd sh.
	var recs []ebpf.LineageEvent
	execRec := s.awaitLineage(m, "EXEC", func(ev ebpf.LineageEvent) bool {
		recs = append(recs, ev)
		return ev.Type == ebpf.LineageExec && ev.ExecName == "/bin/sh" && ev.ParentStartTime/tick == selfStart
	})
	sameProc := func(ev ebpf.LineageEvent) bool { return ev.PID == execRec.PID && ev.StartTime == execRec.StartTime }
	var fork ebpf.LineageEvent
	for _, r := range recs {
		if r.Type == ebpf.LineageFork && sameProc(r) {
			fork = r
		}
	}
	s.Require().Equal(ebpf.LineageFork, fork.Type, "FORK of the exec'd child, with the same start time")
	s.Require().NotZero(fork.StartTime)
	s.Require().NotZero(fork.KTime)
	s.Require().NotEqual(fork.PID, fork.PPID)
	s.Require().Equal(fork.PPID, execRec.PPID)
	s.Require().Equal(fork.ParentStartTime, execRec.ParentStartTime)
	s.Require().Equal([2]uint64{shDev, shIno}, [2]uint64{execRec.ExeDev, execRec.ExeIno}, "EXEC names the new image")
	s.Require().GreaterOrEqual(execRec.KTime, fork.KTime)

	exit := s.awaitLineage(m, "EXIT", func(ev ebpf.LineageEvent) bool {
		return ev.Type == ebpf.LineageExit && sameProc(ev)
	})
	s.Require().Equal(int32(3<<8), exit.ExitCode, "EXIT carries the wait(2) status")
	s.Require().GreaterOrEqual(exit.KTime, execRec.KTime)
	for _, r := range recs {
		s.Require().Falsef(r.Type == ebpf.LineageFork && r.PID == fork.PPID, "a thread recorded as a FORK: %+v", r)
	}

	// A thread of ours would be a FORK of our own tgid.
	for {
		select {
		case ev := <-m.Lineage():
			s.Require().Falsef(ev.Type == ebpf.LineageFork && ev.PID == fork.PPID, "a thread recorded as a FORK: %+v", ev)
			continue
		case <-time.After(500 * time.Millisecond):
		}
		break
	}
}

// The reader is never started, so these reads overflow the 16 MiB ring: every record lost is
// counted in the kernel (Drops, as file events), and the count survives Stop.
func (s *monitorHarness) TestRingbufDropsCounted() {
	dir := s.T().TempDir()
	f := filepath.Join(dir, "f")
	s.Require().NoError(os.WriteFile(f, []byte("x"), 0o600))

	m, err := NewMonitor([]ebpf.Target{{Path: dir, Dir: dir, IsDir: true}}, true, 0, keepOwn)
	s.Require().NoError(err)
	defer m.Stop()
	before, _ := m.Drops()

	fd, err := syscall.Open(f, syscall.O_RDONLY|syscall.O_CLOEXEC, 0)
	s.Require().NoError(err)
	buf := make([]byte, 1)
	const reads = 100_000 // ~600 B per record: about 4x what the ring holds
	for range reads {
		_, err = syscall.Pread(fd, buf, 0)
		s.Require().NoError(err)
	}
	_ = syscall.Close(fd)

	dropped, lineage := m.Drops()
	s.Require().Greaterf(dropped, before+reads/2, "%d reads into a full ring, %d drops counted", reads, dropped-before)
	s.Require().Zerof(lineage, "no lineage was requested, yet %d lineage drops", lineage)
	m.Stop()
	final, _ := m.Drops()
	s.Require().GreaterOrEqual(final, dropped, "Stop keeps the final count")
}

// The harness's own reads never reach the ring, though it runs in a pid namespace whose getpid()
// is not the tgid BPF sees; a child's read of the same file still does.
func (s *monitorHarness) TestOwnEventsSkippedInKernel() {
	dir := s.T().TempDir()
	secret := filepath.Join(dir, "secret")
	s.Require().NoError(os.WriteFile(secret, []byte("own"), 0o600))

	m, err := NewMonitor([]ebpf.Target{{Path: dir, Dir: dir, IsDir: true}}, true, 0)
	s.Require().NoError(err)
	defer m.Stop()
	s.Require().NoError(m.Start())

	const reads = 50
	for range reads {
		_, err := os.ReadFile(secret)
		s.Require().NoError(err)
	}
	out, err := exec.Command("cat", secret).CombinedOutput()
	s.Require().NoErrorf(err, "%s", out)

	var own []string
	s.awaitFile(m, "the child's READ", func(ev ebpf.FileEvent) bool {
		if ev.Path == secret && ev.Comm != "cat" {
			own = append(own, ev.Type.String()+" by "+ev.Comm)
		}
		return ev.Type == ebpf.EventRead && ev.Path == secret && ev.Comm == "cat"
	})
	s.Require().Emptyf(own, "this process's own events reached the reader: %v", own)
	st := m.Stats()
	s.Require().GreaterOrEqualf(st.Own, uint64(reads), "reader stats %+v: the kernel counts what it skipped", st)
	m.Stop()
	s.Require().GreaterOrEqual(m.Stats().Own, st.Own, "Stop keeps the final count")
}

// OwnPID is the pid the kernel puts in events: the one a child's FORK names as its parent, which
// getpid() in this pid namespace is not.
func (s *monitorHarness) TestOwnPIDIsTheKernels() {
	dir := s.T().TempDir()
	m, err := NewMonitor([]ebpf.Target{{Path: dir, Dir: dir, IsDir: true}}, true, 0, WithLineage())
	s.Require().NoError(err)
	defer m.Stop()
	s.Require().NoError(m.Start())

	f, err := os.Open("/proc/self/ns/pid")
	s.Require().NoError(err)
	s.Require().NoError(f.Close())
	s.Require().NoError(exec.Command("true").Run())
	fork := s.awaitLineage(m, "the child's FORK", func(ev ebpf.LineageEvent) bool {
		return ev.Type == ebpf.LineageFork && ev.PPID != 0 && ev.PPID == m.OwnPID()
	})
	m.Stop()
	s.Require().Equal(fork.PPID, m.OwnPID(), "Stop keeps the pid")
}

// APPLISTENER_MONITOR_RENAMEOVER is integrationtests/exploits/forensics_renameover: it renames a
// file over its own executable. Besides the RENAME, the monitor reports the replaced inode, keyed
// by the kernel, as the exe's: the rename removed it (forensics' exe-self-delete).
func (s *monitorHarness) TestRenameOverOwnExeReported() {
	probe := os.Getenv("APPLISTENER_MONITOR_RENAMEOVER")
	s.Require().NotEmpty(probe, "APPLISTENER_MONITOR_RENAMEOVER names the rename-over probe")
	dir := s.T().TempDir()
	exe := filepath.Join(dir, "renameover")
	raw, err := os.ReadFile(probe)
	s.Require().NoError(err)
	s.Require().NoError(os.WriteFile(exe, raw, 0o755)) //nolint:gosec // the probe must run
	exeDev, exeIno, err := ebpf.StatInode(exe)
	s.Require().NoError(err)

	m, err := NewMonitor([]ebpf.Target{{Path: "/nonexistent-target", Dir: "/nonexistent-target", IsDir: true}}, true, 0,
		WithExeUnlinks())
	s.Require().NoError(err)
	defer m.Stop()
	s.Require().NoError(m.Start())

	out, err := exec.Command(exe).CombinedOutput()
	s.Require().NoErrorf(err, "%s", out)
	victim := s.awaitFile(m, "rename victim record", func(ev ebpf.FileEvent) bool {
		return ev.Type == ebpf.EventRename && ev.Hook == "vfs_rename_victim"
	})
	s.Require().Equal([2]uint64{exeDev, exeIno}, [2]uint64{victim.FileDev, victim.FileIno}, "the replaced inode")
	s.Require().Equal([2]uint64{exeDev, exeIno}, [2]uint64{victim.ExeDev, victim.ExeIno}, "is the actor's exe")
	s.Require().Equal(exe, victim.Path, "Path is the replaced name")
	s.Require().Equal(exe+".new", victim.Dest, "Dest is the file moved over it")
}
