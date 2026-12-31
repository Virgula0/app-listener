package guard

import (
	"errors"
	"maps"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	ebpf "github.com/Virgula0/app-listener/internal/infrastructure"
)

const exitedLeaderEnv = "APPLISTENER_TEST_EXITED_LEADER"

// init runs on the main thread: under the env variable it ends that thread alone.
func init() {
	if os.Getenv(exitedLeaderEnv) == "" {
		return
	}
	ready := make(chan struct{})
	go func() {
		close(ready)
		time.Sleep(time.Minute)
		os.Exit(0)
	}()
	<-ready
	_, _, _ = syscall.RawSyscall(syscall.SYS_EXIT, 0, 0, 0)
}

// fakeProc is one look at /proc per element, two per round; the last one repeats.
type fakeProc struct {
	looks []procLook
	n     int
	count int
}

type procLook struct {
	pids  []uint32 // alive, running the app
	forks int      // during the look
}

func (f *fakeProc) forks() (string, error) { return strconv.Itoa(f.count), nil }

func (f *fakeProc) exes(known map[uint32]GuardInodeKey) (map[uint32]GuardInodeKey, error) {
	p := f.looks[min(f.n, len(f.looks)-1)]
	f.n++
	f.count += p.forks
	out := map[uint32]GuardInodeKey{98: kernelThread, 99: {Dev: 1, Ino: 2}}
	for _, pid := range p.pids {
		out[pid] = GuardInodeKey{Dev: 1, Ino: 1}
	}
	maps.DeleteFunc(out, func(pid uint32, _ GuardInodeKey) bool { k, ok := known[pid]; return ok && k != exitedExe })
	return out, nil
}

func TestRefuseRunning(t *testing.T) {
	exes := map[GuardInodeKey]string{{Dev: 1, Ino: 1}: "/app"}
	for name, c := range map[string]struct {
		looks []procLook
		want  []uint32
		fails bool
	}{
		"none running":                 {[]procLook{{}}, nil, false},
		"one running":                  {[]procLook{{pids: []uint32{7}}}, []uint32{7}, false},
		"busy, but quiet for one look": {[]procLook{{nil, 9}, {}}, nil, false},
		"forked before the mark":       {[]procLook{{[]uint32{7}, 1}, {[]uint32{7, 8}, 0}}, []uint32{7, 8}, false},
		"parent gone meanwhile":        {[]procLook{{nil, 1}, {[]uint32{9}, 0}}, []uint32{9}, false},
		"missed by the second look": {[]procLook{{}, {nil, 1}, {nil, 1}, {nil, 1}, {[]uint32{9}, 0}, {[]uint32{9}, 0}},
			[]uint32{9}, false},
		"never quiet": {[]procLook{{nil, 1}}, nil, true},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				got := map[uint32]int{}
				err := refuseRunning(&fakeProc{looks: c.looks}, exes, 200*time.Millisecond,
					func(pid uint32, _ string) error { got[pid]++; return nil })
				if (err != nil) != c.fails {
					t.Fatalf("err = %v", err)
				}
				if pids := slices.Sorted(maps.Keys(got)); !slices.Equal(pids, c.want) {
					t.Errorf("refused %v, want %v", pids, c.want)
				}
			})
		})
	}
	bad := errors.New("no")
	if err := refuseRunning(&fakeProc{looks: []procLook{{pids: []uint32{7}}}}, exes, time.Second,
		func(uint32, string) error { return bad }); !errors.Is(err, bad) {
		t.Errorf("a process that could not be marked: %v", err)
	}
	found, err := refuseNew(map[uint32]GuardInodeKey{5: unreadableExe, 6: exitedExe, 7: kernelThread}, exes, map[uint32]bool{},
		func(pid uint32, _ string) error {
			if pid != 5 {
				t.Errorf("refused %d", pid)
			}
			return nil
		})
	if !found || err != nil {
		t.Errorf("a process whose exe can't be read must be refused: %v, %v", found, err)
	}
}

func TestHostProc(t *testing.T) {
	if n, err := (hostProc{}).forks(); err != nil || n == "" {
		t.Errorf("forks %q, %v", n, err)
	}
	all, err := hostProc{}.exes(nil)
	if err != nil {
		t.Fatal(err)
	}
	self := uint32(os.Getpid())
	if k, ok := all[self]; !ok || k == exitedExe || k == unreadableExe {
		t.Errorf("own exe: %+v, %v", k, ok)
	}
	if late, err := (hostProc{}).exes(all); err != nil || late[self] != (GuardInodeKey{}) {
		t.Errorf("looked again at a known process: %v, %v", late[self], err)
	}
}

// /proc/<pid>/exe is gone once the main thread is, while the others run on with the same access.
func TestProcessExeOfAnExitedLeader(t *testing.T) {
	cmd := exec.Command("/proc/self/exe")
	cmd.Env = append(os.Environ(), exitedLeaderEnv+"=1")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }()
	proc := "/proc/" + strconv.Itoa(cmd.Process.Pid)
	for deadline := time.Now().Add(10 * time.Second); exeAt(proc) != exitedExe; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the main thread did not exit")
		}
	}
	dev, ino, err := ebpf.StatInode("/proc/self/exe")
	if err != nil {
		t.Fatal(err)
	}
	if got := processExe(proc); got != (GuardInodeKey{Dev: dev, Ino: ino}) {
		t.Errorf("exe %+v, want %d:%d", got, dev, ino)
	}
	if isKernelThread(proc) {
		t.Error("taken for a kernel thread")
	}
	if _, err := os.Stat("/proc/2/stat"); err == nil && os.Getenv("container") == "" {
		if comm, _ := os.ReadFile("/proc/2/comm"); string(comm) == "kthreadd\n" && processExe("/proc/2") == exitedExe {
			t.Error("kthreadd is looked at again each time")
		}
	}
}
