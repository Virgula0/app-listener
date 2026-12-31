package collector

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/Virgula0/app-listener/internal/forensics"
	"github.com/Virgula0/app-listener/internal/forensics/graph"
	"github.com/Virgula0/app-listener/internal/forensics/rules"
	"github.com/Virgula0/app-listener/internal/guard"
	ebpf "github.com/Virgula0/app-listener/internal/infrastructure"
)

const boot = "b007"

func testEnv() *Env {
	return &Env{
		BootID: boot,
		FileKey: func(p string) (forensics.InodeKey, bool) {
			switch p {
			case "/home/a/.ssh/id_ed25519":
				return forensics.InodeKey{Dev: 2049, Ino: 77}, false
			case "/home/a/.ssh":
				return forensics.InodeKey{Dev: 2049, Ino: 70}, true
			}
			return forensics.InodeKey{}, false
		},
		ResourceOf: func(p string) string {
			if p == "/home/a/.ssh" || len(p) > len("/home/a/.ssh/") && p[:len("/home/a/.ssh/")] == "/home/a/.ssh/" {
				return "/home/a/.ssh"
			}
			return ""
		},
	}
}

func TestFromFileEvent(t *testing.T) {
	ev := ebpf.FileEvent{PID: 41, UID: 1000, Type: ebpf.EventRead, Comm: "node", Path: "/home/a/.ssh/id_ed25519",
		Timestamp: 1_000, ExeDev: 2049, ExeIno: 9, Exe: "/usr/bin/node", Bytes: 411, StartTime: 555, KTime: 999}
	r := FromFileEvent(&ev, testEnv())
	want := forensics.Record{Kind: forensics.KindFile, Op: "READ", Wall: 1_000, KTime: 999,
		Proc: forensics.ProcKey{BootID: boot, PID: 41, StartTime: 555}, UID: 1000,
		Exe: forensics.InodeKey{Dev: 2049, Ino: 9}, ExePath: "/usr/bin/node", Comm: "node",
		File: forensics.InodeKey{Dev: 2049, Ino: 77}, Path: "/home/a/.ssh/id_ed25519", Resource: "/home/a/.ssh",
		Bytes: 411, Outcome: forensics.OutcomeAllowed}
	if r != want {
		t.Fatalf("got  %+v\nwant %+v", r, want)
	}
	if !graph.IsSecretRead(&r, nil) {
		t.Fatal("a monitored read of a resource file is not a secret read")
	}

	ev.Bytes = -int64(unix.EACCES)
	r = FromFileEvent(&ev, testEnv())
	if r.Outcome != forensics.OutcomeFailed || r.Bytes != 0 || r.Reason != "EACCES" {
		t.Fatalf("failed read: outcome %v bytes %d reason %q", r.Outcome, r.Bytes, r.Reason)
	}
	if graph.IsSecretRead(&r, nil) {
		t.Fatal("a failed read counts as a secret read")
	}

	ev.Bytes = 0
	if r = FromFileEvent(&ev, testEnv()); r.Outcome != forensics.OutcomeAllowed || r.Bytes != 0 {
		t.Fatalf("unknown size: outcome %v bytes %d", r.Outcome, r.Bytes)
	}

	dir := ebpf.FileEvent{PID: 41, Type: ebpf.EventRead, Path: "/home/a/.ssh"}
	if r = FromFileEvent(&dir, testEnv()); r.Op != string(graph.EdgeReaddir) {
		t.Fatalf("a directory read is op %q, want READDIR", r.Op)
	}
}

func TestFromNetEvent(t *testing.T) {
	ev := ebpf.NetEvent{PID: 41, UID: 1000, Type: ebpf.NetSend, Protocol: 6, Size: 4100, Comm: "node",
		SrcAddr: "10.0.0.2:51000", DstAddr: "1.2.3.4:443", Timestamp: 2_000, ExeDev: 2049, ExeIno: 9,
		StartTime: 555, KTime: 1999}
	r := FromNetEvent(&ev, testEnv())
	want := forensics.Record{Kind: forensics.KindNet, Op: "SEND", Wall: 2_000, KTime: 1999,
		Proc: forensics.ProcKey{BootID: boot, PID: 41, StartTime: 555}, UID: 1000,
		Exe: forensics.InodeKey{Dev: 2049, Ino: 9}, Comm: "node", Endpoint: "1.2.3.4:443", Proto: 6,
		Bytes: 4100, Outcome: forensics.OutcomeAllowed}
	if r != want {
		t.Fatalf("got  %+v\nwant %+v", r, want)
	}
	// LISTEN's Size is the backlog, never bytes.
	ev.Type, ev.DstAddr, ev.SrcAddr = ebpf.NetListen, "", "0.0.0.0:8080"
	if r = FromNetEvent(&ev, testEnv()); r.Bytes != 0 || r.Endpoint != "0.0.0.0:8080" {
		t.Fatalf("listen: bytes %d endpoint %q", r.Bytes, r.Endpoint)
	}
}

// A DNS event's query name is the record's Domain: the graph's Domain node and RESOLVE edge.
func TestFromNetEvent_DNSQueryIsDomain(t *testing.T) {
	ev := ebpf.NetEvent{PID: 41, Type: ebpf.NetDNS, Protocol: 17, DstAddr: "127.0.0.53:53", ExeDev: 2049, ExeIno: 9,
		DNSQuery: `exfil\124x.example.com`}
	r := FromNetEvent(&ev, testEnv())
	if r.Op != "DNS" || r.Domain != `exfil\124x.example.com` || r.Endpoint != "127.0.0.53:53" {
		t.Fatalf("record %+v", r)
	}
	r.ID = 1
	g := graph.Build([]forensics.Record{r}, nil)
	dom := g.Nodes[graph.DomainID(r.Domain)]
	if dom == nil || dom.Kind != graph.NodeDomain || len(g.Edges) != 1 || g.Edges[0].Type != graph.EdgeResolve ||
		g.Edges[0].Dst != dom.ID {
		t.Fatalf("graph %+v: want one RESOLVE edge to the domain node", g)
	}
}

func TestFromGuardEvent(t *testing.T) {
	ev := guard.GuardEvent{FileEvent: ebpf.FileEvent{PID: 41, UID: 1000, Type: ebpf.EventOpen, Comm: "node",
		Path: "/home/a/.ssh/id_ed25519", Timestamp: 3_000, KTime: 2999}, Blocked: true, Exe: guard.GuardInodeKey{Dev: 2049, Ino: 9}}
	r := FromGuardEvent("/home/a/.ssh", &ev, testEnv())
	want := forensics.Record{Kind: forensics.KindGuard, Op: "OPEN", Wall: 3_000, KTime: 2999,
		Proc: forensics.ProcKey{BootID: boot, PID: 41}, UID: 1000, Exe: forensics.InodeKey{Dev: 2049, Ino: 9},
		Comm: "node", File: forensics.InodeKey{Dev: 2049, Ino: 77}, Path: "/home/a/.ssh/id_ed25519",
		Resource: "/home/a/.ssh", Outcome: forensics.OutcomeDenied, Hook: "file_open"}
	if r != want {
		t.Fatalf("got  %+v\nwant %+v", r, want)
	}
	if r.Proc.StartTime != 0 {
		t.Fatal("guard events carry no start time: ResolveProcs fills it")
	}
	ev.Blocked, ev.Type = false, ebpf.EventRead
	if r = FromGuardEvent("/home/a/.ssh", &ev, testEnv()); r.Outcome != forensics.OutcomeAllowed ||
		r.Op != "READ" || r.Hook != "file_permission" {
		t.Fatalf("allowed read: %+v", r)
	}
	ev.Suspect = "PRELOADED"
	ev.Blocked = true
	if r = FromGuardEvent("/home/a/.ssh", &ev, testEnv()); r.Op != "PRELOADED" || r.Reason != "PRELOADED" {
		t.Fatalf("suspect mark: op %q reason %q", r.Op, r.Reason)
	}
}

// Every gate the guard reports maps to the bypass class the rules expect (rules.BypassClass), so
// the bypass-class detector can fire on guard denials.
func TestFromGuardEvent_GatesYieldBypassClass(t *testing.T) {
	cases := []struct {
		name  string
		ev    guard.GuardEvent
		class string
		hook  string
	}{
		{"ptrace", guard.GuardEvent{Process: "PTRACE"}, rules.ClassPtrace, "ptrace"},
		{"traced exec", guard.GuardEvent{Process: "TRACED_EXEC"}, rules.ClassPtrace, "ptrace"},
		{"proc mem", guard.GuardEvent{Process: "PROC_MEM"}, rules.ClassProcessVM, "process_vm_readv"},
		{"coredump", guard.GuardEvent{Process: "COREDUMP"}, rules.ClassCoredump, "cred_prepare"},
		{"perf", guard.GuardEvent{Process: "PERF"}, rules.ClassPtrace, "ptrace"},
		{"raw device", guard.GuardEvent{FsGate: guard.RawDeviceResourceLabel}, rules.ClassRawBlock, "file_open"},
		{"btrfs ioctl", guard.GuardEvent{FsGate: guard.BtrfsIoctlResourceLabel}, rules.ClassBtrfsIoctl, "file_ioctl"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			c.ev.Blocked = true
			c.ev.PID = 41
			c.ev.Path = "pid=42 comm=victim"
			r := FromGuardEvent("/home/a/.ssh", &c.ev, testEnv())
			if got := rules.BypassClass(&r); got != c.class {
				t.Fatalf("class %q, want %q (record %+v)", got, c.class, r)
			}
			if r.Hook != c.hook {
				t.Fatalf("hook %q, want %q", r.Hook, c.hook)
			}
			if !r.File.IsZero() {
				t.Fatalf("a gate's Path is not a file: File %v", r.File)
			}
			c.ev.Blocked = false
			r = FromGuardEvent("/home/a/.ssh", &c.ev, testEnv())
			if rules.BypassClass(&r) != "" {
				t.Fatal("an allowed event has a bypass class")
			}
		})
	}
}

func TestFromLineage(t *testing.T) {
	fork := ebpf.LineageEvent{Type: ebpf.LineageFork, PID: 42, PPID: 41, UID: 1000, StartTime: 600,
		ParentStartTime: 555, ExeDev: 2049, ExeIno: 9, Comm: "node", KTime: 3000, Timestamp: 4_000}
	r := FromLineage(&fork, testEnv())
	want := forensics.Record{Kind: forensics.KindLineage, Op: "FORK", Wall: 4_000, KTime: 3000,
		Proc:   forensics.ProcKey{BootID: boot, PID: 42, StartTime: 600},
		Parent: forensics.ProcKey{BootID: boot, PID: 41, StartTime: 555}, UID: 1000,
		Exe: forensics.InodeKey{Dev: 2049, Ino: 9}, Comm: "node", Outcome: forensics.OutcomeAllowed}
	if r != want {
		t.Fatalf("got  %+v\nwant %+v", r, want)
	}
	exec := ebpf.LineageEvent{Type: ebpf.LineageExec, PID: 42, StartTime: 600, ExeDev: 2049, ExeIno: 12,
		ExecName: "/usr/bin/curl", Comm: "curl", KTime: 3100, Timestamp: 4_100}
	r = FromLineage(&exec, testEnv())
	if r.Op != "EXEC" || r.Exe != (forensics.InodeKey{Dev: 2049, Ino: 12}) || r.ExePath != "/usr/bin/curl" ||
		r.Parent != (forensics.ProcKey{}) {
		t.Fatalf("exec: %+v", r)
	}
	exit := ebpf.LineageEvent{Type: ebpf.LineageExit, PID: 42, StartTime: 600, ExitCode: 3, Timestamp: 4_200}
	if r = FromLineage(&exit, testEnv()); r.Op != "EXIT" || r.Reason != "exit=3" {
		t.Fatalf("exit: %+v", r)
	}
}

// The monitor's DELETE of a process's own exe: by the time the collector maps it the file is gone,
// so the production stat cache names nothing; the kernel's file key must carry it to the rule.
func TestFromFileEvent_UnlinkedExeKeepsKernelKey(t *testing.T) {
	exe := filepath.Join(t.TempDir(), "stealer")
	if err := os.WriteFile(exe, []byte("x"), 0o700); err != nil {
		t.Fatal(err)
	}
	dev, ino, err := ebpf.StatInode(exe)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(exe); err != nil {
		t.Fatal(err)
	}
	env := &Env{BootID: boot, FileKey: newStatCache().key, ResourceOf: func(string) string { return "" }}
	proc := forensics.ProcKey{BootID: boot, PID: 41, StartTime: 555}
	read := forensics.Record{ID: 1, Kind: forensics.KindGuard, Op: "READ", Wall: 1, Proc: proc,
		Exe: forensics.InodeKey{Dev: dev, Ino: ino}, File: forensics.InodeKey{Dev: 2049, Ino: 77},
		Path: "/home/a/.ssh/id_ed25519", Resource: "/home/a/.ssh", Bytes: 411, Outcome: forensics.OutcomeAllowed}
	ev := ebpf.FileEvent{PID: 41, Type: ebpf.EventDelete, Path: exe, Timestamp: 2, StartTime: 555,
		ExeDev: dev, ExeIno: ino, FileDev: dev, FileIno: ino, Hook: "vfs_unlink"}
	del := FromFileEvent(&ev, env)
	del.ID = 2
	if del.File != (forensics.InodeKey{Dev: dev, Ino: ino}) || del.Hook != "vfs_unlink" {
		t.Fatalf("DELETE record file %+v hook %q, want the kernel's %d:%d and vfs_unlink", del.File, del.Hook, dev, ino)
	}
	recs := []forensics.Record{read, del}
	ep := graph.Episode{ID: "ep", Root: proc, Procs: []forensics.ProcKey{proc}, Records: []int64{1, 2}}
	var fired bool
	for _, h := range rules.Evaluate(&ep, recs, rules.Options{}) {
		fired = fired || h.Detector == rules.DetectorSelfDelete
	}
	if !fired {
		t.Fatal("a secret read then the exe's own unlink did not fire exe-self-delete")
	}
}

// Each ring is drained with its own lag, so a receive time can put a read after the connect it
// preceded: a kernel-stamped record's Wall is its KTime's age back from now.
func TestAdapters_WallFromKernelTime(t *testing.T) {
	env := testEnv()
	const nowWall, nowBoot = int64(1_800_000_000_000_000_000), uint64(5_000_000_000)
	env.Clock = func() ClockSample { return ClockSample{Wall: nowWall, Before: nowBoot, After: nowBoot} }
	const kt, want = uint64(4_990_000_000), nowWall - 10_000_000
	fe := ebpf.FileEvent{PID: 41, Type: ebpf.EventRead, Path: "/home/a/.ssh/id_ed25519", Timestamp: nowWall, KTime: kt}
	ne := ebpf.NetEvent{PID: 41, Type: ebpf.NetConnect, Timestamp: nowWall, KTime: kt}
	le := ebpf.LineageEvent{PID: 41, Type: ebpf.LineageExec, Timestamp: nowWall, KTime: kt}
	for name, got := range map[string]int64{"file": FromFileEvent(&fe, env).Wall, "net": FromNetEvent(&ne, env).Wall,
		"lineage": FromLineage(&le, env).Wall} {
		if got != want {
			t.Errorf("%s: Wall %d, want %d (10ms before now)", name, got, want)
		}
	}
	fe.KTime = 0
	if got := FromFileEvent(&fe, env).Wall; got != nowWall {
		t.Errorf("no KTime: Wall %d, want the receive time %d", got, nowWall)
	}
	for name, ge := range map[string]guard.GuardEvent{
		"file":         {FileEvent: ebpf.FileEvent{PID: 41, Type: ebpf.EventRead, Path: "/home/a/.ssh/id_ed25519"}},
		"process gate": {Process: "PTRACE", Blocked: true},
		"fs gate":      {FsGate: guard.RawDeviceResourceLabel, Blocked: true},
	} {
		ge.Timestamp, ge.KTime = nowWall, kt
		if r := FromGuardEvent("/home/a/.ssh", &ge, env); r.Wall != want || r.KTime != kt {
			t.Errorf("guard %s: Wall %d KTime %d, want %d %d", name, r.Wall, r.KTime, want, kt)
		}
		ge.KTime = 0
		if r := FromGuardEvent("/home/a/.ssh", &ge, env); r.Wall != nowWall || r.KTime != 0 {
			t.Errorf("guard %s, no KTime: Wall %d KTime %d, want the receive time %d", name, r.Wall, r.KTime, nowWall)
		}
	}
}

// A reader preempted between its clock reads must not move that one event: records of one process
// are sorted by Wall and lie only microseconds apart.
func TestAdapters_WallKeepsKernelOrder(t *testing.T) {
	env := testEnv()
	const offset = int64(1_800_000_000_000_000_000)
	now := uint64(5_000_000_000)
	delays := []uint64{92_000, 0, 5_000_000, 0}
	var calls int
	env.Clock = func() ClockSample {
		d := delays[calls%len(delays)]
		calls++
		s := ClockSample{Wall: offset + int64(now+d), Before: now, After: now + d + 100} //nolint:gosec // test
		now += d + 1000
		return s
	}
	var last int64
	for i := range 40 {
		kt := uint64(4_000_000_000 + i*20_000) //nolint:gosec // test
		got := env.wall(kt, 0)
		if i > 0 && got-last != 20_000 {
			t.Fatalf("event %d: Wall %d ns after the previous one, want the 20000 between their KTimes", i, got-last)
		}
		last = got
	}
}

// A stepped wall clock is followed at the next event.
func TestAdapters_WallFollowsClockStep(t *testing.T) {
	env := testEnv()
	offset, boot := int64(1_800_000_000_000_000_000), uint64(5_000_000_000)
	env.Clock = func() ClockSample {
		return ClockSample{Wall: offset + int64(boot), Before: boot, After: boot + 100} //nolint:gosec // test
	}
	const kt = uint64(4_000_000_000)
	for _, step := range []int64{0, int64(time.Hour), -2 * int64(time.Hour), 5 * ms} {
		offset += step
		if got, want := env.wall(kt, 0), offset+int64(kt); got > want || got < want-100 {
			t.Errorf("after a %v step: Wall %d, want %d", time.Duration(step), got, want)
		}
	}
}
