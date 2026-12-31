package guard

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func TestGuardLSMHooksLeavesOutOnlyMissing(t *testing.T) {
	var o GuardObjects
	attached := func(missing map[string]bool) map[string]bool {
		got := map[string]bool{}
		for _, h := range guardLSMHooks(&o, missing) {
			got[h.hook] = true
		}
		return got
	}
	all := attached(nil)
	for hook := range newerHooks {
		if !all[hook] {
			t.Errorf("%s is never attached", hook)
		}
		got := attached(map[string]bool{hook: true})
		if got[hook] || len(got) != len(all)-1 {
			t.Errorf("without %s: attached=%v, %d of %d hooks", hook, got[hook], len(got), len(all))
		}
	}
}

func TestIoctlHooksAreRequired(t *testing.T) {
	for _, h := range []string{"file_ioctl", "file_ioctl_compat"} {
		if !requiredHooks[h] {
			t.Fatalf("%s is optional: a failed attach would leave btrfs snapshots ungated", h)
		}
	}
}

func TestSocketHooksAreRequired(t *testing.T) {
	var o GuardObjects
	got := map[string]bool{}
	for _, h := range guardLSMHooks(&o, nil) {
		got[h.hook] = true
	}
	for _, h := range []string{"unix_stream_connect", "unix_may_send", "socket_sendmsg", "socket_recvmsg",
		"socket_connect", "socket_listen", "socket_bind", "socket_accept", "sock_graft", "socket_getsockopt", "mmap_file"} {
		if !got[h] || !requiredHooks[h] {
			t.Fatalf("%s attached=%v required=%v: agent sockets and guarded ports would be reachable",
				h, got[h], requiredHooks[h])
		}
	}
}

func TestGuardSpecKeepsNewerHooksOnlyWhereKernelHasThem(t *testing.T) {
	spec, missing, err := guardSpec()
	if err != nil {
		t.Fatal(err)
	}
	for hook, prog := range newerHooks {
		if missing[hook] == KernelHasFunc("bpf_lsm_"+hook) {
			t.Errorf("%s: missing=%v disagrees with the kernel's BTF", hook, missing[hook])
		}
		p := spec.Programs[prog]
		if p == nil {
			t.Errorf("%s missing from the spec", prog)
			continue
		}
		if inert := p.AttachTo == ""; inert != missing[hook] {
			t.Errorf("%s: missing=%v but program attach target %q", hook, missing[hook], p.AttachTo)
		}
	}
}

// A suspect mark rides in its own byte: a gate's label beside it survives.
func TestParseGuardEventSuspectLabels(t *testing.T) {
	for _, tc := range []struct {
		reason     uint32
		op, fsGate string
	}{
		{0, "OPEN", ""},
		{suspectPreload << guardReasonSuspectShift, "PRELOADED", ""},
		{suspectLaunch << guardReasonSuspectShift, "LAUNCH", ""},
		{suspectProfile << guardReasonSuspectShift, "PROFILE", ""},
		{suspectUnjudged << guardReasonSuspectShift, "UNJUDGED", ""},
		{suspectPreload<<guardReasonSuspectShift | guardReasonRawDevice, "PRELOADED", RawDeviceResourceLabel},
	} {
		var buf bytes.Buffer
		if err := binary.Write(&buf, binary.LittleEndian, bpfGuardEvent{Reason: tc.reason, Blocked: 1}); err != nil {
			t.Fatal(err)
		}
		ev, _, ok := parseGuardEvent(buf.Bytes())
		if !ok {
			t.Fatalf("reason %#x: decode failed", tc.reason)
		}
		if ev.Op() != tc.op || ev.FsGate != tc.fsGate || ev.Process != "" {
			t.Fatalf("reason %#x: Op=%q FsGate=%q Process=%q, want %q %q \"\"", tc.reason, ev.Op(), ev.FsGate,
				ev.Process, tc.op, tc.fsGate)
		}
	}
}

// A process gate keeps its own label; the mark that made it refuse a whitelisted caller goes in the path.
func TestParseGuardEventSuspectProcessGate(t *testing.T) {
	be := bpfGuardEvent{Reason: suspectLaunch<<guardReasonSuspectShift | guardReasonPtrace, Blocked: 1, FD: 7}
	copy(be.Path[:], "app")
	copy(be.Dest[:], "ATTACH")
	var buf bytes.Buffer
	if err := binary.Write(&buf, binary.LittleEndian, be); err != nil {
		t.Fatal(err)
	}
	ev, _, ok := parseGuardEvent(buf.Bytes())
	if want := "pid=7 comm=app mode=ATTACH caller=LAUNCH"; !ok || ev.Op() != "PTRACE" || ev.Path != want {
		t.Fatalf("Op=%q Path=%q, want PTRACE %q", ev.Op(), ev.Path, want)
	}
}

func TestParseGuardEventFsGateLabels(t *testing.T) {
	for reason, want := range map[uint32]string{
		0:                     "",
		guardReasonRawDevice:  RawDeviceResourceLabel,
		guardReasonBtrfsIoctl: BtrfsIoctlResourceLabel,
		guardReasonPtrace:     "",
	} {
		var buf bytes.Buffer
		if err := binary.Write(&buf, binary.LittleEndian, bpfGuardEvent{Reason: reason, Blocked: 1}); err != nil {
			t.Fatal(err)
		}
		ev, _, ok := parseGuardEvent(buf.Bytes())
		if !ok {
			t.Fatalf("reason %d: decode failed", reason)
		}
		if ev.FsGate != want {
			t.Fatalf("reason %d: FsGate=%q, want %q", reason, ev.FsGate, want)
		}
	}
}

func TestDecodeGuardEventMatchesBinaryRead(t *testing.T) {
	if got := binary.Size(bpfGuardEvent{}); got != bpfGuardEventSize {
		t.Fatalf("bpfGuardEventSize = %d, binary.Size = %d", bpfGuardEventSize, got)
	}
	raw := make([]byte, bpfGuardEventSize+8) // trailing bytes past the struct are ignored
	for i := range raw {
		raw[i] = byte((i*131 + 7) % 251)
	}
	var want bpfGuardEvent
	if err := binary.Read(bytes.NewReader(raw), binary.LittleEndian, &want); err != nil {
		t.Fatal(err)
	}
	var got bpfGuardEvent
	if !decodeGuardEvent(raw, &got) {
		t.Fatal("decode failed")
	}
	if got != want {
		t.Fatalf("decoded %+v, binary.Read %+v", got, want)
	}
	if decodeGuardEvent(raw[:bpfGuardEventSize-1], &got) {
		t.Fatal("short record decoded")
	}
	if _, _, ok := parseGuardEvent(raw[:bpfGuardEventSize-1]); ok {
		t.Fatal("parseGuardEvent accepted a short record")
	}
}

// struct guard_event's ktime is its last field, after dest.
func TestParseGuardEventKTime(t *testing.T) {
	const ktimeOffset, want = 576, uint64(4_990_000_000)
	raw := make([]byte, ktimeOffset+8)
	binary.LittleEndian.PutUint64(raw[ktimeOffset:], want)
	ev, _, ok := parseGuardEvent(raw)
	if !ok {
		t.Fatal("decode failed")
	}
	if ev.KTime != want {
		t.Fatalf("KTime = %d, want %d", ev.KTime, want)
	}
	if _, _, ok := parseGuardEvent(raw[:ktimeOffset]); ok {
		t.Fatal("a record without ktime was accepted")
	}
}

// Without cred_prepare a same-uid process can SIGSEGV a whitelisted app and read its core dump.
func TestCoredumpGateRequired(t *testing.T) {
	var o GuardObjects
	attached := false
	for _, h := range guardLSMHooks(&o, nil) {
		attached = attached || h.hook == "cred_prepare"
	}
	if !attached || !requiredHooks["cred_prepare"] {
		t.Fatalf("cred_prepare attached=%v required=%v: core dumps of whitelisted apps would be written",
			attached, requiredHooks["cred_prepare"])
	}
}

// The kernel names the dumping task itself in path/fd, like the other process gates.
func TestParseGuardEventCoredumpLabel(t *testing.T) {
	var buf bytes.Buffer
	if err := binary.Write(&buf, binary.LittleEndian, bpfGuardEvent{Reason: 10, Blocked: 1, FD: 42}); err != nil {
		t.Fatal(err)
	}
	ev, _, ok := parseGuardEvent(buf.Bytes())
	if !ok {
		t.Fatal("decode failed")
	}
	if ev.Process != "COREDUMP" || ev.Op() != "COREDUMP" || ev.FsGate != "" || ev.Path != "pid=42 comm=" {
		t.Fatalf("Process=%q Op=%q FsGate=%q Path=%q, want COREDUMP COREDUMP \"\" \"pid=42 comm=\"",
			ev.Process, ev.Op(), ev.FsGate, ev.Path)
	}
}
