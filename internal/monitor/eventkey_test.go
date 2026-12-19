package monitor

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"

	ebpf "github.com/Virgula0/app-listener/internal/infrastructure"
)

// rawEvent lays out struct event (monitor.bpf.c) with the fields these tests set.
func rawEvent(typ ebpf.EventType, probe uint32, path string, dev uint32, ino, exeDev, exeIno, fileDev uint64) []byte {
	raw := make([]byte, bpfEventLen)
	le := binary.LittleEndian
	le.PutUint32(raw[12:16], uint32(typ))
	le.PutUint32(raw[20:24], probe)
	copy(raw[40:296], path)
	le.PutUint32(raw[552:556], dev)
	le.PutUint64(raw[560:568], ino)
	le.PutUint64(raw[568:576], exeDev)
	le.PutUint64(raw[576:584], exeIno)
	le.PutUint64(raw[ebpf.BpfEventSize+24:], fileDev)
	return raw
}

func probeID(t *testing.T, name string) uint32 {
	t.Helper()
	for i, n := range probeNames {
		if n == name {
			return uint32(i) //nolint:gosec // a small index
		}
	}
	t.Fatalf("no probe %q", name)
	return 0
}

func TestDecodeRecord_FileKeyAndHook(t *testing.T) {
	ev, _, ok := decodeRecord(rawEvent(ebpf.EventRead, probeID(t, "__do_splice"), "/k", 0x800012, 42, 7, 8, 0x1234))
	if !ok {
		t.Fatal("record not decoded")
	}
	if ev.FileDev != 0x1234 || ev.FileIno != 42 || ev.Hook != "__do_splice" {
		t.Fatalf("file %#x:%d hook %q, want 0x1234:42 __do_splice", ev.FileDev, ev.FileIno, ev.Hook)
	}
	ev, _, _ = decodeRecord(rawEvent(ebpf.EventStat, probeID(t, "do_faccessat"), "rel", 0, 0, 7, 8, 0))
	if ev.FileDev != 0 || ev.FileIno != 0 || ev.Hook != "do_faccessat" {
		t.Fatalf("user-string event: file %#x:%d hook %q", ev.FileDev, ev.FileIno, ev.Hook)
	}
	if ev, _, _ = decodeRecord(rawEvent(ebpf.EventRead, 1<<20, "/k", 1, 1, 1, 1, 1)); ev.Hook != "" {
		t.Fatalf("unknown probe id named %q", ev.Hook)
	}
	if _, _, ok := decodeRecord(make([]byte, bpfEventLen-1)); ok {
		t.Fatal("short record decoded")
	}
}

// probeNames must list enum probe_id in order: PROBE_X is x, PROBE_DUNDER_X is __x.
func TestProbeNamesMatchBPF(t *testing.T) {
	_, self, _, _ := runtime.Caller(0)
	src, err := os.ReadFile(filepath.Join(filepath.Dir(self), "bpf", "monitor.bpf.c"))
	if err != nil {
		t.Fatal(err)
	}
	body := regexp.MustCompile(`(?s)enum probe_id \{(.*?)\};`).FindSubmatch(src)
	if body == nil {
		t.Fatal("no enum probe_id in monitor.bpf.c")
	}
	var want []string
	for _, m := range regexp.MustCompile(`PROBE_(\w+),`).FindAllSubmatch(body[1], -1) {
		n := strings.ToLower(string(m[1]))
		switch {
		case n == "none":
			n = ""
		case strings.HasPrefix(n, "dunder_"):
			n = "__" + strings.TrimPrefix(n, "dunder_")
		}
		want = append(want, n)
	}
	if strings.Join(want, ",") != strings.Join(probeNames, ",") {
		t.Fatalf("probeNames %q\nenum probe_id %q", probeNames, want)
	}
}

// A process unlinking its own executable outside every target passes under WithExeUnlinks only:
// the kernel's file key equals its exe key. Anything else outside stays filtered.
func TestFilterEvent_ExeUnlinkOutsideTargets(t *testing.T) {
	dir := t.TempDir()
	cases := []struct {
		name       string
		on         bool
		typ        ebpf.EventType
		fileIno    uint64
		fileDev    uint64
		wantPassed bool
	}{
		{"own exe unlinked", true, ebpf.EventDelete, 8, 7, true},
		{"option off", false, ebpf.EventDelete, 8, 7, false},
		{"another file", true, ebpf.EventDelete, 9, 7, false},
		{"same ino, other dev", true, ebpf.EventDelete, 8, 6, false},
		{"own exe read", true, ebpf.EventRead, 8, 7, false},
		{"no kernel key", true, ebpf.EventDelete, 0, 0, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			m := &Monitor{targets: dirTarget(filepath.Join(dir, "watched")), exeUnlinks: c.on,
				watchInodes: map[uint64][]watchedInode{}}
			var kdev uint32
			if c.fileDev != 0 {
				kdev = 0x800012
			}
			ev, be, _ := decodeRecord(rawEvent(c.typ, probeID(t, "vfs_unlink"), "/tmp/x/stealer", kdev, c.fileIno, 7, 8, c.fileDev))
			if got := m.filterEvent(&ev, &be); got != c.wantPassed {
				t.Fatalf("filterEvent = %v, want %v", got, c.wantPassed)
			}
		})
	}
}

// A rename's victim record (the probe emits it only over the caller's own exe) is forensics-only:
// it passes under WithExeUnlinks when its kernel key is the exe's, and never otherwise, even when
// the replaced file is in a target (the RENAME itself reports that).
func TestFilterEvent_RenameVictim(t *testing.T) {
	dir := t.TempDir()
	watched := filepath.Join(dir, "watched")
	for _, c := range []struct {
		name       string
		on         bool
		path       string
		fileIno    uint64
		wantPassed bool
	}{
		{"own exe replaced", true, "/tmp/x/stealer", 8, true},
		{"option off", false, "/tmp/x/stealer", 8, false},
		{"option off, in a target", false, watched + "/stealer", 8, false},
		{"another inode", true, "/tmp/x/stealer", 9, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			m := &Monitor{targets: dirTarget(watched), exeUnlinks: c.on, watchInodes: map[uint64][]watchedInode{}}
			ev, be, _ := decodeRecord(rawEvent(ebpf.EventRename, probeID(t, renameVictimHook), c.path, 0x800012,
				c.fileIno, 7, 8, 7))
			if got := m.filterEvent(&ev, &be); got != c.wantPassed {
				t.Fatalf("filterEvent = %v, want %v", got, c.wantPassed)
			}
		})
	}
}
