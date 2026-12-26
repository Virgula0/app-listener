package usecase

import (
	"os"
	"testing"
	"time"

	"github.com/Virgula0/app-listener/internal/daemonconfig"
	"github.com/Virgula0/app-listener/internal/guard"
	ebpf "github.com/Virgula0/app-listener/internal/infrastructure"
	"github.com/Virgula0/app-listener/internal/repository"
)

func (f *fakeGuardRepo) currentTap() func(guard.GuardEvent) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.tap
}

func recvTap(t *testing.T, c <-chan TapEvent, what string) TapEvent {
	t.Helper()
	select {
	case ev := <-c:
		return ev
	case <-time.After(time.Second):
		t.Fatalf("%s: no event", what)
	}
	return TapEvent{}
}

func noTap(t *testing.T, c <-chan TapEvent, what string) {
	t.Helper()
	select {
	case ev := <-c:
		t.Fatalf("%s: unexpected event %q", what, ev.Path)
	default:
	}
}

// FORWARD and a collector share each guard's one tap slot: both see the events they asked for, a
// FORWARD revoke leaves the collector's tap, and the slot empties (quiet-allow back on) only once
// nobody subscribes. A reload hands the live subscription to the new guards.
func TestEventTap_FanOutForwardAndCollector(t *testing.T) {
	trace := &tempTrace{}
	gr := &fakeTempGrant{name: "a", trace: trace, rows: []guard.GuardResInodeKey{{ResId: 1}}}
	repo := newFakeGuardRepo()
	repo.tempPlan = func([]*guard.TempBinary, guard.TempRule) (guard.TemporaryGrant, error) { return gr, nil }
	taps := NewEventTaps()
	d, err := NewDaemonUseCase([]daemonconfig.Resource{resource("/res/a")}, newFakeVault("/res/a"),
		[]repository.GuardRepository{repo}, WithEventTaps(taps))
	if err != nil {
		t.Fatal(err)
	}
	if err := d.Start(); err != nil {
		t.Fatal(err)
	}
	if repo.currentTap() != nil {
		t.Fatal("a tap is installed with no subscriber: quiet-allow would be off for nothing")
	}

	coll := taps.Subscribe(16, nil, nil)
	if repo.currentTap() == nil {
		t.Fatal("the collector's subscription installed no tap")
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	acc, err := d.GrantTemporaryAccess([]string{"/res/a"}, []string{self}, guard.TempRule{Allow: true}, journalTo(trace))
	if err != nil {
		t.Fatal(err)
	}
	granted, err := guard.ResolveTempBinary(self)
	if err != nil {
		t.Fatal(err)
	}
	granted.Close()

	tap := repo.currentTap()
	tap(guard.GuardEvent{FileEvent: ebpf.FileEvent{PID: 7, Path: "/res/a/mine"}, Exe: granted.Key})
	tap(guard.GuardEvent{FileEvent: ebpf.FileEvent{PID: 8, Path: "/res/a/other"},
		Exe: guard.GuardInodeKey{Dev: granted.Key.Dev, Ino: granted.Key.Ino + 1}})

	if ev := recvTap(t, acc.Events, "FORWARD"); ev.Path != "/res/a/mine" {
		t.Fatalf("FORWARD streamed %q, want only the granted exe's event", ev.Path)
	}
	noTap(t, acc.Events, "FORWARD")
	for _, want := range []string{"/res/a/mine", "/res/a/other"} {
		ev := recvTap(t, coll.C, "collector")
		if ev.Path != want || ev.Resource != "/res/a" {
			t.Fatalf("collector got %q on %q, want %q on /res/a", ev.Path, ev.Resource, want)
		}
	}

	if err := acc.Revoke(); err != nil {
		t.Fatal(err)
	}
	if repo.currentTap() == nil {
		t.Fatal("FORWARD's revoke removed the collector's tap")
	}
	repo.currentTap()(guard.GuardEvent{FileEvent: ebpf.FileEvent{PID: 9, Path: "/res/a/after"}})
	if ev := recvTap(t, coll.C, "collector after revoke"); ev.Path != "/res/a/after" {
		t.Fatalf("collector got %q", ev.Path)
	}

	next := newFakeGuardRepo()
	if err := d.Reload([]daemonconfig.Resource{resource("/res/a")}, []repository.GuardRepository{next}); err != nil {
		t.Fatal(err)
	}
	if next.currentTap() == nil {
		t.Fatal("the reload's new guard got no tap for the live collector")
	}
	tap(guard.GuardEvent{FileEvent: ebpf.FileEvent{PID: 10, Path: "/res/a/stale"}})
	noTap(t, coll.C, "a retired guard's tap")
	next.currentTap()(guard.GuardEvent{FileEvent: ebpf.FileEvent{PID: 11, Path: "/res/a/new"}})
	if ev := recvTap(t, coll.C, "collector after reload"); ev.Path != "/res/a/new" {
		t.Fatalf("collector got %q", ev.Path)
	}

	coll.Close()
	if next.currentTap() != nil {
		t.Fatal("the last unsubscribe left the tap installed")
	}
	d.Stop()
}

// A subscriber that never reads loses events (counted), never stalls the ringbuf reader or the
// other subscribers.
func TestEventTap_SlowSubscriberDropsNotBlocks(t *testing.T) {
	repo := newFakeGuardRepo()
	taps := NewEventTaps()
	taps.SetGuards("test", []TapTarget{{Resource: "/r", Guard: repo}})
	slow := taps.Subscribe(1, nil, nil)
	fast := taps.Subscribe(256, nil, nil)
	defer slow.Close()
	defer fast.Close()

	const n = 200
	fired := make(chan struct{})
	go func() {
		tap := repo.currentTap()
		for i := range n {
			tap(guard.GuardEvent{FileEvent: ebpf.FileEvent{PID: uint32(i + 1)}}) //nolint:gosec // small test counter
		}
		close(fired)
	}()
	select {
	case <-fired:
	case <-time.After(2 * time.Second):
		t.Fatal("the tap blocked on a subscriber that never reads")
	}
	if got := slow.TakeDrops(); got != n-1 {
		t.Fatalf("slow subscriber drops = %d, want %d", got, n-1)
	}
	if got := slow.TakeDrops(); got != 0 {
		t.Fatalf("TakeDrops must reset, got %d", got)
	}
	if got := fast.TakeDrops(); got != 0 {
		t.Fatalf("fast subscriber dropped %d", got)
	}
	for i := range n {
		if ev := recvTap(t, fast.C, "fast"); ev.PID != uint32(i+1) { //nolint:gosec // small test counter
			t.Fatalf("fast subscriber event %d has pid %d", i, ev.PID)
		}
	}
}
