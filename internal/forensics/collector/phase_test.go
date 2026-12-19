package collector

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Virgula0/app-listener/internal/forensics/store"
	"github.com/Virgula0/app-listener/internal/guard"
	ebpf "github.com/Virgula0/app-listener/internal/infrastructure"
)

func noEngines() *fakeEngines {
	return &fakeEngines{monErr: errors.New("x"), netErr: errors.New("x")}
}

func statEvent(pid int) guard.GuardEvent {
	return guard.GuardEvent{FileEvent: ebpf.FileEvent{PID: uint32(pid), Type: ebpf.EventStat, Path: "/res/k"}} //nolint:gosec // small
}

// Ending the baseline seals its segment and opens a detection one while events keep arriving:
// every event lands in one of them or is counted as dropped, and the degraded probes carry over.
func TestCollector_BaselineStopRotatesWithoutGap(t *testing.T) {
	c, st, g := newTestCollector(t, noEngines(), nil)
	ctx := context.Background()
	ds, first, err := c.Start(ctx, store.DatasetConfig{Name: "x"})
	if err != nil {
		t.Fatal(err)
	}
	if first.Phase != store.PhaseBaseline || ds.Phase != store.PhaseBaseline {
		t.Fatalf("a new dataset starts in %v / %v, want baseline", first.Phase, ds.Phase)
	}
	tap := g.tap()
	const n = 3000
	var wg sync.WaitGroup
	wg.Go(func() {
		for i := range n {
			tap(statEvent(i%500 + 100))
			if i%100 == 0 {
				time.Sleep(time.Millisecond)
			}
		}
	})
	time.Sleep(5 * time.Millisecond)
	ds, seg, notes, err := c.BaselineStop(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if seg.Phase != store.PhaseDetection || ds.Phase != store.PhaseDetection || seg.ID == first.ID {
		t.Fatalf("after baseline stop: dataset %v, segment %+v", ds.Phase, seg)
	}
	if !strings.Contains(strings.Join(notes, "\n"), "shorter than") {
		t.Fatalf("notes %q: want the short-baseline warning", notes)
	}
	wg.Wait()
	if _, err := c.Stop(ctx); err != nil {
		t.Fatal(err)
	}
	segs, err := st.Segments(ctx, ds.ID)
	if err != nil || len(segs) != 2 {
		t.Fatalf("segments %+v, %v", segs, err)
	}
	var total int64
	for _, s := range segs {
		total += s.Rows + s.Drops
		if !s.Sealed || len(s.Degraded) != 2 {
			t.Fatalf("segment %+v: want sealed, with both degraded engines", s)
		}
	}
	if segs[0].Phase != store.PhaseBaseline || segs[1].Phase != store.PhaseDetection || total != n {
		t.Fatalf("segments %+v: %d of %d events accounted for", segs, total, n)
	}
	if err := st.Verify(ctx, ds.ID); err != nil {
		t.Fatal(err)
	}
}

func TestCollector_PhaseVerbsAndResume(t *testing.T) {
	c, _, _ := newTestCollector(t, noEngines(), nil)
	ctx := context.Background()
	if _, _, _, err := c.BaselineStop(ctx); !errors.Is(err, errIdle) {
		t.Fatalf("baseline stop while idle: %v", err)
	}
	ds, _, err := c.Start(ctx, store.DatasetConfig{Name: "x"})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := c.BaselineRestart(ctx); err == nil {
		t.Fatal("baseline restart during the baseline was accepted")
	}
	if _, _, _, err := c.BaselineStop(ctx); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := c.BaselineStop(ctx); err == nil {
		t.Fatal("baseline stop during detection was accepted")
	}
	if _, err := c.Stop(ctx); err != nil {
		t.Fatal(err)
	}
	if _, seg, err := c.Resume(ctx, ds.ID); err != nil || seg.Phase != store.PhaseDetection {
		t.Fatalf("resume after detection: %+v, %v; want detection", seg, err)
	}
	if _, seg, _, err := c.BaselineRestart(ctx); err != nil || seg.Phase != store.PhaseBaseline {
		t.Fatalf("baseline restart: %+v, %v", seg, err)
	}
	if _, err := c.Stop(ctx); err != nil {
		t.Fatal(err)
	}
	if _, seg, err := c.Resume(ctx, ds.ID); err != nil || seg.Phase != store.PhaseBaseline {
		t.Fatalf("resume after a restarted baseline: %+v, %v; want baseline", seg, err)
	}
}

type fakeTicker struct{ c chan struct{} }

func (f *fakeTicker) C() <-chan struct{} { return f.c }
func (f *fakeTicker) Ack()               {}

// A baseline past its cap switches to detection by itself, and can't be restarted or resumed.
func TestCollector_BaselineCapSwitchesToDetection(t *testing.T) {
	c, st, _ := newTestCollector(t, noEngines(), nil)
	tick := &fakeTicker{c: make(chan struct{})}
	c.cfg.Tick = func() Ticker { return tick }
	ctx := context.Background()
	ds, _, err := c.Start(ctx, store.DatasetConfig{Name: "x", BaselineMaxSec: 1})
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(1100 * time.Millisecond)
	tick.c <- struct{}{}
	deadline := time.Now().Add(5 * time.Second)
	for {
		back, err := st.Dataset(ctx, ds.ID)
		if err != nil {
			t.Fatal(err)
		}
		if back.Phase == store.PhaseDetection {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("baseline past its cap still collecting: %+v", back)
		}
		time.Sleep(10 * time.Millisecond)
	}
	if _, _, _, err := c.BaselineRestart(ctx); err == nil || !strings.Contains(err.Error(), "cap") {
		t.Fatalf("baseline restart past the cap: %v, want refused", err)
	}
	if _, err := c.Stop(ctx); err != nil {
		t.Fatal(err)
	}
	if _, seg, err := c.Resume(ctx, ds.ID); err != nil || seg.Phase != store.PhaseDetection {
		t.Fatalf("resume: %+v, %v; want detection", seg, err)
	}
}
