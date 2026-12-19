package usecase

import (
	"slices"
	"sync"
	"sync/atomic"

	"github.com/Virgula0/app-listener/internal/guard"
)

// Tappable is a guard whose single event-tap slot EventTaps multiplexes (GuardRepository and
// *guard.Guard both are).
type Tappable interface {
	SetEventTap(fn func(guard.GuardEvent))
}

// TapTarget is one guard in an EventTaps set, tagged with its resource path.
type TapTarget struct {
	Resource string
	Guard    Tappable
}

// TapEvent is one tapped guard event; Resource is the tapped guard's path (ResourceLabel not
// applied).
type TapEvent struct {
	Resource string
	guard.GuardEvent
}

// EventTaps fans each guard's one tap slot out to any number of subscribers (FORWARD's session,
// the forensics collector). A guard carries a tap only while a subscriber wants it, so the
// kernel's quiet-allow optimization stays on when nobody listens. Display and forensics only: no
// subscriber ever sees a decision before it is made, or changes one.
type EventTaps struct {
	mu     sync.Mutex
	owners map[string][]TapTarget
	slots  map[Tappable]*tapSlot
	subs   []*TapSubscription
}

type tapSlot struct {
	resource  string
	g         Tappable
	installed bool
	subs      atomic.Pointer[[]*TapSubscription]
}

// TapSubscription receives the events of the guards it subscribed to on C. Never closed: stop
// reading after Close.
type TapSubscription struct {
	C      <-chan TapEvent
	ch     chan TapEvent
	guards map[Tappable]bool // nil: every guard, present and future
	accept func(*guard.GuardEvent) bool
	drops  atomic.Int64
	taps   *EventTaps
	once   sync.Once
}

func NewEventTaps() *EventTaps {
	return &EventTaps{owners: map[string][]TapTarget{}, slots: map[Tappable]*tapSlot{}}
}

// SetGuards replaces owner's guard set. A guard leaving the set is about to stop: its tap goes
// silent but is not removed, so a stopping guard's maps are never written.
func (t *EventTaps) SetGuards(owner string, targets []TapTarget) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.owners[owner] = slices.Clone(targets)
	live := map[Tappable]string{}
	for _, ts := range t.owners {
		for _, tg := range ts {
			live[tg.Guard] = tg.Resource
		}
	}
	for g, sl := range t.slots {
		if _, ok := live[g]; !ok {
			sl.subs.Store(nil)
			delete(t.slots, g)
		}
	}
	for g, res := range live {
		if t.slots[g] == nil {
			t.slots[g] = &tapSlot{resource: res, g: g}
		}
	}
	t.reconcileLocked()
}

// Subscribe delivers, without blocking, the events of guards (nil: every guard) that accept
// passes (nil: all) on a buffer of buf; overflow is counted (TakeDrops). accept runs on the
// ringbuf reader: it must be cheap and must not block.
func (t *EventTaps) Subscribe(buf int, guards []Tappable, accept func(*guard.GuardEvent) bool) *TapSubscription {
	ch := make(chan TapEvent, max(buf, 1))
	s := &TapSubscription{C: ch, ch: ch, accept: accept, taps: t}
	if guards != nil {
		s.guards = make(map[Tappable]bool, len(guards))
		for _, g := range guards {
			s.guards[g] = true
		}
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.subs = append(t.subs, s)
	t.reconcileLocked()
	return s
}

// Close unsubscribes; the last subscriber of a guard removes its tap. Idempotent.
func (s *TapSubscription) Close() {
	s.once.Do(func() {
		t := s.taps
		t.mu.Lock()
		defer t.mu.Unlock()
		t.subs = slices.DeleteFunc(t.subs, func(o *TapSubscription) bool { return o == s })
		t.reconcileLocked()
	})
}

// TakeDrops returns the events lost to a full buffer since the last call.
func (s *TapSubscription) TakeDrops() int64 { return s.drops.Swap(0) }

func (s *TapSubscription) wants(g Tappable) bool { return s.guards == nil || s.guards[g] }

func (t *EventTaps) reconcileLocked() {
	for g, sl := range t.slots {
		var subs []*TapSubscription
		for _, s := range t.subs {
			if s.wants(g) {
				subs = append(subs, s)
			}
		}
		switch {
		case len(subs) > 0:
			sl.subs.Store(&subs)
			if !sl.installed {
				sl.installed = true
				g.SetEventTap(sl.fire)
			}
		case sl.installed:
			sl.subs.Store(nil)
			sl.installed = false
			g.SetEventTap(nil)
		}
	}
}

// fire runs on the guard's ringbuf reader, which serves every resource: never block it.
func (sl *tapSlot) fire(ev guard.GuardEvent) { //nolint:gocritic // guard.SetEventTap's callback type
	subs := sl.subs.Load()
	if subs == nil {
		return
	}
	for _, s := range *subs {
		if s.accept != nil && !s.accept(&ev) {
			continue
		}
		select {
		case s.ch <- TapEvent{Resource: sl.resource, GuardEvent: ev}:
		default:
			s.drops.Add(1)
		}
	}
}
