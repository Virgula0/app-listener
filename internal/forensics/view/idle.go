package view

import (
	"sync"
	"time"
)

// IdleLimit is how long an unused session, and the password kept for it, stays open.
const IdleLimit = 10 * time.Minute

// Idle tracks when a session was last used: by the user or by a running job, never by a keep-alive
// ping. Safe for concurrent use.
type Idle struct {
	now  func() time.Time
	mu   sync.Mutex
	last time.Time
}

func NewIdle(now func() time.Time) *Idle { return &Idle{now: now, last: now()} }

func (i *Idle) Touch() {
	i.mu.Lock()
	defer i.mu.Unlock()
	i.last = i.now()
}

// Left is the time until the session expires; zero or less once it has. The monotonic clock stops
// while the machine sleeps and the wall clock can be set back: the longer of the two counts.
func (i *Idle) Left() time.Duration {
	i.mu.Lock()
	defer i.mu.Unlock()
	now := i.now()
	return IdleLimit - max(now.Sub(i.last), now.Round(0).Sub(i.last.Round(0)))
}
