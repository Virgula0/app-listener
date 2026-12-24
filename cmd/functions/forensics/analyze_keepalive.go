package forensics

import (
	"fmt"
	"sync"
	"time"

	"github.com/Virgula0/app-listener/internal/forensics/view"
	"github.com/Virgula0/app-listener/internal/forensics/wire"
)

const (
	// pingIdle: an idle analyze session pings this often, well inside the daemon's 5 min
	// per-frame deadline.
	pingIdle = 60 * time.Second
	// pingCheck is how often idleness is checked.
	pingCheck = 15 * time.Second
)

// errIdle ends a session nobody used, and the password it kept.
var errIdle = fmt.Errorf("closed after %d minutes without input", int(view.IdleLimit.Minutes()))

// idleResult is errIdle if the view was closed for being idle, else its own error.
func idleResult(err error, expired <-chan struct{}) error {
	select {
	case <-expired:
		return errIdle
	default:
		return err
	}
}

// activityClient is the session both analyze views share; it notes when a frame last went out.
type activityClient struct {
	c    view.Client
	now  func() time.Time
	mu   sync.Mutex
	last time.Time
}

func newActivityClient(c view.Client, now func() time.Time) *activityClient {
	return &activityClient{c: c, now: now, last: now()}
}

func (a *activityClient) Do(req *wire.Request) (*wire.Response, error) {
	resp, err := a.c.Do(req)
	a.mu.Lock()
	a.last = a.now()
	a.mu.Unlock()
	return resp, err
}

func (a *activityClient) idle() time.Duration {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.now().Sub(a.last)
}

// keepAlive runs until stop closes or idle expires, which it reports. On each tick it notes a busy
// session as used and pings one silent for pingIdle; after a failed ping it stops pinging (the
// session is gone: the next request reports it).
func (a *activityClient) keepAlive(stop <-chan struct{}, tick <-chan time.Time, idle *view.Idle, busy func() bool) (expired bool) {
	s, alive := view.NewSession(a, true), true
	for {
		select {
		case <-stop:
			return false
		case <-tick:
			if busy() {
				idle.Touch()
			}
			if idle.Left() <= 0 {
				return true
			}
			if alive && a.idle() >= pingIdle {
				alive = s.Ping() == nil
			}
		}
	}
}
