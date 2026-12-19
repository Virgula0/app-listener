package forensics

import (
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

// keepAlive pings on each tick once the session has been idle pingIdle, until stop closes or a
// ping fails (the session is gone: the next request reports it).
func (a *activityClient) keepAlive(stop <-chan struct{}, tick <-chan time.Time) {
	s := view.NewSession(a, true)
	for {
		select {
		case <-stop:
			return
		case <-tick:
			if a.idle() < pingIdle {
				continue
			}
			if err := s.Ping(); err != nil {
				return
			}
		}
	}
}
