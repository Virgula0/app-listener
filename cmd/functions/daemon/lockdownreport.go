package daemon

import (
	"os"
	"time"

	log "github.com/sirupsen/logrus"

	"github.com/Virgula0/app-listener/internal/logging"
	"github.com/Virgula0/app-listener/internal/protected"
)

// lockdownReporter names the processes keeping a stopping daemon's vaults busy and publishes them
// at protected.LockdownStatusPath, which the stopping `install`, `catalog refresh` and GUI relay.
type lockdownReporter struct {
	procRoot, statusPath string
	self                 int
	since                time.Time
}

// newLockdownReporter drops a status a killed predecessor left: it would name a lockdown long over.
func newLockdownReporter() *lockdownReporter {
	r := &lockdownReporter{procRoot: "/proc", statusPath: protected.LockdownStatusPath, self: os.Getpid()}
	if err := protected.WriteLockdownStatus(r.statusPath, nil); err != nil {
		log.Warnf("daemon: removing a stale %s: %v", r.statusPath, err)
	}
	return r
}

func (r *lockdownReporter) Waiting(roots []string) map[string][]string {
	if r.since.IsZero() {
		r.since = time.Now().UTC()
	}
	st := &protected.LockdownStatus{Since: r.since}
	names := make(map[string][]string, len(roots))
	for _, root := range roots {
		holders := protected.FindHolders(r.procRoot, root)
		for i := range holders {
			holders[i].Self = holders[i].PID == r.self
		}
		for _, h := range holders {
			names[root] = append(names[root], logging.SanitizeText(h.String()))
		}
		st.Vaults = append(st.Vaults, protected.BlockedVault{Path: root, Holders: holders})
	}
	if err := protected.WriteLockdownStatus(r.statusPath, st); err != nil {
		log.Warnf("daemon: writing %s: %v", r.statusPath, err)
	}
	return names
}

func (r *lockdownReporter) Done() {
	if err := protected.WriteLockdownStatus(r.statusPath, nil); err != nil {
		log.Warnf("daemon: removing %s: %v", r.statusPath, err)
	}
}
