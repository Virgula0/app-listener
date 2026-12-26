package daemon

import (
	"sync"

	log "github.com/sirupsen/logrus"

	"github.com/Virgula0/app-listener/internal/daemonconfig"
	"github.com/Virgula0/app-listener/internal/systemd"
)

// serviceSync keeps systemd's ordering of the services that use a vault on the committed config
// (systemd.SyncServices): an update reaches it this way, as the binary being replaced runs `update`.
type serviceSync struct {
	mu   sync.Mutex
	next *daemonconfig.Config
	run  sync.Mutex
}

// setConfig syncs in the background: a systemd busy booting must not hold a reload.
func (s *serviceSync) setConfig(cfg *daemonconfig.Config) {
	s.mu.Lock()
	s.next = cfg
	s.mu.Unlock()
	go func() {
		s.run.Lock()
		defer s.run.Unlock()
		s.mu.Lock()
		latest := s.next
		s.mu.Unlock()
		if err := systemd.SyncServices(latest); err != nil {
			log.Warnf("daemon: ordering the services that use a protected folder: %v — one may start before "+
				"its folder is unlocked, or hold the daemon's stop", err)
		}
	}()
}
