package systemd

import (
	"errors"
	"fmt"
	"strings"
	"time"

	log "github.com/sirupsen/logrus"

	"github.com/Virgula0/app-listener/internal/logging"
	"github.com/Virgula0/app-listener/internal/protected"
)

const stopPollInterval = 500 * time.Millisecond

// stopUnknownMax is how many polls in a row may fail to read the unit's state before the wait gives
// up: an unknown state is never taken for a stopped daemon.
const stopUnknownMax = 10

// waitDaemonStopped polls the stopping unit's ActiveState until it is inactive or failed, telling
// each change in what its lockdown waits for once. The lockdown never gives up on a busy vault, so a
// stop with an app holding one open waits for that app: say which. A state it can't read
// stopUnknownMax times in a row is an error: a vault whose key was removed with files still open
// reads as locked, so the caller's lock check alone can't tell the lockdown finished.
func waitDaemonStopped(state func() string, status func() (*protected.LockdownStatus, error), tell func(string),
	sleep func()) error {
	last := ""
	unknown := 0
	for {
		switch state() {
		case "inactive", "failed":
			return nil
		case "":
			unknown++
			if unknown >= stopUnknownMax {
				return errors.New("could not read the daemon unit's state while it stops: check it with " +
					"systemctl status " + DaemonServiceName + " and re-run once it is inactive")
			}
		default:
			unknown = 0
		}
		st, err := status()
		if err != nil {
			log.Debugf("reading the daemon's lockdown status: %v", err)
		}
		if msg := lockdownNotice(st); msg != "" && msg != last {
			tell(msg)
			last = msg
		}
		sleep()
	}
}

func lockdownNotice(st *protected.LockdownStatus) string {
	if st == nil || len(st.Vaults) == 0 {
		return ""
	}
	parts := make([]string, 0, len(st.Vaults))
	self := false
	for _, v := range st.Vaults {
		if len(v.Holders) == 0 {
			parts = append(parts, fmt.Sprintf("%s (files open in it, no process found holding them)",
				logging.SanitizeText(v.Path)))
			continue
		}
		names := make([]string, 0, len(v.Holders))
		for _, h := range v.Holders {
			names = append(names, logging.SanitizeText(h.String()))
			self = self || h.Self
		}
		parts = append(parts, fmt.Sprintf("%s (held by %s)", logging.SanitizeText(v.Path), strings.Join(names, ", ")))
	}
	msg := "the daemon is locking its vaults and waits for apps to close their files in " + strings.Join(parts, "; ") +
		": close them to let the stop finish (every vault stays guarded meanwhile)"
	if self {
		msg += "; the daemon holding a vault itself is a bug and won't end on its own: please report it (killing " +
			"the daemon is safe: its pinned guards keep denying until the unit's stop step locks the vaults)"
	}
	return msg
}
