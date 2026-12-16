package install

import (
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"

	log "github.com/sirupsen/logrus"
	"golang.org/x/sys/unix"

	inst "github.com/Virgula0/app-listener/internal/install"
	"github.com/Virgula0/app-listener/internal/systemd"
	"github.com/Virgula0/app-listener/internal/wizard"
)

// systemUserUnitDirs is inst.SystemUserUnitDirs; tests point it away from the host's.
var systemUserUnitDirs = inst.SystemUserUnitDirs

// userSystemctl is systemd.UserCtl; tests replace it.
var userSystemctl = systemd.UserCtl

// disableCompetingAgents offers, once the installer's agent is set up for u, to mask for u alone the
// other ssh agents u's session starts. Each is recorded before it is masked (unitDirFD: u's
// no-follow-resolved unit dir), so uninstall unmasks exactly these, never a mask u made.
func disableCompetingAgents(u inst.User, unitDirFD int) error {
	units := inst.ActiveCompetingAgents(u.Home, systemUserUnitDirs)
	if len(units) == 0 {
		return nil
	}
	ok, err := wizard.Confirm(wizard.Question{
		Title: fmt.Sprintf("Disable the other ssh agents of %s: %s?", u.Name, strings.Join(units, ", ")),
		Description: "app-listener's agent replaces them. With two agents a key loaded in one is missing from the " +
			"other, and OpenSSH's ssh-agent.socket would hand its clients to app-listener's unit, which " +
			"never answers them. They are masked for " + u.Name + " only, and unmasked when you remove " +
			"app-listener's agent.",
		Affirmative: "Disable them",
		Negative:    "Keep them",
		Default:     true,
	})
	if err != nil {
		return err
	}
	if !ok {
		log.Warnf("keeping %s for %s: more than one ssh agent runs in that session", strings.Join(units, ", "), u.Name)
		return nil
	}
	prev, _, err := readAtNoFollow(unitDirFD, inst.AgentMaskRecord)
	if err != nil {
		return fmt.Errorf("reading the masked-agents record of %s: %w", u.Name, err)
	}
	record := inst.ParseAgentMaskRecord(prev)
	for _, unit := range units {
		if !slices.Contains(record, unit) {
			record = append(record, unit)
		}
	}
	if err := writeAtNoFollow(unitDirFD, inst.AgentMaskRecord, inst.FormatAgentMaskRecord(record), 0o600,
		int(u.UID), int(u.GID)); err != nil {
		return fmt.Errorf("recording the masked agents of %s: %w", u.Name, err)
	}
	for _, unit := range units {
		if err := unix.Symlinkat(os.DevNull, unitDirFD, unit); err != nil {
			if errors.Is(err, unix.EEXIST) {
				log.Warnf("%s of %s appeared meanwhile: left as is", unit, u.Name)
				continue
			}
			return fmt.Errorf("masking %s for %s: %w", unit, u.Name, err)
		}
		_ = unix.Fchownat(unitDirFD, unit, int(u.UID), int(u.GID), unix.AT_SYMLINK_NOFOLLOW)
	}
	// Now too, not only from the next login, when the user's manager runs: keys an unguarded agent
	// holds leave memory now. The open sessions keep pointing ssh at it until they end.
	if userSystemctl(u.Name, "daemon-reload") == nil {
		if err := userSystemctl(u.Name, append([]string{"stop"}, units...)...); err != nil {
			log.Warnf("could not stop %s for %s now: %v", strings.Join(units, ", "), u.Name, err)
		} else {
			log.Warnf("stopped %s for %s: ssh in their open sessions has no agent until they log in again",
				strings.Join(units, ", "), u.Name)
		}
	}
	log.Infof("masked %s for %s", strings.Join(units, ", "), u.Name)
	return nil
}
