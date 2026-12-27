package install

import (
	"fmt"
	"os"
	"sort"
	"strings"

	log "github.com/sirupsen/logrus"

	"github.com/Virgula0/app-listener/internal/daemonconfig"
	inst "github.com/Virgula0/app-listener/internal/install"
	"github.com/Virgula0/app-listener/internal/wizard"
)

// bunUser is one user who opted into the Bun $TMPDIR redirect, with the launcher command names to
// wrap (union of every configured Bun catalog app's launchers).
type bunUser struct {
	User      inst.User
	Launchers []string
}

// gatherPerUserSetup runs the interactive per-user prompts before encryption: the ssh-agent setup
// (with its ~/.ssh/config edit, which must land in the tree that gets migrated) and the Bun $TMPDIR
// redirect.
func gatherPerUserSetup(cfg *daemonconfig.Config) ([]inst.User, []bunUser, error) {
	sshUsers, err := askSSHAgentUsers(cfg)
	if err != nil {
		return nil, nil, err
	}
	if keysErr := addKeysToAgent(sshUsers); keysErr != nil {
		return nil, nil, keysErr
	}
	users, err := inst.ListUsers()
	if err != nil {
		return nil, nil, err
	}
	bunUsers, err := askBunTmpdirUsers(cfg, cfg, users)
	if err != nil {
		return nil, nil, err
	}
	return sshUsers, bunUsers, nil
}

// askBunTmpdirUsers returns the users to set the Bun launcher redirect up or update for: those with
// a Bun catalog app in added whose redirect isn't current, after one question each. Each wraps every
// Bun app cfg configures or u's home holds, so a rewrite never drops another app's wrapper. The
// redirect points the app's $TMPDIR at a private guarded dir so its per-launch native library
// (.bun-<uid>-<hash>.so) loads under trust instead of being denied on world-writable /tmp.
func askBunTmpdirUsers(cfg, added *daemonconfig.Config, users []inst.User) ([]bunUser, error) {
	var accepted []bunUser
	for i := range users {
		u := users[i]
		if len(bunLaunchersFor(added, u)) == 0 {
			continue
		}
		launchers := bunLaunchersOffered(cfg, u)
		if bunRedirectCurrent(u, launchers) {
			log.Infof("Bun $TMPDIR redirect for %s already set up — keeping it", u.Name)
			continue
		}
		set, ferr := wizard.Confirm(bunQuestion(u, launchers))
		if ferr != nil {
			return nil, ferr
		}
		if !set {
			log.Infof("skipping the Bun $TMPDIR redirect for %s — %s keeps extracting to /tmp and its native library load stays denied",
				u.Name, strings.Join(launchers, ", "))
			continue
		}
		accepted = append(accepted, bunUser{User: u, Launchers: launchers})
	}
	return accepted, nil
}

func bunQuestion(u inst.User, launchers []string) wizard.Question {
	list := strings.Join(launchers, ", ")
	if bunRedirectInstalled(u) {
		return wizard.Question{
			Title: fmt.Sprintf("Update the Bun $TMPDIR redirect for user %s?", u.Name),
			Description: fmt.Sprintf("The redirect to %s is set up, but its shell wrapper doesn't cover\n"+
				"every Bun app: this rewrites the app-listener block in the user's startup files\n"+
				"(.zshrc / .bashrc / fish conf.d) to wrap %s. A Bun app left out keeps extracting\n"+
				"to /tmp, where the trust guard denies its native library load.", inst.BunTmpDir(u.Home), list),
			Affirmative: "Update it",
			Negative:    skipLabel,
			Default:     true,
		}
	}
	return wizard.Question{
		Title: fmt.Sprintf("Redirect Bun app extraction for user %s?", u.Name),
		Description: fmt.Sprintf(
			"%s bundles a native library Bun extracts to $TMPDIR each launch and loads;\n"+
				"on world-writable /tmp the trust guard denies that load. This will:\n"+
				"  - create %s (0700, owned by that user)\n"+
				"  - add a shell-function wrapper for %s to the user's startup file\n"+
				"    (.zshrc / .bashrc / fish conf.d) running them with $TMPDIR there\n"+
				"The daemon reserves .bun-* below that dir for the app, so it loads its own\n"+
				"extraction while nothing else can plant or load one. Interactive shells only —\n"+
				"a Bun app launched from a desktop menu still uses /tmp.",
			list, inst.BunTmpDir(u.Home), list),
		Affirmative: "Set it up",
		Negative:    skipLabel,
		Default:     true,
	}
}

// bunRedirectInstalled reports whether u has the Bun tmp dir and a launcher block (any launchers).
func bunRedirectInstalled(u inst.User) bool {
	_, err := os.Stat(inst.BunTmpDir(u.Home))
	return err == nil && inst.HasBunLauncherEnv(u)
}

// bunRedirectCurrent reports whether u's redirect exists and wraps exactly launchers.
func bunRedirectCurrent(u inst.User, launchers []string) bool {
	_, err := os.Stat(inst.BunTmpDir(u.Home))
	return err == nil && inst.BunLauncherEnvCurrent(u, launchers)
}

// bunLaunchersFor returns the launcher command names of every Bun catalog app configured for u.
func bunLaunchersFor(cfg *daemonconfig.Config, u inst.User) []string {
	return bunLaunchers(func(e *inst.CandidateDir) bool { return bunEntryConfigured(cfg, e, u) })
}

// bunLaunchers returns the sorted launcher command names of every Bun catalog app want accepts.
func bunLaunchers(want func(*inst.CandidateDir) bool) []string {
	seen := map[string]bool{}
	var out []string
	entries := inst.Current().Entries()
	for i := range entries {
		e := &entries[i]
		if !e.IsBun() || !want(e) {
			continue
		}
		for _, l := range e.BunLaunchers {
			if !seen[l] {
				seen[l] = true
				out = append(out, l)
			}
		}
	}
	sort.Strings(out)
	return out
}

// bunEntryConfigured reports whether any of cfg's resources is one of e's guarded locations for u.
func bunEntryConfigured(cfg *daemonconfig.Config, e *inst.CandidateDir, u inst.User) bool {
	for i := range cfg.Resources {
		if e.OwnsPath(u.Name, u.Home, cfg.Resources[i].Path) {
			return true
		}
	}
	return false
}

// setupBunTmpdir creates each opted-in user's private Bun tmp dir and installs the launcher
// wrappers. Run before the daemon (re)starts so the reserved dir exists when it builds its
// reservations (a missing dir reserves nothing).
func setupBunTmpdir(users []bunUser) error {
	for _, bu := range users {
		dir, err := inst.EnsureBunTmpDir(bu.User)
		if err != nil {
			return fmt.Errorf("creating the Bun tmp dir for %s: %w", bu.User.Name, err)
		}
		changed, err := inst.EnsureBunLauncherEnv(bu.User, bu.Launchers)
		if err != nil {
			return fmt.Errorf("wrapping Bun launchers for %s: %w", bu.User.Name, err)
		}
		log.Infof("Bun $TMPDIR redirect for %s: %s; wrapped %s in %v",
			bu.User.Name, dir, strings.Join(bu.Launchers, ", "), changed)
	}
	return nil
}
