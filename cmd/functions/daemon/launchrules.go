package daemon

import (
	"fmt"
	"path/filepath"
	"slices"
	"strings"

	log "github.com/sirupsen/logrus"

	"github.com/Virgula0/app-listener/internal/daemonconfig"
	"github.com/Virgula0/app-listener/internal/guard"
	ebpf "github.com/Virgula0/app-listener/internal/infrastructure"
	"github.com/Virgula0/app-listener/internal/install"
	"github.com/Virgula0/app-listener/internal/logging"
)

// launchRulesByPath maps each whitelisted binary's resolved path to its launch rules: the catalog's
// for every config line's and its target's basenames, and the [launch_rules] naming any of them.
func launchRulesByPath(cfg *daemonconfig.Config) map[string][]daemonconfig.LaunchRule {
	out := make(map[string][]daemonconfig.LaunchRule)
	used := make([]bool, len(cfg.LaunchRules))
	seen := make(map[[2]string]bool)
	for i := range cfg.Resources {
		for _, list := range [][]daemonconfig.BinaryRule{cfg.Resources[i].Binaries, cfg.Resources[i].PendingBinaries} {
			for _, b := range list {
				if spelling := [2]string{b.Path, b.Link}; !seen[spelling] && !b.LibBinary {
					seen[spelling] = true
					out[b.Path] = append(out[b.Path], binaryLaunchRules(cfg, b, used)...)
				}
			}
		}
	}
	for i := range cfg.LaunchRules {
		if !used[i] {
			log.Warnf("daemon: [launch_rules] %s is not a whitelisted binary: its rule does nothing",
				logging.SanitizeText(cfg.LaunchRules[i].Path))
		}
	}
	for p, rules := range out {
		if len(rules) == 0 {
			delete(out, p)
		}
	}
	return out
}

// refuseUnfitLaunchRules refuses cfg when a binary's merged rules don't fit the kernel's slots: the
// trust guard would otherwise run that binary with none of them.
func refuseUnfitLaunchRules(cfg *daemonconfig.Config) error {
	for p, rules := range launchRulesByPath(cfg) {
		if err := guard.CheckLaunchRules(rules); err != nil {
			return fmt.Errorf("launch rules of %s (the catalog's plus [launch_rules]): %w", p, err)
		}
	}
	return nil
}

// binaryLaunchRules lists b's rules, marking in used the [launch_rules] lines it takes.
func binaryLaunchRules(cfg *daemonconfig.Config, b daemonconfig.BinaryRule, used []bool) []daemonconfig.LaunchRule {
	rules := install.CatalogLaunchRules(filepath.Base(b.Path))
	if b.Link != "" && filepath.Base(b.Link) != filepath.Base(b.Path) {
		rules = append(rules, install.CatalogLaunchRules(filepath.Base(b.Link))...)
	}
	for i := range cfg.LaunchRules {
		if r := &cfg.LaunchRules[i]; r.Path == b.Path || (b.Link != "" && r.Path == b.Link) {
			rules = append(rules, *r)
			used[i] = true
		}
	}
	return rules
}

// allowedEnv returns the built-in and allow_env NAME=/path strings whose path only root decides
// (ebpf.RootPlacedName): a value a user can fill would let a caller pick the CA bundle again. Also
// SSH_AUTH_SOCK naming no agent or a guarded section's agent socket (agentSocketEnv).
func allowedEnv(cfg *daemonconfig.Config) []string {
	// Firefox clears XUL_APP_FILE (sets it empty) for every non-tab child; empty, it loads no app.
	out := append(agentSocketEnv(cfg), "XUL_APP_FILE=")
	for _, a := range guard.BuiltinAllowedEnv() {
		if _, p, _ := strings.Cut(a, "="); ebpf.RootPlacedName(p) == nil {
			out = append(out, a)
		}
	}
	for _, a := range cfg.AllowEnv {
		_, p, _ := strings.Cut(a, "=")
		if err := ebpf.RootPlacedName(p); err != nil {
			log.Warnf("daemon: [launch_rules] allow_env %s refused, launches setting it stay marked: %v",
				logging.SanitizeText(a), logging.SanitizeText(err.Error()))
			continue
		}
		out = append(out, a)
	}
	return out
}

// agentSocketEnv returns SSH_AUTH_SOCK= (no agent) and SSH_AUTH_SOCK=<socket> for each agent
// socket in a guarded section (install.AgentSocketsIn): ssh hands a key it loads to that agent
// (AddKeysToAgent), and only an agent may serve those sections' sockets (guard.WithAgentSockets).
func agentSocketEnv(cfg *daemonconfig.Config) []string {
	out := []string{sshAuthSock + "="}
	for _, root := range sectionRoots(cfg) {
		for _, sock := range install.AgentSocketsIn(root) {
			a := sshAuthSock + "=" + sock
			if len(a) > daemonconfig.MaxAllowEnvLen {
				log.Warnf("daemon: agent socket %s: too long for a launch rule; ssh naming it in "+
					"SSH_AUTH_SOCK is refused its keys", logging.SanitizeText(sock))
				continue
			}
			out = append(out, a)
		}
	}
	return out
}

const sshAuthSock = "SSH_AUTH_SOCK"

// sectionRoots lists every resource root, and the runtime ones not made yet (their user logged out).
func sectionRoots(cfg *daemonconfig.Config) []string {
	roots := slices.Clone(cfg.RuntimePaths)
	for i := range cfg.Resources {
		if !slices.Contains(roots, cfg.Resources[i].Path) {
			roots = append(roots, cfg.Resources[i].Path)
		}
	}
	return roots
}
