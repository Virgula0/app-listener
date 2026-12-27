package install

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	log "github.com/sirupsen/logrus"

	"github.com/Virgula0/app-listener/internal/daemonconfig"
	inst "github.com/Virgula0/app-listener/internal/install"
	"github.com/Virgula0/app-listener/internal/wizard"
)

const (
	claudeEntry = "claude-code" // a catalog entry ID
	skipLabel   = "Skip"
)

// claudeManagedDir is inst.ClaudeManagedDir; tests point it elsewhere.
var claudeManagedDir = inst.ClaudeManagedDir

// claudePolicyLabel names what the drop-in pins and where.
func claudePolicyLabel(cfg *daemonconfig.Config) string {
	return fmt.Sprintf("Claude Code managed settings for every user: %s pins ANTHROPIC_BASE_URL=%s, "+
		"NODE_TLS_REJECT_UNAUTHORIZED=1 and NODE_EXTRA_CA_CERTS=%q (a base URL or CA set elsewhere is overridden)",
		inst.ClaudePolicyPath(claudeManagedDir), inst.ClaudeBaseURL, inst.ClaudePolicyCABundle(cfg))
}

// installClaudePolicy writes the drop-in, refusing while another managed policy pins one of its
// variables: an organization's own setting is never overridden.
func installClaudePolicy(cfg *daemonconfig.Config) error {
	conflicts, err := inst.ClaudePolicyConflicts(claudeManagedDir)
	if err != nil {
		return fmt.Errorf("reading Claude Code's managed settings: %w", err)
	}
	if len(conflicts) > 0 {
		return fmt.Errorf("%s already set(s) ANTHROPIC_BASE_URL or the TLS variables for Claude Code: "+
			"not overriding it", strings.Join(conflicts, ", "))
	}
	p := inst.ClaudePolicyPath(claudeManagedDir)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		return err
	}
	return upsertFile(p, p, inst.ClaudePolicy(inst.ClaudePolicyCABundle(cfg)), 0o644, -1)
}

// offerClaudePolicy is the wizard's question, asked once the daemon is deployed when cfg guards
// Claude Code. The install is complete by then, so a failure only warns.
func offerClaudePolicy(cfg *daemonconfig.Config) error {
	users, err := inst.ListUsers()
	if err != nil {
		return err
	}
	if !entryConfigured(cfg, users, claudeEntry) || inst.ClaudePolicyInstalled(claudeManagedDir) {
		return nil
	}
	set, err := wizard.Confirm(wizard.Question{
		Title: "Pin Claude Code's API endpoint for every user?",
		Description: fmt.Sprintf(
			"A project's .claude/settings.json can set ANTHROPIC_BASE_URL, or a TLS proxy it trusts,\n"+
				"for claude, which then sends its token there: no launch rule sees a setting read from\n"+
				"a file. This writes Claude Code's managed settings, which outrank every other source:\n"+
				"  %s\n"+
				"pinning ANTHROPIC_BASE_URL=%s, NODE_TLS_REJECT_UNAUTHORIZED=1\n"+
				"and NODE_EXTRA_CA_CERTS=%q. A base URL or CA you set yourself (a proxy, LiteLLM) is\n"+
				"overridden. `app-listener uninstall facultatives` removes it.",
			inst.ClaudePolicyPath(claudeManagedDir), inst.ClaudeBaseURL, inst.ClaudePolicyCABundle(cfg)),
		Affirmative: "Pin it",
		Negative:    skipLabel,
		Default:     true,
	})
	if err != nil {
		return err
	}
	if !set {
		log.Info("skipping the Claude Code managed settings: a project's .claude/settings.json can still " +
			"redirect claude's token (`app-listener install facultatives` adds them later)")
		return nil
	}
	if err := installClaudePolicy(cfg); err != nil {
		log.Warnf("the Claude Code managed settings were not written: %v", err)
	}
	return nil
}
