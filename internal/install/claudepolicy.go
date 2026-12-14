package install

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/Virgula0/app-listener/internal/daemonconfig"
	"github.com/Virgula0/app-listener/internal/guard"
)

// ClaudeManagedDir is Claude Code's root-owned policy folder. Its managed settings outrank the
// environment, --settings and a project's .claude/settings.json, whose env block could otherwise
// point claude's token at a server its caller chose (ANTHROPIC_BASE_URL) or at the caller's TLS
// proxy (NODE_TLS_REJECT_UNAUTHORIZED, NODE_EXTRA_CA_CERTS): no launch rule sees an env block read
// from a file after exec. A drop-in also outranks the main managed-settings.json.
const ClaudeManagedDir = "/etc/claude-code"

const claudePolicyName = "app-listener.json"

// ClaudeBaseURL is the Anthropic API the drop-in pins.
const ClaudeBaseURL = "https://api.anthropic.com"

const (
	envBaseURL   = "ANTHROPIC_BASE_URL"
	envExtraCA   = "NODE_EXTRA_CA_CERTS"
	envTLSReject = "NODE_TLS_REJECT_UNAUTHORIZED"
)

// claudePinnedEnv are the variables the drop-in pins.
var claudePinnedEnv = []string{envBaseURL, envExtraCA, envTLSReject}

// ClaudePolicyPath is the managed-settings drop-in the Claude Code facultative writes under root.
func ClaudePolicyPath(root string) string {
	return filepath.Join(root, "managed-settings.d", claudePolicyName)
}

type claudeSettings struct {
	Env map[string]string `json:"env"`
}

// ClaudePolicy returns the drop-in pinning caBundle (a root-placed NODE_EXTRA_CA_CERTS, or "").
func ClaudePolicy(caBundle string) []byte {
	b, _ := json.MarshalIndent(claudeSettings{Env: map[string]string{
		envBaseURL:   ClaudeBaseURL,
		envExtraCA:   caBundle,
		envTLSReject: "1",
	}}, "", "  ")
	return append(b, '\n')
}

// IsClaudePolicy reports whether data is a drop-in ClaudePolicy wrote, for any bundle.
func IsClaudePolicy(data []byte) bool {
	var s claudeSettings
	if json.Unmarshal(data, &s) != nil {
		return false
	}
	return bytes.Equal(data, ClaudePolicy(s.Env[envExtraCA]))
}

// ClaudePolicyCABundle is the NODE_EXTRA_CA_CERTS the drop-in pins: cfg's allow_env value for it,
// else the first system bundle present (both root-placed), else "": a corporate CA keeps working.
func ClaudePolicyCABundle(cfg *daemonconfig.Config) string {
	const name = envExtraCA + "="
	for _, a := range cfg.AllowEnv {
		if v, ok := strings.CutPrefix(a, name); ok {
			return v
		}
	}
	for _, a := range guard.BuiltinAllowedEnv() {
		if v, ok := strings.CutPrefix(a, name); ok {
			if st, err := os.Stat(v); err == nil && st.Mode().IsRegular() {
				return v
			}
		}
	}
	return ""
}

// ClaudePolicyConflicts returns the other managed-settings files under root (the main one, the
// other drop-ins) whose env sets a variable the drop-in pins: an organization's own policy, which
// the drop-in must not override.
func ClaudePolicyConflicts(root string) ([]string, error) {
	drops, err := filepath.Glob(filepath.Join(root, "managed-settings.d", "*.json"))
	if err != nil {
		return nil, err
	}
	files := append([]string{filepath.Join(root, "managed-settings.json")}, drops...)
	var out []string
	for _, f := range files {
		if f == ClaudePolicyPath(root) {
			continue
		}
		data, err := os.ReadFile(f)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		var s claudeSettings
		if err := json.Unmarshal(data, &s); err != nil {
			return nil, fmt.Errorf("%s: %w", f, err)
		}
		if slices.ContainsFunc(claudePinnedEnv, func(k string) bool { _, ok := s.Env[k]; return ok }) {
			out = append(out, f)
		}
	}
	return out, nil
}

// RemoveClaudePolicy deletes the drop-in under root while it still holds what ClaudePolicy wrote,
// then the folders it leaves empty. kept: the file was edited since, so it stays.
func RemoveClaudePolicy(root string) (removed, kept bool, err error) {
	p := ClaudePolicyPath(root)
	data, err := os.ReadFile(p)
	if errors.Is(err, fs.ErrNotExist) {
		return false, false, nil
	}
	if err != nil {
		return false, false, err
	}
	if !IsClaudePolicy(data) {
		return false, true, nil
	}
	if err := os.Remove(p); err != nil {
		return false, false, err
	}
	for _, d := range []string{filepath.Dir(p), root} {
		_ = os.Remove(d) // only while empty
	}
	return true, false, nil
}

// ClaudePolicyInstalled reports whether root holds the drop-in as ClaudePolicy wrote it.
func ClaudePolicyInstalled(root string) bool {
	data, err := os.ReadFile(ClaudePolicyPath(root))
	return err == nil && IsClaudePolicy(data)
}
