package daemonconfig

import (
	"fmt"
	"path/filepath"
	"slices"
	"strings"
)

// LaunchRule is one [launch_rules] line, or a catalog entry's (install.CandidateDir.LaunchRules).
// Words: an argv rule, its words matched in order anywhere in the launch's argv (a flag word compared
// up to '=', see LaunchWordForms). Env instead: a variable whose presence matches. A match marks the
// launch code-suspect (a tripwire, never a boundary); Warn only logs it.
type LaunchRule struct {
	Path  string   `json:"-"`
	Words []string `json:"words,omitzero"`
	Env   string   `json:"env,omitzero"`
	Warn  bool     `json:"warn,omitzero"`
	// Catalog only (no config syntax). RootOnly: a launch by any uid but 0 matches. Profile: a file
	// name the browser creates or opens in the profile it runs on; doing so outside every guarded
	// secret tree marks it for life (guard_trust.bpf.c trust_profile_anchor). Argv0: argv[0]'s
	// basename, under which a multicall binary runs another program (claude's embedded rg). Keyword:
	// a config keyword, any case, in the value of a ShortOpts.Line letter (ssh -o UserKnownHostsFile).
	RootOnly bool       `json:"root_only,omitzero"`
	Short    *ShortOpts `json:"short,omitzero"`
	Profile  string     `json:"profile,omitzero"`
	Argv0    string     `json:"argv0,omitzero"`
	Keyword  string     `json:"keyword,omitzero"`
	// FoldCase: the parser ignores ASCII case in this rule's words (Firefox's flags), so every
	// spelling matches. EitherDash: a flag word written -x also matches --x and the reverse.
	// Per rule: one parser can mix them (Firefox's -MOZ_LOG is case-sensitive).
	FoldCase   bool `json:"fold_case,omitzero"`
	EitherDash bool `json:"either_dash,omitzero"`
	// Dial (catalog only, with Env): the variable names a socket the binary hands secrets to (ssh's
	// SSH_AUTH_SOCK). A value no allowed one matches doesn't mark the launch: the guard judges that
	// process's dial to it as an agent's, which must reach a guarded socket (env_dial.h).
	Dial bool `json:"dial,omitzero"`
	// OwnMounts (catalog only): not a rule but an exemption. The app runs in a container it builds
	// itself, so a mount namespace a user made doesn't mark its launch.
	OwnMounts bool `json:"-"`
}

// ShortOpts (catalog only): getopt letters refused anywhere in an option cluster before one of
// Args, the letters taking the rest of it as their value. With: a Deny letter is refused only in a
// launch whose clusters also hold one of these, in either order. Line: Args letters whose value
// is a config line, judged by the binary's Keyword rules.
type ShortOpts struct {
	Deny string `json:"deny"`
	Args string `json:"args"`
	With string `json:"with,omitzero"`
	Line string `json:"line,omitzero"`
}

// MaxLaunchRuleWords, MaxLaunchWordLen, MaxLaunchRules, MaxAllowEnvLen and MaxArgv0Len bound rules
// to the kernel's (guard_trust.bpf.c ARGV_WORDS, LAUNCH_KEY with its NUL, ARGV_RULES argv rules per
// binary, ARGV_KEY with its NUL, ARGV0_NAME with its NUL).
const (
	MaxLaunchRuleWords = 4
	MaxLaunchWordLen   = 43
	MaxLaunchRules     = 16
	MaxAllowEnvLen     = 63
	MaxArgv0Len        = 15
)

// Same reports whether r and o are the same rule.
func (r *LaunchRule) Same(o *LaunchRule) bool {
	return r.Path == o.Path && r.Env == o.Env && r.Warn == o.Warn && r.Profile == o.Profile &&
		r.Argv0 == o.Argv0 && r.Keyword == o.Keyword && r.FoldCase == o.FoldCase && r.EitherDash == o.EitherDash &&
		r.Dial == o.Dial && r.OwnMounts == o.OwnMounts && slices.Equal(r.Words, o.Words)
}

// applyLaunchRule records `deny_args|warn_args <path> <word>...`, `deny_env|warn_env <path> <NAME>`
// or `allow_env NAME=/path`.
func applyLaunchRule(cfg *Config, line string, lineNo int) error {
	if kw, rest, _ := strings.Cut(line, " "); kw == "allow_env" {
		a, err := ParseAllowEnv(strings.TrimSpace(rest))
		if err != nil {
			return fmt.Errorf("daemon config line %d: %w", lineNo, err)
		}
		if slices.Contains(cfg.AllowEnv, a) {
			return fmt.Errorf("daemon config line %d: duplicate allow_env", lineNo)
		}
		cfg.AllowEnv = append(cfg.AllowEnv, a)
		return nil
	}
	r, err := parseLaunchRule(line)
	if err != nil {
		return fmt.Errorf("daemon config line %d: %w", lineNo, err)
	}
	for i := range cfg.LaunchRules {
		if cfg.LaunchRules[i].Same(&r) {
			return fmt.Errorf("daemon config line %d: duplicate launch rule", lineNo)
		}
	}
	argvRules := 0
	for i := range cfg.LaunchRules {
		if o := &cfg.LaunchRules[i]; o.Path == r.Path && o.Env == "" {
			argvRules++
		}
	}
	if r.Env == "" && argvRules >= MaxLaunchRules {
		return fmt.Errorf("daemon config line %d: more than %d argv rules for %s", lineNo, MaxLaunchRules, r.Path)
	}
	cfg.LaunchRules = append(cfg.LaunchRules, r)
	return nil
}

func parseLaunchRule(line string) (LaunchRule, error) {
	kw, rest, _ := strings.Cut(line, " ")
	var r LaunchRule
	switch kw {
	case "deny_args", "warn_args", "deny_env", "warn_env":
		r.Warn = strings.HasPrefix(kw, "warn_")
	default:
		return r, fmt.Errorf("unknown [launch_rules] directive %q (deny_args, warn_args, deny_env, warn_env, "+
			"allow_env)", kw)
	}
	p, words, err := splitPathAndRest(strings.TrimSpace(rest))
	if err != nil {
		return r, err
	}
	if !filepath.IsAbs(p) {
		return r, fmt.Errorf("launch rule binary %q is not an absolute path", p)
	}
	r.Path = filepath.Clean(p)
	fields := strings.Fields(words)
	if strings.HasSuffix(kw, "_env") {
		if len(fields) != 1 || !envName(fields[0]) {
			return r, fmt.Errorf("%s names one environment variable, got %q", kw, words)
		}
		r.Env = fields[0]
		return r, nil
	}
	if len(fields) == 0 || len(fields) > MaxLaunchRuleWords {
		return r, fmt.Errorf("%s takes 1 to %d words, got %q", kw, MaxLaunchRuleWords, words)
	}
	for _, w := range fields {
		if _, err := LaunchWordForms(w); err != nil {
			return r, err
		}
	}
	r.Words = fields
	return r, nil
}

// LaunchWordForms lists the argv words a rule word matches: itself, or for a flag written
// `--name[rest]` every prefix from --name to --namerest. gpg (like getopt_long) takes any
// unambiguous abbreviation of a long option, so `--export-secret-ke` runs --export-secret-keys.
func LaunchWordForms(w string) ([]string, error) {
	base, rest, abbrev := strings.Cut(w, "[")
	tail, closed := strings.CutSuffix(rest, "]")
	switch {
	case len(base)+len(tail) > MaxLaunchWordLen:
		return nil, fmt.Errorf("launch rule word %q is longer than %d bytes", w, MaxLaunchWordLen)
	case strings.HasPrefix(w, "-") && strings.Contains(w, "="):
		return nil, fmt.Errorf("launch rule flag %q: a flag is compared up to '=', so name it without a value", w)
	case !abbrev:
		return []string{w}, nil
	case !closed || tail == "" || strings.ContainsAny(tail, "[]") || !strings.HasPrefix(base, "-") ||
		strings.TrimLeft(base, "-") == "":
		return nil, fmt.Errorf("launch rule word %q: only a flag abbreviates, written --name[rest]", w)
	}
	out := make([]string, 0, len(tail)+1)
	for i := range len(tail) + 1 {
		out = append(out, base+tail[:i])
	}
	return out, nil
}

// ParseAllowEnv checks an allow_env NAME=/path: one clean absolute path, no ':' (SSL_CERT_DIR reads
// a list), the whole string matched exactly by the kernel.
func ParseAllowEnv(s string) (string, error) {
	name, p, ok := strings.Cut(s, "=")
	switch {
	case !ok || !envName(name):
		return "", fmt.Errorf("allow_env takes NAME=/path, got %q", s)
	case !filepath.IsAbs(p) || filepath.Clean(p) != p || strings.ContainsAny(p, ": \t"):
		return "", fmt.Errorf("allow_env %q: the value must be one clean absolute path", s)
	case len(s) > MaxAllowEnvLen:
		return "", fmt.Errorf("allow_env %q is longer than %d bytes", s, MaxAllowEnvLen)
	}
	return s, nil
}

func envName(s string) bool {
	if s == "" || len(s) > MaxLaunchWordLen || (s[0] >= '0' && s[0] <= '9') {
		return false
	}
	for _, c := range s {
		if c != '_' && (c < 'A' || c > 'Z') && (c < 'a' || c > 'z') && (c < '0' || c > '9') {
			return false
		}
	}
	return true
}
