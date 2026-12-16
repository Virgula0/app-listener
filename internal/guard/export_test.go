package guard

import "github.com/Virgula0/app-listener/internal/daemonconfig"

const ArgvRootOnly = argvRootOnly

// EncodeLaunchRules encodes rules as a whitelisted binary gets them (caEnvRules, BuiltinAllowedEnv),
// returning the argv word entries by word.
func EncodeLaunchRules(rules []daemonconfig.LaunchRule) (map[string]uint64, GuardTrustArgvSet, error) {
	canon, allowed, _ := canonLaunchRules(append(rules, caEnvRules...), BuiltinAllowedEnv())
	entries, set, err := encodeLaunchSet(canon, allowed)
	words := map[string]uint64{}
	for e, v := range entries {
		if e.kind == argvWord {
			words[e.name] = v
		}
	}
	return words, set, err
}

func ShortRefused(set GuardTrustArgvSet, argv ...string) bool { return shortHit(set, argv...) }

// KeywordRefused reports whether argv's short_line values hold a keyword rules deny.
func KeywordRefused(rules []daemonconfig.LaunchRule, argv ...string) bool {
	canon, allowed, _ := canonLaunchRules(append(rules, caEnvRules...), BuiltinAllowedEnv())
	entries, set, err := encodeLaunchSet(canon, allowed)
	return err == nil && lineHit(entries, set, argv...)
}
