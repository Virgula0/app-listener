package guard

import (
	"slices"
	"strings"
	"testing"

	"github.com/Virgula0/app-listener/internal/daemonconfig"
)

func TestEncodeLaunchSet(t *testing.T) {
	rules, allowed, _ := canonLaunchRules([]daemonconfig.LaunchRule{
		deny("auth", "token"), deny("auth", "status", "-t"),
		{Words: []string{"auth", "git-credential"}, Warn: true},
		{Env: "SSL_CERT_FILE", Warn: true}, {Env: "SSL_CERT_FILE"}, {Env: "HTTPS_PROXY", Warn: true},
	}, []string{"SSL_CERT_FILE=/etc/b.pem", "SSL_CERT_DIR=/etc/c", "SSL_CERT_FILE=/etc/a.pem", "SSL_CERT_FILE=/etc/a.pem"})
	if !slices.Equal(allowed, []string{"SSL_CERT_FILE=/etc/a.pem", "SSL_CERT_FILE=/etc/b.pem"}) {
		t.Fatalf("allowed = %v: only the variables a rule names, sorted, once", allowed)
	}
	words, set, err := encodeLaunchSet(rules, allowed)
	if err != nil {
		t.Fatal(err)
	}
	// Canonical order: argv rules first (empty Env), denies before warns, then by words.
	if rules[0].Words[1] != "status" || rules[1].Words[1] != "token" || rules[2].Words[1] != "git-credential" {
		t.Fatalf("canonical order = %+v", rules)
	}
	want := map[argvEntry]uint64{
		{argvWord, "auth"}:                      1<<0 | 1<<4 | 1<<8,
		{argvWord, "status"}:                    1 << 1,
		{argvWord, "-t"}:                        1 << 2,
		{argvWord, "token"}:                     1 << 5,
		{argvWord, "git-credential"}:            1 << 9,
		{argvEnv, "SSL_CERT_FILE"}:              argvDeny, // a deny beats a warn naming the same variable
		{argvEnv, "HTTPS_PROXY"}:                argvWarn,
		{argvEnvOK, "SSL_CERT_FILE=/etc/a.pem"}: 1,
		{argvEnvOK, "SSL_CERT_FILE=/etc/b.pem"}: 1,
	}
	if len(words) != len(want) {
		t.Fatalf("words = %v", words)
	}
	for e, v := range want {
		if words[e] != v {
			t.Errorf("%v = %#x, want %#x", e, words[e], v)
		}
	}
	if set.Lens != 3|2<<4|2<<8 || set.Warn != 1<<2 {
		t.Errorf("set = lens %#x warn %#x", set.Lens, set.Warn)
	}
}

func TestEncodeEnvRuleDialPrecedence(t *testing.T) {
	dial := daemonconfig.LaunchRule{Env: "SSH_AUTH_SOCK", Dial: true}
	for _, tc := range []struct {
		rules []daemonconfig.LaunchRule
		want  uint64
	}{
		{[]daemonconfig.LaunchRule{dial}, argvDial},
		{[]daemonconfig.LaunchRule{dial, {Env: "SSH_AUTH_SOCK", Warn: true}}, argvDial},
		// A [launch_rules] deny_env on the same variable keeps marking.
		{[]daemonconfig.LaunchRule{dial, {Env: "SSH_AUTH_SOCK"}}, argvDeny},
	} {
		rules, allowed, _ := canonLaunchRules(tc.rules, nil)
		words, _, err := encodeLaunchSet(rules, allowed)
		if err != nil {
			t.Fatal(err)
		}
		if got := words[argvEntry{argvEnv, "SSH_AUTH_SOCK"}]; got != tc.want {
			t.Errorf("%+v: %d, want %d", tc.rules, got, tc.want)
		}
	}
}

func TestEncodeLaunchSet_RefusesTooMany(t *testing.T) {
	var rules []daemonconfig.LaunchRule
	for i := range argvRules + 1 {
		rules = append(rules, deny(string(rune('a'+i))))
	}
	if _, _, err := encodeLaunchSet(rules, nil); err == nil {
		t.Fatal("more than argvRules argv rules must be refused")
	}
	if _, _, err := encodeLaunchSet([]daemonconfig.LaunchRule{deny("a", "b", "c", "d", "e")}, nil); err == nil {
		t.Fatal("a rule longer than argvWords must be refused")
	}
}

func TestCanonLaunchRulesKeyCoversAllowed(t *testing.T) {
	_, _, a := canonLaunchRules(caEnvRules, []string{"SSL_CERT_FILE=/etc/a.pem"})
	_, _, b := canonLaunchRules(caEnvRules, []string{"SSL_CERT_FILE=/etc/b.pem"})
	_, _, c := canonLaunchRules(caEnvRules, []string{"SSL_CERT_FILE=/etc/a.pem", "OTHER=/x"})
	if a == b || a != c {
		t.Fatalf("a set's key must name the allowed values of its variables, only those: %q %q %q", a, b, c)
	}
}

func deny(words ...string) daemonconfig.LaunchRule { return daemonconfig.LaunchRule{Words: words} }

func TestBuiltinAllowedEnvFits(t *testing.T) {
	var k GuardTrustArgvKey
	for _, a := range BuiltinAllowedEnv() {
		if _, err := daemonconfig.ParseAllowEnv(a); err != nil || len(a) >= len(k.Name) {
			t.Errorf("built-in %q: %v (len %d)", a, err, len(a))
		}
		if name, _, _ := strings.Cut(a, "="); !slices.ContainsFunc(caEnvRules,
			func(r daemonconfig.LaunchRule) bool { return r.Env == name }) {
			t.Errorf("built-in %q allows a variable no CA rule names", a)
		}
	}
}

func TestEncodeLaunchSetSpellsOutAbbreviations(t *testing.T) {
	words, set, err := encodeLaunchSet([]daemonconfig.LaunchRule{deny("--sto[re]"), deny("x", "--ab[c]")}, nil)
	if err != nil {
		t.Fatal(err)
	}
	want := map[argvEntry]uint64{
		{argvWord, "--sto"}: 1, {argvWord, "--stor"}: 1, {argvWord, "--store"}: 1,
		{argvWord, "x"}: 1 << 4, {argvWord, "--ab"}: 1 << 5, {argvWord, "--abc"}: 1 << 5,
	}
	if len(words) != len(want) || set.Lens != 1|2<<4 {
		t.Fatalf("words = %v, lens %#x", words, set.Lens)
	}
	for e, v := range want {
		if words[e] != v {
			t.Errorf("%v = %#x, want %#x", e, words[e], v)
		}
	}
	if _, _, err := encodeLaunchSet([]daemonconfig.LaunchRule{deny("sto[re]")}, nil); err == nil {
		t.Fatal("a non-flag abbreviation must be refused")
	}
}

// Node and Bun trust NODE_EXTRA_CA_CERTS and skip verification with NODE_TLS_REJECT_UNAUTHORIZED=0.
func TestCAEnvRulesCoverNode(t *testing.T) {
	for _, env := range []string{"SSL_CERT_FILE", "SSL_CERT_DIR", "NODE_EXTRA_CA_CERTS", "NODE_TLS_REJECT_UNAUTHORIZED"} {
		if !slices.ContainsFunc(caEnvRules, func(r daemonconfig.LaunchRule) bool { return r.Env == env && !r.Warn }) {
			t.Errorf("no CA env deny rule for %s", env)
		}
	}
}

// shortHit mirrors guard_trust.bpf.c argv_short over set's masks, judging argv's words in order.
func shortHit(set GuardTrustArgvSet, argv ...string) bool {
	var seen uint64
	for _, word := range argv {
		if set.ShortDeny == 0 || len(word) < 2 || word[0] != '-' || word[1] == '-' {
			continue
		}
		for j := 1; j < len(word) && j < 32; j++ {
			m, err := shortMask(word[j : j+1])
			if err != nil {
				break
			}
			seen |= m & (set.ShortDeny | set.ShortWith)
			if seen&set.ShortDeny != 0 && (set.ShortWith == 0 || seen&set.ShortWith != 0) {
				return true
			}
			if set.ShortArg&m != 0 {
				break
			}
			if j == 31 {
				return true
			}
		}
	}
	return false
}

func TestEncodeLaunchSetOwnMounts(t *testing.T) {
	own := daemonconfig.LaunchRule{OwnMounts: true}
	plain, _, plainKey := canonLaunchRules(caEnvRules, nil)
	exempt, _, exemptKey := canonLaunchRules(append([]daemonconfig.LaunchRule{own}, caEnvRules...), nil)
	if plainKey == exemptKey {
		t.Fatal("an exempt binary shares the others' set")
	}
	for _, c := range []struct {
		rules []daemonconfig.LaunchRule
		want  uint64
	}{{plain, 0}, {exempt, argvOwnMounts}} {
		words, set, err := encodeLaunchSet(c.rules, nil)
		if err != nil {
			t.Fatal(err)
		}
		if set.Flags != c.want || set.Lens != 0 || len(words) != len(caEnvRules) {
			t.Errorf("flags %d, lens %d, %d words: want flags %d and the CA rules only", set.Flags, set.Lens, len(words), c.want)
		}
	}
	if own.Same(&daemonconfig.LaunchRule{}) {
		t.Error("Same ignores OwnMounts")
	}
}

func TestShortMaskRefusesNonLetters(t *testing.T) {
	if _, err := shortMask("F-"); err == nil {
		t.Fatal("a '-' got a bit")
	}
	if m, _ := shortMask("Aa0"); m != 1|1<<26|1<<52 {
		t.Fatalf("mask %#x", m)
	}
}

// Anchors are set flags and names, not argv rules: a binary with every argv rule slot used keeps them.
func TestEncodeLaunchSetProfileAnchors(t *testing.T) {
	rules := []daemonconfig.LaunchRule{{Profile: "SingletonLock"}, {Profile: "Local State"}}
	for i := range argvRules {
		rules = append(rules, deny(string(rune('a'+i))))
	}
	canon, allowed, key := canonLaunchRules(rules, nil)
	words, set, err := encodeLaunchSet(canon, allowed)
	if err != nil {
		t.Fatal(err)
	}
	if set.Flags&argvAnchored == 0 || words[argvEntry{argvProfile, "SingletonLock"}] != 1 ||
		words[argvEntry{argvProfile, "Local State"}] != 1 {
		t.Fatalf("anchors not encoded: flags %#x words %v", set.Flags, words)
	}
	if _, _, plain := canonLaunchRules(rules[2:], nil); plain == key {
		t.Fatal("a set's key must name its anchors")
	}
	if _, set, _ := encodeLaunchSet(rules[2:], nil); set.Flags&argvAnchored != 0 {
		t.Fatal("a set without anchors must not be flagged")
	}
}

// wordMask mirrors guard_trust.bpf.c argv_word's lookups for one argv word.
func wordMask(words map[argvEntry]uint64, set GuardTrustArgvSet, w string) uint64 {
	if strings.HasPrefix(w, "-") {
		w, _, _ = strings.Cut(w, "=")
	}
	m := words[argvEntry{argvWord, w}]
	if set.Flags&argvFolded != 0 {
		m |= words[argvEntry{argvWordFold, asciiLower(w)}]
	}
	return m
}

// One binary may mix a parser that ignores case (Firefox's flags) with one that doesn't (its
// -MOZ_LOG): each rule says how its words compare, and either dash count where it says so.
func TestEncodeLaunchSetFoldsPerRule(t *testing.T) {
	words, set, err := encodeLaunchSet([]daemonconfig.LaunchRule{
		{Words: []string{"-headless"}, FoldCase: true, EitherDash: true},
		{Words: []string{"-MOZ_LOG"}, EitherDash: true},
		deny("--exact"),
		{Words: []string{"--ab[c]"}, FoldCase: true},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if set.Flags&argvFolded == 0 {
		t.Fatal("a set with a folded rule must be flagged for the folded lookup")
	}
	for w, want := range map[string]uint64{
		"-headless": 1, "--headless": 1, "-HEADLESS": 1, "--HeadLess": 1, "-headless=1": 1, "---headless": 0,
		"-MOZ_LOG": 1 << 4, "--MOZ_LOG=x": 1 << 4, "-moz_log": 0, "--Moz_Log": 0,
		"--exact": 1 << 8, "-exact": 0, "--EXACT": 0,
		"--AB": 1 << 12, "--aBc": 1 << 12, "-ab": 0,
	} {
		if got := wordMask(words, set, w); got != want {
			t.Errorf("%q matches %#x, want %#x", w, got, want)
		}
	}
	for e := range words {
		if e.kind == argvWordFold && e.name != asciiLower(e.name) {
			t.Errorf("folded key %q is not lowercase: the kernel looks it up lowercased", e.name)
		}
	}
	_, plain, _ := encodeLaunchSet([]daemonconfig.LaunchRule{deny("-headless")}, nil)
	if plain.Flags&argvFolded != 0 {
		t.Error("a set without folded rules must not pay for the folded lookup")
	}
	a := []daemonconfig.LaunchRule{{Words: []string{"-x"}, FoldCase: true}}
	b := []daemonconfig.LaunchRule{{Words: []string{"-x"}}}
	if _, _, ka := canonLaunchRules(a, nil); func() bool { _, _, kb := canonLaunchRules(b, nil); return ka == kb }() {
		t.Error("a folded and an exact rule must not share a set")
	}
}

// argv[0] rules take no argv rule slot, flag their set (the kernel skips the lookup otherwise) and
// name it in its key. A name the kernel's basename bound or a '/' would keep from matching is refused.
func TestEncodeLaunchSetArgv0(t *testing.T) {
	rules := []daemonconfig.LaunchRule{{Argv0: "rg"}, {Argv0: "ugrep"}}
	for i := range argvRules {
		rules = append(rules, deny(string(rune('a'+i))))
	}
	canon, allowed, key := canonLaunchRules(rules, nil)
	words, set, err := encodeLaunchSet(canon, allowed)
	if err != nil {
		t.Fatal(err)
	}
	if set.Flags&argvHasArgv0 == 0 || words[argvEntry{argvArgv0, "rg"}] != argvDeny ||
		words[argvEntry{argvArgv0, "ugrep"}] != argvDeny {
		t.Fatalf("argv[0] names not encoded: flags %#x words %v", set.Flags, words)
	}
	if _, _, plain := canonLaunchRules(rules[2:], nil); plain == key {
		t.Fatal("a set's key must name its argv[0] rules")
	}
	if _, set, _ := encodeLaunchSet(rules[2:], nil); set.Flags&argvHasArgv0 != 0 {
		t.Fatal("a set without argv[0] rules must not be flagged")
	}
	for _, bad := range []string{"/tmp/rg", "rg/", strings.Repeat("x", daemonconfig.MaxArgv0Len+1)} {
		if _, _, err := encodeLaunchSet([]daemonconfig.LaunchRule{{Argv0: bad}}, nil); err == nil {
			t.Errorf("argv[0] rule %q must be refused", bad)
		}
	}
}

// launchBuf: guard_trust.bpf.c LAUNCH_BUF, a read's bytes with its NUL.
const launchBuf = 256

// kwClass mirrors guard_trust.bpf.c kw_class: 0 NUL, 1 a separator, 2 '"', else the byte lowercased.
func kwClass(c byte) byte {
	switch {
	case c == 0:
		return 0
	case c <= 2 || c == ' ' || c == '=' || (c >= '\t' && c <= '\r'):
		return 1
	case c == '"':
		return 2
	case c >= 'A' && c <= 'Z':
		return c + 'a' - 'A'
	}
	return c
}

// lineHit models argv_short's hand-off of a short_line letter's value (the rest of the cluster, or
// the next word) to keyword_step, which judges that line's keyword.
func lineHit(words map[argvEntry]uint64, set GuardTrustArgvSet, argv ...string) bool {
	next := false
	for _, w := range argv {
		off, judge := 0, next
		next = false
		for j := 1; len(w) >= 2 && w[0] == '-' && w[1] != '-' && j < len(w) && j < 32; j++ {
			m, err := shortMask(w[j : j+1])
			if err != nil || set.ShortArg&m != 0 {
				if err == nil && set.ShortLine&m != 0 && j+1 < len(w) && !judge {
					off, judge = j+1, true
				} else if err == nil && set.ShortLine&m != 0 && j+1 == len(w) {
					next = true
				}
				break
			}
		}
		if judge && keywordHit(words, w, off) {
			return true
		}
	}
	return false
}

func keywordHit(words map[argvEntry]uint64, w string, off int) bool {
	buf, cont := w, false
	if len(buf) >= launchBuf {
		buf, cont = buf[:launchBuf-1], true
	}
	quote := false
	var name []byte
	for at := off; ; at++ {
		var c byte
		if at < len(buf) {
			c = kwClass(buf[at])
		}
		switch {
		case c == 0 && cont:
			return true
		case len(name) == 0 && c <= 2:
			if c == 2 {
				quote = !quote
			} else if c == 0 {
				return false
			}
		case c > 2:
			if len(name) >= 63 {
				return false
			}
			name = append(name, c)
		case c == 2 && !quote:
			return true
		default:
			return words[argvEntry{argvKeyword, string(name)}] == argvDeny
		}
	}
}

func TestKeywordRuleEncoding(t *testing.T) {
	words := map[argvEntry]uint64{}
	if err := encodeKeywordRule(words, &daemonconfig.LaunchRule{Keyword: "UserKnownHostsFile"}); err != nil {
		t.Fatal(err)
	}
	if words[argvEntry{argvKeyword, "userknownhostsfile"}] != argvDeny {
		t.Fatalf("entries %v: the keyword lowercased, as the kernel folds it", words)
	}
	for _, kw := range []string{"User Known", "a=b", `"x"`, "x\x01", strings.Repeat("k", 63)} {
		if err := encodeKeywordRule(words, &daemonconfig.LaunchRule{Keyword: kw}); err == nil {
			t.Errorf("keyword %q accepted: it can never match", kw)
		}
	}
	var set GuardTrustArgvSet
	r := daemonconfig.LaunchRule{Short: &daemonconfig.ShortOpts{Args: "F", Line: "o"}}
	if err := encodeSetFlags(&set, &r); err == nil {
		t.Fatal("a Line letter outside Args: getopt would take no value for it")
	}
}

// A path no config line names (a live-admitted glob match) takes its basename's catalog rules.
func TestRulesForFallsBackToTheBasename(t *testing.T) {
	starter := daemonconfig.LaunchRule{Words: []string{"installPlugins"}}
	own := daemonconfig.LaunchRule{Words: []string{"--own"}}
	tg := &TrustGuard{argvByPath: map[string][]daemonconfig.LaunchRule{"/opt/idea/bin/idea": {own}}}
	tg.argvByName = func(base string) []daemonconfig.LaunchRule {
		if base == "idea" {
			return []daemonconfig.LaunchRule{starter}
		}
		return nil
	}
	if got := tg.rulesFor("/opt/idea-ce/bin/idea"); len(got) != 1 || got[0].Words[0] != "installPlugins" {
		t.Errorf("an unnamed match got %+v, want the basename's rules", got)
	}
	if got := tg.rulesFor("/opt/idea/bin/idea"); len(got) != 1 || got[0].Words[0] != "--own" {
		t.Errorf("a config line's rules were replaced: %+v", got)
	}
	if got := (&TrustGuard{}).rulesFor("/opt/x/idea"); len(got) != 0 {
		t.Errorf("no rules set, got %+v", got)
	}
}
