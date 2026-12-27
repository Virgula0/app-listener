package guard_test

import (
	"strings"
	"testing"

	"github.com/Virgula0/app-listener/internal/daemonconfig"
	"github.com/Virgula0/app-listener/internal/guard"
	"github.com/Virgula0/app-listener/internal/install"
)

func encodeCatalog(t *testing.T, name string) (map[string]uint64, guard.GuardTrustArgvSet) {
	t.Helper()
	words, set, err := guard.EncodeLaunchRules(install.Current().LaunchRules(name))
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return words, set
}

func TestCatalogLaunchRulesFit(t *testing.T) {
	var k guard.GuardTrustArgvKey
	for i := range install.Current().Entries() {
		for name := range install.Current().Entries()[i].LaunchRules {
			words, _ := encodeCatalog(t, name)
			for w := range words {
				if len(w) > daemonconfig.MaxLaunchWordLen || len(w) >= len(k.Name) {
					t.Errorf("%s: word %q too long", name, w)
				}
			}
		}
	}
}

func TestSSHConfigFileRefusedInEveryCluster(t *testing.T) {
	_, set := encodeCatalog(t, "ssh")
	for word, want := range map[string]bool{
		"-F": true, "-F/tmp/c": true, "-4F/tmp/c": true, "-vvqF": true, "-TF": true,
		"-oF": false, "-oForwardAgent=yes": false, "-L8080:F": false, "-iF": false, "--F": false,
		"-": false, "host": false, "-v": false,
		// getopt reads a cluster to its end: one longer than the scan judges is refused whole.
		"-" + strings.Repeat("C", 31) + "F": true, "-" + strings.Repeat("v", 40): true,
		"-" + strings.Repeat("C", 30) + "F": true, "-" + strings.Repeat("C", 30): false,
	} {
		if got := guard.ShortRefused(set, word); got != want {
			t.Errorf("ssh %q: refused = %v, want %v", word, got, want)
		}
	}
}

func TestSSHKeygenRewritesToANameRefused(t *testing.T) {
	_, set := encodeCatalog(t, "ssh-keygen")
	for argv, want := range map[string]bool{
		"-R h -f /tmp/k": true, "-f /tmp/k -R h": true, "-Rh -f/tmp/k": true, "-Hf /tmp/k": true,
		"-qHf/tmp/k": true, "-f /tmp/k -qH": true, "-vvR h -f k": true, "-gR h -f k": true, "-gHf k": true,
		"-c": true, "-p": true, "-c -f k": true, "-qp -f k": true, "-f k -c": true, "-pN x": true,
		"-R h": false, "-H": false, "-F h -f k": false, "-y -f k": false, "-Cf -R h": false, "-Cp -f k": false,
		"-fR": false, "-t ed25519 -f k": false, "-l -f k -E sha256": false,
		"-" + strings.Repeat("v", 31) + "R h": true,
	} {
		if got := guard.ShortRefused(set, strings.Fields(argv)...); got != want {
			t.Errorf("ssh-keygen %s: refused = %v, want %v", argv, got, want)
		}
	}
}

// ssh reads -o's value as a config line (readconf strdelim): any case, '=' or whitespace before the
// value, padding, and one quoted part of the keyword, its closing quote ending it.
func TestSSHKnownHostsFileRefusedInEverySpelling(t *testing.T) {
	rules := install.Current().LaunchRules("ssh")
	for _, argv := range [][]string{
		{"-o", "UserKnownHostsFile=/tmp/k"}, {"-oUserKnownHostsFile=/tmp/k"}, {"-4oUserKnownHostsFile /tmp/k"},
		{"-vvo", "userknownhostsfile /tmp/k"}, {"-o", "  \t=USERKNOWNHOSTSFILE\t= /tmp/k"},
		{"-o", `"UserKnownHostsFile"/tmp/k`}, {"-o", `  "UserKnownHostsFile"=/tmp/k`},
		{"-o", `""UserKnownHostsFile /tmp/k`}, {"-o", `User"KnownHostsFile" /tmp/k`},
		{"-o", `="UserKnownHostsFile" /tmp/k`}, {"-o", "UserKnownHostsFile"}, {"host", "-o", "UserKnownHostsFile=x"},
		{"-o", strings.Repeat(" ", 300) + "UserKnownHostsFile=/tmp/k"},
		{"-o", strings.Repeat(" ", 240) + "UserKnownHostsFile=/tmp/k"},
	} {
		if !guard.KeywordRefused(rules, argv...) {
			t.Errorf("ssh %q: not refused", argv)
		}
	}
	for _, argv := range [][]string{
		{"-o", "StrictHostKeyChecking=no"}, {"-oGlobalKnownHostsFile=/tmp/k"}, {"-o", "UserKnownHostsFile2=x"},
		{"-L", "UserKnownHostsFile=x"}, {"host", "UserKnownHostsFile=x"}, {"-o", `"User KnownHostsFile" x`},
		{"-o", "-oUserKnownHostsFile=x"}, {"-o", ""}, {"-o"}, {"-o", "   "},
		{"-o", "ProxyCommand=ssh -W %h:%p -o UserKnownHostsFile=x j"},
	} {
		if guard.KeywordRefused(rules, argv...) {
			t.Errorf("ssh %q: refused", argv)
		}
	}
}

// getopt takes a letter's first occurrence: ssh-keygen's `g` is a flag, its later `g:` dead.
func TestShortArgsMatchShippedOptstrings(t *testing.T) {
	for name, optstring := range map[string]string{
		"ssh":        "1246ab:c:e:fgi:kl:m:no:p:qstvxAB:CD:E:F:GI:J:KL:MNO:P:Q:R:S:TVw:W:XYy",
		"ssh-keygen": "ABHKLQUXceghiklopquvyC:D:E:F:I:M:N:O:P:R:V:Y:Z:a:b:f:g:m:n:r:s:t:w:z:",
	} {
		takesArg := map[byte]bool{}
		for i := 0; i < len(optstring); i++ {
			if c := optstring[i]; c != ':' {
				if _, seen := takesArg[c]; !seen {
					takesArg[c] = i+1 < len(optstring) && optstring[i+1] == ':'
				}
			}
		}
		for _, r := range install.Current().LaunchRules(name) {
			if r.Short == nil {
				continue
			}
			for c, arg := range takesArg {
				if got := strings.IndexByte(r.Short.Args, c) >= 0; got != arg {
					t.Errorf("%s -%c: in Args = %v, getopt takes an argument = %v", name, c, got, arg)
				}
			}
		}
	}
}

func TestShortWithRuleSharesNoSet(t *testing.T) {
	rules := []daemonconfig.LaunchRule{
		{Short: &daemonconfig.ShortOpts{Deny: "R", With: "f"}}, {Short: &daemonconfig.ShortOpts{Deny: "X"}},
	}
	if _, _, err := guard.EncodeLaunchRules(rules); err == nil {
		t.Fatal("a With rule merged with a plain short rule")
	}
}

func TestSSHServerBinariesAreRootOnly(t *testing.T) {
	for _, n := range []string{"sshd", "sshd-session", "sshd-auth"} {
		_, set := encodeCatalog(t, n)
		if set.Flags&guard.ArgvRootOnly == 0 || set.Lens != 0 {
			t.Errorf("%s: flags %#x lens %#x, want root-only and no argv rule", n, set.Flags, set.Lens)
		}
	}
}

// gpg runs any unambiguous abbreviation of a long option (GnuPG 2.4: `--export-secret-ke`, `--enarmo`).
func TestGPGSecretExportsRefusedInEverySpelling(t *testing.T) {
	words, _ := encodeCatalog(t, "gpg")
	for _, w := range []string{"--export-se", "--export-secret-", "--export-secret-k", "--export-secret-keys",
		"--export-secret-su", "--export-secret-subkeys", "--export-secret-ss", "--export-secret-ssh-key",
		"--enar", "--enarmo", "--enarmor", "--enarmou", "--enarmour", "--sto", "--store"} {
		if words[w] == 0 {
			t.Errorf("gpg %s is not refused", w)
		}
	}
	for _, w := range []string{"--export", "--export-s", "--export-ssh-key", "--encrypt", "--ena", "--enable-dsa2",
		"--st", "--status-fd", "--decrypt", "-e", "-d", "--sign"} {
		if words[w] != 0 {
			t.Errorf("gpg %s is refused", w)
		}
	}
}

// Discord's crash handler is whitelisted on its own Crashpad database only: the options that copy a
// file into it (--attachment), dump another process (--trace-parent-with-exception) or pass either to
// its monitor (--monitor-self-argument) are refused in every getopt_long spelling, the ones Discord
// starts it with are not.
func TestCrashpadHandlerLaunchRules(t *testing.T) {
	words, _ := encodeCatalog(t, "chrome_crashpad_handler")
	refused := func(w string) bool {
		w, _, _ = strings.Cut(w, "=") // the kernel compares a flag up to '='
		return words[w] != 0
	}
	discord := []string{"--monitor-self-annotation=ptype=crashpad-handler", "--no-rate-limit",
		"--database=/home/u/.config/discord/Crashpad", "--url=https://f.a.k/e",
		"--annotation=_productName=discord", "--annotation=_version=1.0.175", "--annotation=lsb-release=Ubuntu",
		"--annotation=plat=Linux", "--annotation=prod=Electron", "--annotation=ver=44.12.1",
		"--initial-client-fd=33", "--shared-client-connection", "--monitor-self", "--a=x"}
	for _, w := range discord {
		if refused(w) {
			t.Errorf("chrome_crashpad_handler %s is refused: Discord starts its handler with it", w)
		}
	}
	for _, w := range []string{"--attachment=/x", "--attachment", "--att=/x", "--at=/x",
		"--trace-parent-with-exception=0x1", "--trace", "--t=0x1",
		"--monitor-self-argument=--attachment=/x", "--monitor-self-ar=x"} {
		if !refused(w) {
			t.Errorf("chrome_crashpad_handler %s is not refused", w)
		}
	}
}
