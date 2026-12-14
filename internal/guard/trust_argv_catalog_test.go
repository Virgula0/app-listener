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
	words, set, err := guard.EncodeLaunchRules(install.CatalogLaunchRules(name))
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return words, set
}

func TestCatalogLaunchRulesFit(t *testing.T) {
	var k guard.GuardTrustArgvKey
	for i := range install.Catalog {
		for name := range install.Catalog[i].LaunchRules {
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

func TestSSHKeygenHostsRewriteRefusedOnlyWithAFile(t *testing.T) {
	_, set := encodeCatalog(t, "ssh-keygen")
	for argv, want := range map[string]bool{
		"-R h -f /tmp/k": true, "-f /tmp/k -R h": true, "-Rh -f/tmp/k": true, "-Hf /tmp/k": true,
		"-qHf/tmp/k": true, "-f /tmp/k -qH": true, "-vvR h -f k": true,
		"-R h": false, "-H": false, "-F h -f k": false, "-y -f k": false, "-p -f k": false, "-Cf -R h": false,
		"-fR": false, "-t ed25519 -f k": false, "-l -f k -E sha256": false,
		"-" + strings.Repeat("v", 31) + "R h": true,
	} {
		if got := guard.ShortRefused(set, strings.Fields(argv)...); got != want {
			t.Errorf("ssh-keygen %s: refused = %v, want %v", argv, got, want)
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
