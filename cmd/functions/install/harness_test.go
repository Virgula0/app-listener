package install

import (
	"os"
	"testing"

	inst "github.com/Virgula0/app-listener/internal/install"
)

// TestInstallHarness writes the daemon.conf the wizard proposes for user "u" with every candidate
// picked, unencrypted, to APPLISTENER_HARNESS_CONF: integrationtests/catalog_test.go drives it.
func TestInstallHarness(t *testing.T) {
	out := os.Getenv("APPLISTENER_HARNESS_CONF")
	if out == "" {
		t.Skip("APPLISTENER_HARNESS_CONF not set: the integration suite drives this harness")
	}
	accounts, err := inst.ListUsers()
	if err != nil {
		t.Fatal(err)
	}
	var users []inst.User
	for _, u := range accounts {
		if u.Name == "u" {
			users = append(users, u)
		}
	}
	candidates := inst.Embedded().Offers(users, func(string) bool { return false })
	sections := sectionsFromCandidates(candidates)
	for i := range sections {
		sections[i].Encrypt = false
	}
	conf := inst.GenerateConf(sections, libraryBlocksFromCandidates(candidates))
	if err := os.WriteFile(out, []byte(conf), 0o600); err != nil {
		t.Fatal(err)
	}
}
