package integrationtests

import (
	"strings"

	inst "github.com/Virgula0/app-listener/internal/install"
)

// The catalog's Bitwarden CLI section guards bw's data dir: bw reads its vault, any other program
// is denied. The config is built from the entry, so a missing entry or whitelist fails here.
func (s *IntegrationSuite) TestDaemon_BitwardenCLIVaultGuarded() {
	c := s.startContainer("ubuntu:latest", "linux/amd64", true, amd64Bin)
	defer c.Terminate(s.ctx)

	const (
		bw     = "/usr/local/bin/bw"
		dir    = "/root/.config/Bitwarden CLI"
		vault  = dir + "/data.json"
		marker = "TOP-SECRET-BW-VAULT-2F4A"
	)
	s.Require().NoError(c.CopyFileToContainer(s.ctx, absPath("./exploits/launch_probe_plain"), bw, 0o755),
		"copy launch_probe_plain (run make -C integrationtests/exploits)")
	code, out := s.exec(c, []string{"sh", "-c", "mkdir -p /etc/app-listener " + shQuote(dir) + " && printf '" +
		marker + "' > " + shQuote(vault) + " 2>&1"})
	s.Require().Equalf(0, code, "setup: %s", out)

	var lines []string
	for i := range inst.Current().Entries() {
		if inst.Current().Entries()[i].Name != "Bitwarden CLI" {
			continue
		}
		for _, rel := range inst.Current().Entries()[i].RelPaths {
			lines = append(lines, `[watch "/root/`+rel+`"]`, "need_encryption: false")
		}
		for path := range inst.Current().Entries()[i].Whitelist {
			if p := strings.ReplaceAll(path, "%HOME%", "/root"); !strings.Contains(p, "*") {
				if code, _ := s.exec(c, []string{"test", "-x", p}); code == 0 {
					lines = append(lines, `"`+p+`"`)
				}
			}
		}
	}
	conf := strings.Join(lines, "\n")
	s.Require().Containsf(conf, bw, "the catalog's Bitwarden CLI entry does not whitelist %s:\n%s", bw, conf)
	s.startDaemon(c, conf)

	_, out = s.exec(c, []string{"sh", "-c", bw + " read " + shQuote(vault) + " 2>&1"})
	s.Require().Containsf(out, "STOLEN|"+marker, "bw must read its vault: %s\ndaemon log:\n%s", out, s.readDaemonLog(c))
	_, out = s.exec(c, []string{"sh", "-c", "grep -h . " + shQuote(vault) + " 2>&1"})
	s.Require().NotContainsf(out, marker, "a non-whitelisted reader read the Bitwarden CLI vault: %s", out)

	s.exec(c, []string{"sh", "-c", "pkill -f 'app-listener daemon' || true"})
}
