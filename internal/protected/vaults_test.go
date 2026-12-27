package protected

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Virgula0/app-listener/internal/daemonconfig"
	"github.com/Virgula0/app-listener/internal/install"
)

func TestLivePolicyPaths(t *testing.T) {
	home := t.TempDir()
	ssh := filepath.Join(home, ".ssh")
	if err := os.Mkdir(ssh, 0o700); err != nil {
		t.Fatal(err)
	}
	cfg := &daemonconfig.Config{Resources: []daemonconfig.Resource{
		{Path: "/srv/by-hand", NeedEncryption: true},
		{Path: "/run/user/1000/ssh-agent", Runtime: true},
		{Path: "/run/app-listener/ports/tcp-22", Port: 22},
		{Path: "/g/a", EncryptionRoot: "/g", NeedEncryption: true},
	}}
	got := LivePolicyPaths(cfg, []install.User{{Name: "u", Home: home}})
	for _, p := range []string{ssh, "/srv/by-hand", "/g/a", "/g"} {
		if !slices.Contains(got, p) {
			t.Errorf("%s missing from %v", p, got)
		}
	}
	for _, p := range []string{"/run/user/1000/ssh-agent", "/run/app-listener/ports/tcp-22"} {
		if slices.Contains(got, p) {
			t.Errorf("%s must not be scanned: a stopped daemon still guards it", p)
		}
	}
}

// policies is fscrypt's view: everything below a vault reports it encrypted.
type policies []string

func (p policies) IsEncrypted(path string) (bool, error) {
	return slices.ContainsFunc(p, func(v string) bool { return strings.HasPrefix(path+"/", v+"/") }), nil
}

func TestScanEncryptedVaults(t *testing.T) {
	home := t.TempDir()
	at := func(rel string) string { return filepath.Join(home, rel) }
	for _, dir := range []string{".ssh/in", "hand/a", "plain"} {
		if err := os.MkdirAll(at(dir), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	enc := func(path, root string) daemonconfig.Resource {
		return daemonconfig.Resource{Path: path, EncryptionRoot: root, NeedEncryption: true}
	}
	cfg := &daemonconfig.Config{Resources: []daemonconfig.Resource{
		enc(at(".ssh"), ""), enc(at(".ssh/in"), ""), enc(at("hand/a"), at("hand")), enc(at("plain"), "")}}
	users, vault := []install.User{{Name: "u", Home: home}}, policies{at(".ssh"), at("hand")}
	got, err := scanEncrypted(vault, cfg, users)
	if want := []string{at(".ssh"), at("hand")}; err != nil || !slices.Equal(got, want) {
		t.Errorf("got %q, %v, want %q", got, err, want)
	}
	off := install.TurnOffSections("[watch "+at("hand")+"]\n\n[watch "+at("gone")+"]\n", []install.ConfigSection{
		{Kind: install.SectionWatch, Key: at("hand")}, {Kind: install.SectionWatch, Key: at("gone")}})
	got, err = scanEncrypted(vault, &daemonconfig.Config{Raw: []byte(off)}, users)
	if want := []string{at(".ssh"), at("hand")}; err != nil || !slices.Equal(got, want) {
		t.Errorf("turned off: got %q, %v, want %q: uninstall would leave it encrypted unseen", got, err, want)
	}
	got, err = scanEncrypted(vault, &daemonconfig.Config{}, users)
	if want := []string{at(".ssh")}; err != nil || !slices.Equal(got, want) {
		t.Errorf("without a config: got %q, %v, want %q", got, err, want)
	}
}
