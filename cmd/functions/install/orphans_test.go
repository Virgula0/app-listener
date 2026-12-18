package install

import (
	"slices"
	"testing"

	"github.com/Virgula0/app-listener/internal/daemonconfig"
)

func TestOrphanScanPathsSkipsRuntimeAndAnchors(t *testing.T) {
	cfg := &daemonconfig.Config{Resources: []daemonconfig.Resource{
		{Path: "/home/u/.ssh", NeedEncryption: true},
		{Path: "/run/user/1000/ssh-agent", Runtime: true},
		{Path: "/run/app-listener/ports/tcp-22", Port: 22},
		{Path: "/g/a", EncryptionRoot: "/g", NeedEncryption: true},
	}}
	got := orphanScanPaths(cfg, nil)
	for _, p := range []string{"/home/u/.ssh", "/g/a", "/g"} {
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
