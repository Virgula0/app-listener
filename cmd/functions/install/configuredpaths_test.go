package install

import (
	"os"
	"path/filepath"
	"testing"
)

// A wizard re-run drops what it doesn't offer, so a config it can't read must hide nothing.
func TestConfiguredPaths(t *testing.T) {
	dir := t.TempDir()
	conf := filepath.Join(dir, "daemon.conf")
	if configuredPaths(conf)("/home/u/.aws") {
		t.Error("a host with no config guards a path")
	}
	if err := os.WriteFile(conf, []byte("[watch "+dir+"]\nneed_encryption: false\n/usr/bin/true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := configuredPaths(conf); !got(dir) || got("/home/u/.kube") {
		t.Error("the configured paths are wrong")
	}
	if err := os.WriteFile(conf, []byte("[watch\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if !configuredPaths(conf)("/home/u/.kube") {
		t.Error("a broken config hides a removed entry it may guard")
	}
}
