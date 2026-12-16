package install

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/Virgula0/app-listener/internal/daemonconfig"
)

func TestClaudePolicyPinsTokenRoutes(t *testing.T) {
	var s claudeSettings
	if err := json.Unmarshal(ClaudePolicy("/etc/corp.pem"), &s); err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"ANTHROPIC_BASE_URL": "https://api.anthropic.com",
		"NODE_TLS_REJECT_UNAUTHORIZED": "1", "NODE_EXTRA_CA_CERTS": "/etc/corp.pem"}
	if len(s.Env) != len(want) {
		t.Fatalf("env = %v", s.Env)
	}
	for k, v := range want {
		if s.Env[k] != v {
			t.Errorf("%s = %q, want %q", k, s.Env[k], v)
		}
	}
}

func TestIsClaudePolicy(t *testing.T) {
	for _, b := range []string{"", "/etc/ssl/certs/ca-certificates.crt"} {
		if !IsClaudePolicy(ClaudePolicy(b)) {
			t.Errorf("the drop-in for bundle %q must be recognized", b)
		}
	}
	for _, data := range []string{"", "{}", `{"env":{"ANTHROPIC_BASE_URL":"https://api.anthropic.com"}}`,
		string(ClaudePolicy("")) + " "} {
		if IsClaudePolicy([]byte(data)) {
			t.Errorf("%q is not the drop-in: an edited file is left to its editor", data)
		}
	}
}

func TestClaudePolicyCABundlePrefersAllowEnv(t *testing.T) {
	cfg := &daemonconfig.Config{AllowEnv: []string{"SSL_CERT_FILE=/etc/x.pem", "NODE_EXTRA_CA_CERTS=/etc/corp.pem"}}
	if got := ClaudePolicyCABundle(cfg); got != "/etc/corp.pem" {
		t.Fatalf("bundle = %q, want the allow_env one", got)
	}
}

// An organization's own pin, in the main file or another drop-in, is never overridden.
func TestClaudePolicyConflicts(t *testing.T) {
	root := t.TempDir()
	write := func(rel, data string) {
		t.Helper()
		p := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(data), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if got, err := ClaudePolicyConflicts(root); err != nil || len(got) != 0 {
		t.Fatalf("an empty folder: %v %v", got, err)
	}
	write("managed-settings.json", `{"permissions":{"deny":["Bash"]},"env":{"FOO":"1"}}`)
	write("managed-settings.d/"+claudePolicyName, string(ClaudePolicy("")))
	if got, err := ClaudePolicyConflicts(root); err != nil || len(got) != 0 {
		t.Fatalf("unrelated keys and our own drop-in are no conflict: %v %v", got, err)
	}
	write("managed-settings.json", `{"env":{"ANTHROPIC_BASE_URL":"https://llm.corp"}}`)
	write("managed-settings.d/50-corp.json", `{"env":{"NODE_EXTRA_CA_CERTS":"/etc/corp.pem"}}`)
	got, err := ClaudePolicyConflicts(root)
	want := []string{filepath.Join(root, "managed-settings.json"), filepath.Join(root, "managed-settings.d/50-corp.json")}
	if err != nil || !slices.Equal(got, want) {
		t.Fatalf("conflicts = %v %v, want %v", got, err, want)
	}
	write("managed-settings.json", `{not json`)
	if _, err := ClaudePolicyConflicts(root); err == nil {
		t.Fatal("an unreadable policy must refuse, not be overridden blind")
	}
}

func TestRemoveClaudePolicy(t *testing.T) {
	root := t.TempDir()
	p := ClaudePolicyPath(root)
	if removed, kept, err := RemoveClaudePolicy(root); removed || kept || err != nil {
		t.Fatalf("nothing installed: %v %v %v", removed, kept, err)
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(`{"env":{"ANTHROPIC_BASE_URL":"https://llm.corp"}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if removed, kept, err := RemoveClaudePolicy(root); removed || !kept || err != nil || ClaudePolicyInstalled(root) {
		t.Fatalf("an edited drop-in must stay: %v %v %v", removed, kept, err)
	}
	if err := os.WriteFile(p, ClaudePolicy(""), 0o644); err != nil {
		t.Fatal(err)
	}
	if !ClaudePolicyInstalled(root) {
		t.Fatal("the drop-in must count as installed")
	}
	if removed, _, err := RemoveClaudePolicy(root); !removed || err != nil {
		t.Fatalf("ours must go: %v %v", removed, err)
	}
	if _, err := os.Stat(filepath.Dir(p)); !os.IsNotExist(err) {
		t.Fatal("the emptied drop-in folder must go too")
	}
}
