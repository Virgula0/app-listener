package install

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"testing"
)

func browserPolicy(t *testing.T, browser string) *BrowserPolicy {
	t.Helper()
	for i := range BrowserPolicies {
		if BrowserPolicies[i].Browser == browser {
			return &BrowserPolicies[i]
		}
	}
	t.Fatalf("no browser policy for %s", browser)
	return nil
}

func writeJSON(t *testing.T, p, data string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(data), 0o644); err != nil {
		t.Fatal(err)
	}
}

func policyDoc(t *testing.T, p string) map[string]any {
	t.Helper()
	data, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatalf("%s: %v", p, err)
	}
	return doc
}

func TestBrowserPoliciesCoverCatalogBrowsers(t *testing.T) {
	want := map[string]string{
		"Firefox profile":       "/etc/firefox/policies/policies.json",
		"Google Chrome profile": "/etc/opt/chrome/policies/managed/app-listener.json",
		"Chromium profile":      "/etc/chromium/policies/managed/app-listener.json",
		"Brave profile":         "/etc/brave/policies/managed/app-listener.json",
	}
	got := map[string]string{}
	for i := range BrowserPolicies {
		got[BrowserPolicies[i].Entry] = BrowserPolicies[i].Path("/")
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for entry := range want {
		if !slices.ContainsFunc(Catalog, func(e CandidateDir) bool { return e.Name == entry }) {
			t.Errorf("%s is no catalog entry", entry)
		}
	}
}

func TestChromiumPolicyInstallRemove(t *testing.T) {
	root := t.TempDir()
	b := browserPolicy(t, "Chromium")
	if b.Installed(root) {
		t.Fatal("installed before Install")
	}
	if err := b.Install(root); err != nil {
		t.Fatal(err)
	}
	doc := policyDoc(t, b.Path(root))
	if !reflect.DeepEqual(doc, map[string]any{"URLBlocklist": []any{"file://*"}}) {
		t.Fatalf("drop-in = %v", doc)
	}
	if st, _ := os.Stat(b.Path(root)); st.Mode().Perm() != 0o644 {
		t.Fatalf("mode %v", st.Mode())
	}
	if !b.Installed(root) {
		t.Fatal("not installed after Install")
	}
	removed, kept, err := b.Remove(root)
	if err != nil || !removed || kept {
		t.Fatalf("Remove = %v %v %v", removed, kept, err)
	}
	if _, err := os.Stat(filepath.Join(root, "etc", "chromium")); !os.IsNotExist(err) {
		t.Fatalf("the folders it made must go once empty: %v", err)
	}

	if err := b.Install(root); err != nil {
		t.Fatal(err)
	}
	writeJSON(t, b.Path(root), `{"URLBlocklist":["file://*","https://x"]}`)
	if b.Installed(root) {
		t.Fatal("an edited drop-in is not ours")
	}
	if removed, kept, err := b.Remove(root); err != nil || removed || !kept {
		t.Fatalf("an edited drop-in stays: %v %v %v", removed, kept, err)
	}
}

// Chromium reads every file of the managed folder and, per policy, the last file by name wins; an
// allowlist entry beats the blocklist.
func TestChromiumPolicyConflicts(t *testing.T) {
	b := browserPolicy(t, "Google Chrome")
	for _, tc := range []struct {
		name, other string
		conflict    bool
	}{
		{"unrelated", `{"HomepageLocation":"https://corp"}`, false},
		{"web allowlist", `{"URLAllowlist":["https://corp.example"]}`, false},
		{"file allowlist", `{"URLAllowlist":["file:///home"]}`, true},
		{"allow all", `{"URLAllowlist":["*"]}`, true},
		{"own blocklist", `{"URLBlocklist":["https://x"]}`, true},
		{"blocklist with file", `{"URLBlocklist":["https://x","file://*"]}`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			other := filepath.Join(filepath.Dir(b.Path(root)), "corp.json")
			writeJSON(t, other, tc.other)
			got, err := b.Conflicts(root)
			if err != nil {
				t.Fatal(err)
			}
			if want := tc.conflict; (len(got) == 1 && got[0] == other) != want || (!want && len(got) != 0) {
				t.Fatalf("Conflicts = %v, want conflict %v", got, want)
			}
			if err := b.Install(root); (err != nil) != tc.conflict {
				t.Fatalf("Install = %v, want refused %v", err, tc.conflict)
			}
		})
	}
	root := t.TempDir()
	writeJSON(t, filepath.Join(filepath.Dir(b.Path(root)), "broken.json"), `{`)
	if _, err := b.Conflicts(root); err == nil {
		t.Fatal("an unreadable policy file must fail, not pass")
	}
}

func TestFirefoxPolicyFreshInstallRemove(t *testing.T) {
	root := t.TempDir()
	b := browserPolicy(t, "Firefox")
	if err := b.Install(root); err != nil {
		t.Fatal(err)
	}
	want := map[string]any{"policies": map[string]any{"WebsiteFilter": map[string]any{"Block": []any{"file:///*"}}}}
	if doc := policyDoc(t, b.Path(root)); !reflect.DeepEqual(doc, want) {
		t.Fatalf("policies.json = %v", doc)
	}
	if !b.Installed(root) {
		t.Fatal("not installed")
	}
	if err := b.Install(root); err != nil {
		t.Fatal(err)
	}
	if doc := policyDoc(t, b.Path(root)); !reflect.DeepEqual(doc, want) {
		t.Fatalf("a second Install must not add twice: %v", doc)
	}
	removed, kept, err := b.Remove(root)
	if err != nil || !removed || kept {
		t.Fatalf("Remove = %v %v %v", removed, kept, err)
	}
	if _, err := os.Stat(filepath.Join(root, "etc", "firefox")); !os.IsNotExist(err) {
		t.Fatalf("an emptied policies.json and its folders must go: %v", err)
	}
}

// Firefox reads one policies.json: an existing one gets the block merged in, and keeps the rest when
// the block is removed.
func TestFirefoxPolicyMergesExisting(t *testing.T) {
	root := t.TempDir()
	b := browserPolicy(t, "Firefox")
	writeJSON(t, b.Path(root), `{"policies":{"DisableTelemetry":true,"WebsiteFilter":{"Block":["https://bad/*"]}}}`)
	if b.Installed(root) {
		t.Fatal("installed before Install")
	}
	if err := b.Install(root); err != nil {
		t.Fatal(err)
	}
	doc := policyDoc(t, b.Path(root))
	want := map[string]any{"policies": map[string]any{"DisableTelemetry": true,
		"WebsiteFilter": map[string]any{"Block": []any{"https://bad/*", "file:///*"}}}}
	if !reflect.DeepEqual(doc, want) {
		t.Fatalf("merged = %v", doc)
	}
	removed, kept, err := b.Remove(root)
	if err != nil || !removed || kept {
		t.Fatalf("Remove = %v %v %v", removed, kept, err)
	}
	want = map[string]any{"policies": map[string]any{"DisableTelemetry": true,
		"WebsiteFilter": map[string]any{"Block": []any{"https://bad/*"}}}}
	if doc := policyDoc(t, b.Path(root)); !reflect.DeepEqual(doc, want) {
		t.Fatalf("after Remove = %v", doc)
	}
}

// /etc/firefox/policies/policies.json shadows the install folder's distribution/policies.json, so a
// new one starts from it; removing the block then deletes a file left equal to it.
func TestFirefoxPolicySeedsFromDistribution(t *testing.T) {
	root := t.TempDir()
	b := browserPolicy(t, "Firefox")
	writeJSON(t, filepath.Join(root, "usr/lib/firefox/distribution/policies.json"),
		`{"policies":{"DisableAppUpdate":true}}`)
	if err := b.Install(root); err != nil {
		t.Fatal(err)
	}
	want := map[string]any{"policies": map[string]any{"DisableAppUpdate": true,
		"WebsiteFilter": map[string]any{"Block": []any{"file:///*"}}}}
	if doc := policyDoc(t, b.Path(root)); !reflect.DeepEqual(doc, want) {
		t.Fatalf("seeded = %v", doc)
	}
	if removed, kept, err := b.Remove(root); err != nil || !removed || kept {
		t.Fatalf("Remove = %v %v %v", removed, kept, err)
	}
	if _, err := os.Stat(b.Path(root)); !os.IsNotExist(err) {
		t.Fatalf("a file left equal to the seed must go: %v", err)
	}
}

func TestFirefoxPolicyConflicts(t *testing.T) {
	b := browserPolicy(t, "Firefox")
	for _, tc := range []struct {
		name, doc string
		conflict  bool
	}{
		{"web exception", `{"policies":{"WebsiteFilter":{"Block":["<all_urls>"],"Exceptions":["https://corp/*"]}}}`, false},
		{"file exception", `{"policies":{"WebsiteFilter":{"Exceptions":["file:///home/*"]}}}`, true},
		{"all exception", `{"policies":{"WebsiteFilter":{"Exceptions":["<all_urls>"]}}}`, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			writeJSON(t, b.Path(root), tc.doc)
			got, err := b.Conflicts(root)
			if err != nil {
				t.Fatal(err)
			}
			if (len(got) == 1 && got[0] == b.Path(root)) != tc.conflict || (!tc.conflict && len(got) != 0) {
				t.Fatalf("Conflicts = %v, want conflict %v", got, tc.conflict)
			}
			if err := b.Install(root); (err != nil) != tc.conflict {
				t.Fatalf("Install = %v, want refused %v", err, tc.conflict)
			}
		})
	}
	root := t.TempDir()
	writeJSON(t, b.Path(root), `{"policies":`)
	if err := b.Install(root); err == nil {
		t.Fatal("a policies.json that doesn't parse must not be overwritten")
	}
	if removed, kept, err := b.Remove(root); err != nil || removed || !kept {
		t.Fatalf("an unparsable policies.json stays: %v %v %v", removed, kept, err)
	}
}
