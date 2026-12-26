package install

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
)

// BrowserPolicy is a browser's root-owned managed policy blocking every file:// URL. A whitelisted
// browser handed a file:// URL of a file in its guarded tree renders it, or downloads a binary one
// to an unguarded folder, and the guard can't tell that read from the browser's own. The URL comes
// on its command line or, with no exec at all, over a running Chromium's SingletonSocket (in /tmp)
// or Firefox's remote service, so no launch rule covers it. Only a block of the whole scheme holds:
// a path prefix is bypassed by a /tmp symlink, /proc/self/root or %-encoding.
type BrowserPolicy struct {
	Browser string
	// Entry is the ID of the catalog entry guarding its profile.
	Entry string
	rel   string
	// firefox: rel is Firefox's one policies.json, merged into; else a Chromium managed drop-in.
	firefox bool
}

// IDs of the catalog entries code finds (requiredEntries).
const (
	idClaudeCode = "claude-code"
	idFirefox    = "firefox"
	idChrome     = "chrome"
	idChromium   = "chromium"
	idBrave      = "brave"
)

// BrowserPolicies are the catalog browsers' policies. Firefox reads /etc/firefox/policies before
// its install folder; Chromium-based browsers read every JSON of their managed folder.
var BrowserPolicies = []BrowserPolicy{
	{Browser: "Firefox", Entry: idFirefox, rel: "etc/firefox/policies/policies.json", firefox: true},
	{Browser: "Google Chrome", Entry: idChrome, rel: "etc/opt/chrome/policies/managed/" + browserDropIn},
	{Browser: "Chromium", Entry: idChromium, rel: "etc/chromium/policies/managed/" + browserDropIn},
	{Browser: "Brave", Entry: idBrave, rel: "etc/brave/policies/managed/" + browserDropIn},
}

const (
	browserDropIn = "app-listener.json"
	// firefoxFileBlock is a WebsiteFilter match pattern; chromiumFileBlock a URLBlocklist filter.
	firefoxFileBlock  = "file:///*"
	chromiumFileBlock = "file://*"
	chromiumBlockKey  = "URLBlocklist"
	chromiumAllowKey  = "URLAllowlist"
)

// firefoxDistributions are the install folders whose distribution/policies.json the /etc file
// shadows: Firefox reads one policies.json only.
var firefoxDistributions = []string{"usr/lib/firefox", "usr/lib64/firefox", "opt/firefox"}

// Path is the policy file under root.
func (b *BrowserPolicy) Path(root string) string { return filepath.Join(root, b.rel) }

// chromiumPolicy is the drop-in a Chromium-based browser gets.
func chromiumPolicy() []byte {
	data, _ := json.MarshalIndent(map[string][]string{chromiumBlockKey: {chromiumFileBlock}}, "", "  ")
	return append(data, '\n')
}

// Installed reports whether root holds the block as Install wrote it.
func (b *BrowserPolicy) Installed(root string) bool {
	data, err := os.ReadFile(b.Path(root))
	if err != nil {
		return false
	}
	if !b.firefox {
		return bytes.Equal(data, chromiumPolicy())
	}
	return slices.Contains(firefoxBlock(parsePolicies(data)), firefoxFileBlock)
}

// Conflicts returns the policy files under root that would let a file:// URL through the block:
// an exception (allowlist) entry reaching file://, or, for Chromium, another managed file setting
// its own URLBlocklist (the last file by name wins per policy). An organization's policy is never
// overridden.
func (b *BrowserPolicy) Conflicts(root string) ([]string, error) {
	if b.firefox {
		doc, err := readPolicies(b.Path(root))
		if err != nil || doc == nil {
			return nil, err
		}
		if slices.ContainsFunc(stringList(firefoxFilter(doc)["Exceptions"]), firefoxReachesFile) {
			return []string{b.Path(root)}, nil
		}
		return nil, nil
	}
	files, err := filepath.Glob(filepath.Join(filepath.Dir(b.Path(root)), "*.json"))
	if err != nil {
		return nil, err
	}
	var out []string
	for _, f := range files {
		if f == b.Path(root) {
			continue
		}
		doc, err := readPolicies(f)
		if err != nil {
			return nil, err
		}
		block, hasBlock := doc[chromiumBlockKey]
		if hasBlock && !slices.Contains(stringList(block), chromiumFileBlock) ||
			slices.ContainsFunc(stringList(doc[chromiumAllowKey]), chromiumReachesFile) {
			out = append(out, f)
		}
	}
	return out, nil
}

func firefoxReachesFile(p string) bool { return p == "<all_urls>" || strings.HasPrefix(p, "file:") }

func chromiumReachesFile(p string) bool { return p == "*" || strings.HasPrefix(p, "file:") }

// Install writes the block under root, refusing on Conflicts. Firefox's goes into the existing
// policies.json, else into a new one seeded from the install folder's (which it then shadows).
func (b *BrowserPolicy) Install(root string) error {
	conflicts, err := b.Conflicts(root)
	if err != nil {
		return err
	}
	if len(conflicts) > 0 {
		return fmt.Errorf("%s already lets file:// through for %s: not overriding it",
			strings.Join(conflicts, ", "), b.Browser)
	}
	p := b.Path(root)
	if mkErr := os.MkdirAll(filepath.Dir(p), 0o755); mkErr != nil {
		return mkErr
	}
	if !b.firefox {
		return os.WriteFile(p, chromiumPolicy(), 0o644) //nolint:gosec // G306: the browser reads it as its user
	}
	doc, err := readPolicies(p)
	if err != nil {
		return err
	}
	if doc == nil {
		if doc, err = firefoxSeed(root); err != nil {
			return err
		}
	}
	if doc == nil {
		doc = map[string]any{}
	}
	if slices.Contains(firefoxBlock(doc), firefoxFileBlock) {
		return nil
	}
	pol, _ := doc["policies"].(map[string]any)
	if pol == nil {
		pol = map[string]any{}
		doc["policies"] = pol
	}
	filter, _ := pol["WebsiteFilter"].(map[string]any)
	if filter == nil {
		filter = map[string]any{}
		pol["WebsiteFilter"] = filter
	}
	filter["Block"] = append(anyList(filter["Block"]), firefoxFileBlock)
	return writePolicies(p, doc)
}

// Remove takes the block out under root, then the folders it leaves empty. Chromium's drop-in goes
// while it holds what Install wrote; Firefox's entry leaves policies.json, deleted once nothing but
// its seed is left. kept: the file was edited since (or no longer parses), so it stays as is.
func (b *BrowserPolicy) Remove(root string) (removed, kept bool, err error) {
	p := b.Path(root)
	data, err := os.ReadFile(p)
	if errors.Is(err, fs.ErrNotExist) {
		return false, false, nil
	}
	if err != nil {
		return false, false, err
	}
	if !b.firefox {
		if !bytes.Equal(data, chromiumPolicy()) {
			return false, true, nil
		}
		return true, false, removeAndPrune(p, root)
	}
	doc := parsePolicies(data)
	if doc == nil {
		return false, true, nil
	}
	if !slices.Contains(firefoxBlock(doc), firefoxFileBlock) {
		return false, false, nil
	}
	pruneFirefoxBlock(doc)
	seed, err := firefoxSeed(root)
	if err != nil {
		return false, false, err
	}
	if len(doc) == 0 || seed != nil && reflect.DeepEqual(doc, seed) {
		return true, false, removeAndPrune(p, root)
	}
	return true, false, writePolicies(p, doc)
}

// pruneFirefoxBlock drops the block entry and the objects it leaves empty.
func pruneFirefoxBlock(doc map[string]any) {
	pol, _ := doc["policies"].(map[string]any)
	filter, _ := pol["WebsiteFilter"].(map[string]any)
	block := slices.DeleteFunc(anyList(filter["Block"]), func(v any) bool { return v == firefoxFileBlock })
	if len(block) > 0 {
		filter["Block"] = block
		return
	}
	delete(filter, "Block")
	if len(filter) > 0 {
		return
	}
	delete(pol, "WebsiteFilter")
	if len(pol) == 0 {
		delete(doc, "policies")
	}
}

// removeAndPrune deletes p, then each parent below root/etc left empty.
func removeAndPrune(p, root string) error {
	if err := os.Remove(p); err != nil {
		return err
	}
	stop := filepath.Join(root, "etc") + string(filepath.Separator)
	// os.Remove fails on a folder that isn't empty: the walk stops there.
	for d := filepath.Dir(p); strings.HasPrefix(d, stop) && os.Remove(d) == nil; {
		d = filepath.Dir(d)
	}
	return nil
}

// firefoxSeed is the first install folder's distribution/policies.json under root, nil if none.
func firefoxSeed(root string) (map[string]any, error) {
	for _, d := range firefoxDistributions {
		doc, err := readPolicies(filepath.Join(root, d, "distribution", "policies.json"))
		if doc != nil || err != nil {
			return doc, err
		}
	}
	return nil, nil
}

// readPolicies parses the JSON object at p; nil, nil when p is missing.
func readPolicies(p string) (map[string]any, error) {
	data, err := os.ReadFile(p)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	doc := parsePolicies(data)
	if doc == nil {
		return nil, fmt.Errorf("%s: not a JSON object", p)
	}
	return doc, nil
}

// parsePolicies is the JSON object data holds, nil if it holds none.
func parsePolicies(data []byte) map[string]any {
	var doc map[string]any
	if json.Unmarshal(data, &doc) != nil {
		return nil
	}
	return doc
}

func writePolicies(p string, doc map[string]any) error {
	data, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(p, append(data, '\n'), 0o644) //nolint:gosec // G306: the browser reads it as its user
}

func firefoxFilter(doc map[string]any) map[string]any {
	pol, _ := doc["policies"].(map[string]any)
	filter, _ := pol["WebsiteFilter"].(map[string]any)
	return filter
}

func firefoxBlock(doc map[string]any) []string { return stringList(firefoxFilter(doc)["Block"]) }

func anyList(v any) []any {
	l, _ := v.([]any)
	return l
}

func stringList(v any) []string {
	var out []string
	for _, e := range anyList(v) {
		if s, ok := e.(string); ok {
			out = append(out, s)
		}
	}
	return out
}
