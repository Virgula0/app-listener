package catalog

import (
	"crypto/ed25519"
	"encoding/json/v2"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func newKey(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	return pub, priv
}

func TestReadIndexRefuses(t *testing.T) {
	pub, priv := newKey(t)
	sha := strings.Repeat("a", 64)
	one := func(serial int, version, sha string, size int, more string) string {
		return fmt.Sprintf(`{"serial":%d,"versions":[{"version":%q,"sha256":%q,"size":%d%s}]}`, serial, version, sha, size, more)
	}
	if _, err := readIndex([]byte(one(1, "1.0.0", sha, 5, "")), ed25519.Sign(priv, []byte(one(1, "1.0.0", sha, 5, ""))), pub); err != nil {
		t.Fatalf("a good index: %v", err)
	}
	for name, doc := range map[string]string{
		"no serial":          one(0, "1.0.0", sha, 5, ""),
		"negative serial":    one(-1, "1.0.0", sha, 5, ""),
		"no version":         `{"serial":1,"versions":[]}`,
		"unknown field":      one(1, "1.0.0", sha, 5, `,"url":"http://x"`),
		"duplicate key":      one(1, "1.0.0", sha, 5, `,"size":6`),
		"version text":       one(1, "v1.0.0", sha, 5, ""),
		"version path":       one(1, "1.0.0/../2", sha, 5, ""),
		"version overflow":   one(1, "1.0.99999999999999999999", sha, 5, ""),
		"short hash":         one(1, "1.0.0", "aa", 5, ""),
		"empty catalog":      one(1, "1.0.0", sha, 0, ""),
		"huge catalog":       one(1, "1.0.0", sha, maxCatalogSize+1, ""),
		"stable app only":    one(1, "1.0.0", sha, 5, `,"min_app":"0.5.0"`),
		"pre-release only":   one(1, "1.0.0", sha, 5, `,"min_prerelease":"20261228-000000"`),
		"pre-release as tag": one(1, "1.0.0", sha, 5, `,"min_app":"0.5.0","min_prerelease":"pre-20261228"`),
		"out of order": `{"serial":2,"versions":[{"version":"1.0.10","sha256":"` + sha + `","size":5},` +
			`{"version":"1.0.9","sha256":"` + sha + `","size":5}]}`,
		"same version twice": `{"serial":2,"versions":[{"version":"1.0.0","sha256":"` + sha + `","size":5},` +
			`{"version":"1.0.0","sha256":"` + sha + `","size":5}]}`,
	} {
		if _, err := readIndex([]byte(doc), ed25519.Sign(priv, []byte(doc)), pub); err == nil {
			t.Errorf("%s: accepted", name)
		} else if strings.Contains(err.Error(), "signature") {
			t.Errorf("%s: refused for another reason: %v", name, err)
		}
	}
}

func TestReadDir(t *testing.T) {
	pub, priv := newKey(t)
	other, _ := newKey(t)
	first, err := (*Index)(nil).Add("1.0.9", Requires{}, []byte("old"))
	if err != nil {
		t.Fatal(err)
	}
	ix, err := first.Add("1.0.10", Requires{MinApp: "0.5.0", MinPrerelease: "20261228-000000"}, []byte("new"))
	if err != nil {
		t.Fatal(err)
	}
	if ix.Serial != 2 || len(first.Versions) != 1 {
		t.Errorf("serial %d, the previous index now has %d versions", ix.Serial, len(first.Versions))
	}
	text, err := json.Marshal(ix)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	put := func(name string, data []byte) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	put(IndexFile, text)
	put(SignatureFile, ed25519.Sign(priv, text))
	put(CatalogFile, []byte("new"))
	got, data, err := readDir(dir, pub)
	if err != nil || string(data) != "new" || *got.Newest() != *ix.Newest() {
		t.Fatalf("read %+v, %q, %v", got, data, err)
	}
	if _, _, err := readDir(dir, other); err == nil {
		t.Error("accepted another key's index")
	}
	if _, _, err := ReadDir(dir); err == nil {
		t.Error("accepted an index the catalog key didn't sign")
	}
	// Listed and signed, but not what this release ships.
	put(CatalogFile, []byte("old"))
	if _, _, err := readDir(dir, pub); err == nil {
		t.Error("accepted an older catalog under the newest version")
	}
	put(CatalogFile, []byte("new"))
	put(IndexFile, []byte(strings.Replace(string(text), `"serial":2`, `"serial":3`, 1)))
	if _, _, err := readDir(dir, pub); err == nil {
		t.Error("accepted a changed index")
	}
}

func TestAddRefusesReleasedVersion(t *testing.T) {
	ix, err := (*Index)(nil).Add("1.2.0", Requires{}, []byte("x"))
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range []string{"1.2.0", "1.1.9", "0.9.0", "1.3"} {
		if _, err := ix.Add(v, Requires{}, []byte("y")); err == nil {
			t.Errorf("released %s after 1.2.0", v)
		}
	}
}
