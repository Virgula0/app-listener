package features

import (
	"flag"
	"os"
	"path/filepath"
	"testing"
)

var update = flag.Bool("update", false, "rewrite testdata/schema-v2.golden")

// A changed schema must bump SchemaVersion and get a new golden: a model trained on older vectors
// would silently read the wrong columns otherwise.
func TestFeatures_SchemaStable(t *testing.T) {
	golden := filepath.Join("testdata", "schema-v2.golden")
	got := Describe()
	if *update {
		if err := os.WriteFile(golden, []byte(got), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(golden)
	if err != nil {
		t.Fatal(err)
	}
	if got != string(want) {
		t.Fatalf("schema v%d changed: bump SchemaVersion and regenerate the golden\n got:\n%s\nwant:\n%s",
			SchemaVersion, got, want)
	}
	if SchemaVersion != 2 {
		t.Fatalf("SchemaVersion = %d, want 2 (golden is v2)", SchemaVersion)
	}
}

func TestFeatures_SchemaNamesUnique(t *testing.T) {
	seen := map[string]bool{}
	for _, f := range Schema {
		if seen[f.Name] {
			t.Fatalf("duplicate feature %q", f.Name)
		}
		seen[f.Name] = true
		if Index(f.Name) < 0 {
			t.Fatalf("Index(%q) < 0", f.Name)
		}
	}
	if Index("nope") != -1 {
		t.Fatal("Index of an unknown name must be -1")
	}
}
