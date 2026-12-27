package main

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Virgula0/app-listener/internal/install"
	"github.com/Virgula0/app-listener/internal/install/embeds"
)

func TestFirstRelease(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "in.json")
	if err := os.WriteFile(file, embeds.Catalog, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := run(io.Discard, file, "", dir); err != nil {
		t.Fatal(err)
	}
	index, err := os.ReadFile(filepath.Join(dir, "index.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(index), `"serial": 1`) || !strings.Contains(string(index), install.Current().Version()) {
		t.Errorf("index = %s", index)
	}
	if shipped, _ := os.ReadFile(filepath.Join(dir, "catalog.json")); !bytes.Equal(shipped, embeds.Catalog) {
		t.Error("the catalog's bytes changed")
	}
	// No signature there: an unsigned last release must not become the base of the next one.
	if err := run(io.Discard, file, dir, ""); err == nil {
		t.Error("took an unsigned previous release")
	}
}

func TestCompareRefusesAndShows(t *testing.T) {
	next, err := install.DecodeCatalog(bytes.Replace(embeds.Catalog, []byte(`"id": "aws"`), []byte(`"id": "aws2"`), 1))
	if err != nil {
		t.Fatal(err)
	}
	var out strings.Builder
	if err := compare(&out, embeds.Catalog, next); err == nil || !strings.Contains(err.Error(), "aws is gone") {
		t.Errorf("err = %v", err)
	}
	if !strings.Contains(out.String(), "\n- aws: ") || !strings.Contains(out.String(), "\n+ aws2: ") {
		t.Errorf("the change is not shown:\n%s", out.String())
	}
}
