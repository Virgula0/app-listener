// Command catalogrelease is what the catalog repository's CI runs on a compiled catalog: app-listener's
// own checks, the rules against the last release, and the list of what changed since. With -out it
// also writes the release's catalog.json and index.json, which that CI then signs.
//
//	catalogrelease [-prev DIR] [-out DIR] catalog.json
//
// -prev holds the last release's three files; without it this is the first release. A version that is
// already released writes nothing.
package main

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/Virgula0/app-listener/internal/catalog"
	"github.com/Virgula0/app-listener/internal/install"
)

func main() {
	prev := flag.String("prev", "", "directory of the last release's catalog.json, index.json and index.json.sig")
	out := flag.String("out", "", "write the release's catalog.json and index.json here")
	flag.Parse()
	if flag.NArg() != 1 {
		fmt.Fprintln(flag.CommandLine.Output(), "usage: catalogrelease [-prev DIR] [-out DIR] catalog.json")
		os.Exit(2)
	}
	if err := run(os.Stdout, flag.Arg(0), *prev, *out); err != nil {
		fmt.Fprintln(os.Stderr, "catalogrelease:", err)
		os.Exit(1)
	}
}

func run(w io.Writer, file, prevDir, outDir string) error {
	data, err := os.ReadFile(file)
	if err != nil {
		return err
	}
	next, err := install.DecodeCatalog(data)
	if err != nil {
		return err
	}
	var index *catalog.Index
	if prevDir == "" {
		fmt.Fprintf(w, "catalog %s: the first release, %d entries\n", next.Version(), len(next.Entries()))
	} else {
		var last []byte
		if index, last, err = catalog.ReadDir(prevDir); err != nil {
			return err
		}
		err = compare(w, last, next)
		if err != nil {
			return err
		}
		if next.Version() == index.Newest().Version {
			return nil
		}
	}
	// Even without -out: it refuses a version that is not above every released one.
	index, err = index.Add(next.Version(), next.Requires(), data)
	if err != nil || outDir == "" {
		return err
	}
	return write(outDir, index, data)
}

// compare prints what next changes since the released catalog last, then checks it may follow it.
func compare(w io.Writer, last []byte, next *install.Catalog) error {
	prev, err := install.DecodeCatalog(last)
	if err != nil {
		return fmt.Errorf("the last release: %w", err)
	}
	diff, err := next.Diff(prev)
	if err != nil {
		return err
	}
	fmt.Fprintf(w, "catalog %s -> %s: %d changes\n", prev.Version(), next.Version(), len(diff))
	for _, l := range diff {
		fmt.Fprintln(w, l)
	}
	return install.CheckSuccessor(prev, next)
}

func write(dir string, index *catalog.Index, data []byte) error {
	text, err := json.Marshal(index, jsontext.WithIndent(" "))
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, catalog.CatalogFile), data, 0o600); err != nil { //nolint:gosec // the caller's own -out
		return err
	}
	return os.WriteFile(filepath.Join(dir, catalog.IndexFile), append(text, '\n'), 0o600) //nolint:gosec // as above
}
