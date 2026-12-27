// Command catalogverify checks that a directory holds a signed catalog release: catalog.json,
// index.json and index.json.sig. It needs no eBPF bindings, so a release build can run it first.
package main

import (
	"fmt"
	"os"

	"github.com/Virgula0/app-listener/internal/catalog"
)

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: catalogverify <directory>")
		os.Exit(2)
	}
	ix, _, err := catalog.ReadDir(os.Args[1])
	if err != nil {
		fmt.Fprintln(os.Stderr, "catalogverify:", err)
		os.Exit(1)
	}
	fmt.Printf("catalog %s, serial %d: signed\n", ix.Newest().Version, ix.Serial)
}
