// Package report renders one doc.Finding as html, csv, json or yaml. Every format is built from
// the same document, so no two of them can state different things (issue #139 task 1.16).
package report

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/Virgula0/app-listener/internal/forensics/doc"
	"github.com/Virgula0/app-listener/internal/safeio"
)

// Format is a report output format.
type Format string

const (
	FormatHTML Format = "html"
	FormatCSV  Format = "csv"
	FormatJSON Format = "json"
	FormatYAML Format = "yaml"
)

// ParseFormat maps a --format value to a Format.
func ParseFormat(s string) (Format, error) {
	switch f := Format(s); f {
	case FormatHTML, FormatCSV, FormatJSON, FormatYAML:
		return f, nil
	}
	return "", fmt.Errorf("unknown report format %q (html, csv, json, yaml)", s)
}

// Render renders f in format. A zero Schema is stamped with doc.SchemaVersion; any other version
// is refused, since this renderer would mislabel it.
func Render(f *doc.Finding, format Format) ([]byte, error) {
	if f == nil {
		return nil, errors.New("report: no finding")
	}
	if err := checkSchema("finding", f.Schema); err != nil {
		return nil, err
	}
	c := *f
	c.Schema = doc.SchemaVersion
	switch format {
	case FormatJSON:
		return renderJSON(&c)
	case FormatYAML:
		return renderYAML(&c, "# app-listener forensics finding\n")
	case FormatCSV:
		return renderCSV(&c)
	case FormatHTML:
		return renderHTML(&c)
	}
	return nil, fmt.Errorf("unknown report format %q", format)
}

// checkSchema refuses a document of another version, which this renderer would mislabel.
func checkSchema(what string, schema int) error {
	if schema != 0 && schema != doc.SchemaVersion {
		return fmt.Errorf("report: %s schema %d, renderer knows %d", what, schema, doc.SchemaVersion)
	}
	return nil
}

func renderJSON(v any) ([]byte, error) {
	out, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(out, '\n'), nil
}

// WriteFile renders f and atomically writes it to path, mode 0600 (a report discloses protected
// paths), chowned to uid/gid when both are >= 0. No component of path may be a symlink: the
// caller runs as root over a folder the user may control.
func WriteFile(path string, f *doc.Finding, format Format, uid, gid int) error {
	data, err := Render(f, format)
	if err != nil {
		return err
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return err
	}
	dir, name := filepath.Split(abs)
	if name == "" || name == "." || name == ".." {
		return fmt.Errorf("report: %q names no file", path)
	}
	root, err := unix.Open("/", unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	var comps []string
	for c := range strings.SplitSeq(dir, string(os.PathSeparator)) {
		if c != "" {
			comps = append(comps, c)
		}
	}
	dirFD, err := safeio.DescendNoFollow(root, comps, false, 0)
	defer unix.Close(dirFD)
	if err != nil {
		return err
	}
	return safeio.AtomicWriteAt(dirFD, name, "."+name+".tmp", data, 0o600, uid, gid)
}
