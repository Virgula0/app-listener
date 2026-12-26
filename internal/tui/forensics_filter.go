package tui

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/Virgula0/app-listener/internal/forensics"
	"github.com/Virgula0/app-listener/internal/forensics/doc"
	"github.com/Virgula0/app-listener/internal/forensics/view"
)

const filterHelp = "severity=low|medium|high|critical source=rule|model exe=DEV:INO resource=NAME " +
	"verdict=benign|malicious|ignore-exe|unmarked"

// parseFindingsFilter reads "key=value ..." (filterHelp); an empty text clears every filter. The
// exe is a dev:ino key: a name or path would not identify a binary.
func parseFindingsFilter(text string) (view.Filter, error) {
	var f view.Filter
	for field := range strings.FieldsSeq(text) {
		k, v, ok := strings.Cut(field, "=")
		if !ok || v == "" {
			return view.Filter{}, fmt.Errorf("bad filter %q: want %s", field, filterHelp)
		}
		if err := setFilter(&f, k, v); err != nil {
			return view.Filter{}, err
		}
	}
	return f, nil
}

func setFilter(f *view.Filter, k, v string) error {
	switch k {
	case "severity":
		switch s := doc.Severity(v); s {
		case doc.SeverityLow, doc.SeverityMedium, doc.SeverityHigh, doc.SeverityCritical:
			f.Severity = s
			return nil
		}
	case "source":
		switch s := doc.Source(v); s {
		case doc.SourceRule, doc.SourceModel:
			f.Source = s
			return nil
		}
	case "exe":
		key, err := parseInodeKey(v)
		if err == nil {
			f.Exe = key
		}
		return err
	case "resource":
		f.Resource = v
		return nil
	case "verdict":
		vd := doc.Verdict(v)
		if v == verdictUnmarked {
			vd = doc.VerdictNone
		}
		switch vd {
		case doc.VerdictNone, doc.VerdictBenign, doc.VerdictMalicious, doc.VerdictIgnoreExe:
			f.Verdict = &vd
			return nil
		}
	default:
		return fmt.Errorf("unknown filter %q: want %s", k, filterHelp)
	}
	return fmt.Errorf("bad %s %q: want %s", k, v, filterHelp)
}

func parseInodeKey(s string) (forensics.InodeKey, error) {
	dev, ino, ok := strings.Cut(s, ":")
	d, err1 := strconv.ParseUint(dev, 10, 64)
	i, err2 := strconv.ParseUint(ino, 10, 64)
	if !ok || err1 != nil || err2 != nil || (d == 0 && i == 0) {
		return forensics.InodeKey{}, fmt.Errorf("bad exe %q: want the executable's DEV:INO, e.g. 259:1838", s)
	}
	return forensics.InodeKey{Dev: d, Ino: i}, nil
}
