package install

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Virgula0/app-listener/internal/daemonconfig"
	"github.com/Virgula0/app-listener/internal/forensics/doc"
)

// reviewedVault is a discord section listing bins, with the lines given.
func reviewedVault(t *testing.T, names ...string) (home, root string, bins []string) {
	t.Helper()
	home, dir := t.TempDir(), t.TempDir()
	root = filepath.Join(home, ".config", "discord")
	if err := os.MkdirAll(root, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, n := range names {
		p := filepath.Join(dir, n)
		if err := os.WriteFile(p, []byte("\x7fELF"+n), 0o755); err != nil {
			t.Fatal(err)
		}
		bins = append(bins, p)
	}
	return home, root, bins
}

// refreshWith refreshes a section with body, its catalog expanding to fresh.
func refreshWith(t *testing.T, home, root, body string, keep bool, fresh ...BinaryRule) string {
	t.Helper()
	conf := "[watch \"" + root + "\"]\n" + body + "need_encryption: false\n"
	cfg, err := daemonconfig.Parse([]byte(conf))
	if err != nil {
		t.Fatal(err)
	}
	text, _, err := Current().Refresh(conf, cfg, []User{{Name: "u", Home: home}}, RefreshOptions{Live: true, KeepExisting: keep,
		Scan: func(*daemonconfig.Resource, func() []BinaryRule) ([]BinaryRule, bool, error) {
			return fresh, false, nil
		}})
	if err != nil {
		t.Fatal(err)
	}
	return text
}

// lineOf is the section line of bin ("" none).
func lineOf(text, bin string) string {
	for l := range strings.SplitSeq(text, "\n") {
		if strings.HasPrefix(l, `"`+bin+`"`) {
			return strings.TrimSpace(strings.TrimPrefix(l, `"`+bin+`"`)) + "."
		}
	}
	return ""
}

func TestRefresh_KeepsReviewedLine(t *testing.T) {
	home, root, b := reviewedVault(t, "kept", "removed", "limited", "gone-limited", "opened")
	all := make([]BinaryRule, len(b))
	for i := range b {
		all[i] = BinaryRule{Path: b[i]}
	}
	all[3].Events = []string{"READ", "WRITE", "DELETE"}
	body := `# reviewed: "` + b[1] + "\" none\n# reviewed: \"" + b[2] + "\" READ,STAT\n# reviewed: \"" + b[3] +
		"\" READ,STAT\n# reviewed: \"" + b[4] + "\" none\n" +
		`"` + b[0] + "\"\n\"" + b[2] + "\" READ,STAT\n\"" + b[4] + "\"\n"
	want := map[string]string{
		b[0]: ".", b[1]: "", b[2]: "READ,STAT.",
		b[3]: "READ.", // its line is not there now: back only as far as reviewed and the catalog agree
		b[4]: ".",     // written back by hand after the review: the config's word is the last one
	}
	for _, keep := range []bool{true, false} {
		text := body
		for range 2 { // the marks survive their own refresh
			text = refreshWith(t, home, root, text, keep, all...)
			for bin, w := range want {
				if got := lineOf(text, bin); got != w {
					t.Errorf("keep %v: line of %s = %q, want %q\n%s", keep, filepath.Base(bin), got, w, text)
				}
			}
			_, text, _ = strings.Cut(text, "\n")
			text = strings.ReplaceAll(text, "need_encryption: false\n", "")
		}
	}
}

// Marks between the whitelist lines, where the refresh rewrites, are not lost.
func TestRefresh_KeepsMarksAmongLines(t *testing.T) {
	home, root, b := reviewedVault(t, "a", "b", "c")
	mark := `# reviewed: "` + b[1] + `" none`
	text := refreshWith(t, home, root, `"`+b[0]+"\"\n"+mark+"\n\""+b[2]+"\"\n", true,
		BinaryRule{Path: b[0]}, BinaryRule{Path: b[1]}, BinaryRule{Path: b[2]})
	if lineOf(text, b[1]) != "" || strings.Count(text, mark) != 1 {
		t.Errorf("the review was lost:\n%s", text)
	}
}

func TestSuggest_OnlyNarrows(t *testing.T) {
	_, root, b := reviewedVault(t, "git", "ssh", "cat")
	other := t.TempDir()
	conf := "# mine\n[watch \"" + root + "\"]\nneed_encryption: false\n# keep this\n  \"" + b[0] + "\"\n" + b[1] +
		" READ,WRITE,STAT\n\n[watch \"" + other + "\"]\nneed_encryption: false\n\"" + b[0] + "\"\n\"" + b[2] + "\"\n"
	apply := func(edits ...doc.RuleEdit) (string, error) { return RestrictLines(conf, edits) }

	got, err := apply(doc.RuleEdit{Section: root, Line: b[0]})
	want := strings.Replace(strings.Replace(conf, "  \""+b[0]+"\"\n", "", 1), "\"]\n",
		"\"]\n# reviewed: \""+b[0]+"\" none\n", 1)
	if err != nil || got != want {
		t.Errorf("removing: %v\n%s\nwant\n%s", err, got, want)
	}
	got, err = apply(doc.RuleEdit{Section: root, Line: b[0], Events: []string{"READ", "STAT"}})
	want = strings.Replace(strings.Replace(conf, "  \""+b[0]+"\"\n", "  \""+b[0]+"\" READ,STAT\n", 1), "\"]\n",
		"\"]\n# reviewed: \""+b[0]+"\" READ,STAT\n", 1)
	if err != nil || got != want {
		t.Errorf("limiting: %v\n%s\nwant\n%s", err, got, want)
	}
	// Limiting it further replaces the first mark.
	got, err = RestrictLines(got, []doc.RuleEdit{{Section: root, Line: b[0], Events: []string{"STAT"}}})
	if err != nil || strings.Count(got, "# reviewed:") != 1 || !strings.Contains(got, "\" STAT\n") {
		t.Errorf("limiting again: %v\n%s", err, got)
	}

	for name, edits := range map[string][]doc.RuleEdit{
		"nothing":                 {},
		"an unknown section":      {{Section: "/nowhere", Line: b[0]}},
		"a line it doesn't have":  {{Section: root, Line: b[2]}},
		"an event it hasn't":      {{Section: root, Line: b[1], Events: []string{"READ", "DELETE"}}},
		"the events it has":       {{Section: root, Line: b[1], Events: []string{"READ", "WRITE"}}},
		"an unknown event":        {{Section: root, Line: b[0], Events: []string{"READ", "NONSENSE"}}},
		"an injected event":       {{Section: root, Line: b[0], Events: []string{"READ\n/usr/bin/evil"}}},
		"an injected line":        {{Section: root, Line: b[0] + "\"\n\"/usr/bin/evil"}},
		"the section's last line": {{Section: root, Line: b[0]}, {Section: root, Line: b[1]}},
		"one good, one bad":       {{Section: root, Line: b[0]}, {Section: other, Line: b[1]}},
		"one good, one wider":     {{Section: root, Line: b[0]}, {Section: root, Line: b[1], Events: []string{"READ", "DELETE"}}},
	} {
		if got, err := apply(edits...); err == nil {
			t.Errorf("%s was accepted:\n%s", name, got)
		}
	}
}

// grantsLess judges the text itself, however it was made.
func TestGrantsLess(t *testing.T) {
	_, root, b := reviewedVault(t, "git", "ssh")
	head, git, ssh := "[watch \""+root+"\"]\n", b[0]+" READ\n", b[1]+"\n"
	before := head + "need_encryption: false\n" + git + ssh
	if err := grantsLess(before, head+"need_encryption: false\n"+ssh); err != nil {
		t.Errorf("a removed line: %v", err)
	}
	for name, after := range map[string]string{
		"another line added":  head + "need_encryption: false\n" + ssh + "/usr/bin/evil\n",
		"a line swapped":      head + "need_encryption: false\n" + "/usr/bin/evil\n" + ssh,
		"encryption changed":  head + ssh,
		"the section gone":    "",
		"a block added":       head + "need_encryption: false\n" + ssh + "[inspectors]\n/usr/bin/evil\n",
		"it doesn't parse":    head + "need_encryption: false\n" + b[1] + " NONSENSE\n",
		"only a comment more": before + "# x\n",
	} {
		if grantsLess(before, after) == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}
