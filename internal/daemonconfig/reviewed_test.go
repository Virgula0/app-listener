package daemonconfig

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"

	ebpf "github.com/Virgula0/app-listener/internal/infrastructure"
)

func TestParseReviewed(t *testing.T) {
	read, stat := ebpf.EventRead, ebpf.EventStat
	for line, want := range map[string]*ReviewedLine{
		`# reviewed: "/usr/bin/git" none`:          {Path: "/usr/bin/git"},
		`#reviewed: "/usr/bin/git" none`:           {Path: "/usr/bin/git"},
		`# reviewed: "/opt/a b" READ,STAT`:         {Path: "/opt/a b", Events: []ebpf.EventType{read, stat}},
		`# reviewed: /usr/bin/git READ, STAT`:      {Path: "/usr/bin/git", Events: []ebpf.EventType{read, stat}},
		`# reviewed: "/usr/bin/git" READ,NONSENSE`: {Path: "/usr/bin/git", Events: []ebpf.EventType{read}},
		`# reviewed: "/usr/bin/git" NONSENSE`:      {Path: "/usr/bin/git"},
		`# reviewed: "/usr/bin/git"`:               {Path: "/usr/bin/git"}, // cut short: nothing granted
		`# reviewed: "/usr/bin/git`:                nil,
		`# reviewed: git none`:                     nil,
		`# reviewed by hand`:                       nil,
		`# reviewed:`:                              nil,
		`"/usr/bin/git" READ`:                      nil,
	} {
		got, ok := ParseReviewed(line)
		if ok != (want != nil) || ok && !reflect.DeepEqual(got, *want) {
			t.Errorf("%s = %+v, %v; want %+v", line, got, ok, want)
		}
		if want != nil {
			if back, ok := ParseReviewed(got.String()); !ok || !reflect.DeepEqual(back, got) {
				t.Errorf("%s doesn't read back: %q", line, got.String())
			}
		}
	}
}

func TestParseKeepsReviewedLines(t *testing.T) {
	root := t.TempDir()
	sub := filepath.Join(root, "nested")
	if err := os.Mkdir(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	cfg, err := Parse([]byte("# reviewed: \"/usr/bin/early\" none\n[watch \"" + root + "\"]\n" +
		"# reviewed: \"/usr/bin/git\" none\n/usr/bin/true\nscoped_binary \"" + sub + "\" /usr/bin/false\nneed_encryption: false\n"))
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Resources) != 2 {
		t.Fatalf("resources = %+v", cfg.Resources)
	}
	// A scope takes its parent's catalog patterns, so it needs its parent's reviews.
	for i := range cfg.Resources {
		if got := cfg.Resources[i].Reviewed; len(got) != 1 || got[0].Path != "/usr/bin/git" {
			t.Errorf("%s: reviewed = %+v", cfg.Resources[i].Path, got)
		}
	}
}
