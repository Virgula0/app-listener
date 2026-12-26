package install

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Virgula0/app-listener/internal/daemonconfig"
)

func decode(t *testing.T, data []byte) *Catalog {
	t.Helper()
	c, err := DecodeCatalog(data)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestCheckSuccessor(t *testing.T) {
	ev := func(paths ...string) obj { return all(paths...) }
	old := func(fields obj) *Catalog { return decode(t, changed(t, "aws", fields)) }
	base := obj{"whitelist": ev("/usr/bin/aws", "/opt/aws/*/aws"), "launch_rules": obj{"aws": []obj{{"env": "HOME"}, {"env": "X"}}},
		"retired": []string{"%HOME%/old/aws"}}
	with := func(fields obj) obj {
		out := obj{}
		for k, v := range base {
			out[k] = v
		}
		for k, v := range fields {
			out[k] = v
		}
		return out
	}
	for name, c := range map[string]struct {
		next obj
		want string // "" = accepted
	}{
		"same":                  {obj{}, ""},
		"line added":            {obj{"whitelist": ev("/usr/bin/aws", "/opt/aws/*/aws", "/usr/local/bin/aws")}, ""},
		"line dropped":          {obj{"whitelist": ev("/usr/bin/aws")}, "dropped /opt/aws/*/aws: list it in retired"},
		"line retired":          {obj{"whitelist": ev("/usr/bin/aws"), "retired": []string{"%HOME%/old/aws", "/opt/aws/*/aws"}}, ""},
		"line widened":          {obj{"whitelist": ev("/usr/bin/aws", "/opt/*/*/aws")}, ""},
		"line narrowed":         {obj{"whitelist": ev("/usr/bin/aws", "/opt/aws/v?/aws")}, "dropped /opt/aws/*/aws"},
		"moved to writers":      {obj{"whitelist": ev("/usr/bin/aws"), "lib_dir_writers": []string{"/opt/aws/*/aws"}}, "moved from whitelist"},
		"retired dropped":       {obj{"retired": nil}, "retired dropped %HOME%/old/aws"},
		"retired allowed again": {obj{"retired": nil, "whitelist": ev("/usr/bin/aws", "/opt/aws/*/aws", "%HOME%/old/aws")}, ""},
		"renamed":               {obj{"name": "Amazon"}, "a name never changes"},
		"new id":                {obj{"id": "aws2"}, "aws is gone"},
		"location dropped":      {obj{"rel_paths": []string{".aws2"}}, "no longer has path .aws"},
		"rule dropped":          {obj{"launch_rules": obj{"aws": []obj{{"env": "HOME"}}}}, ""},
		"removed":               {obj{"removed": "unsafe"}, ""},
		"removed, rule dropped": {obj{"removed": "unsafe", "launch_rules": obj{"aws": []obj{{"env": "HOME"}}}}, "keeps its launch rules"},
	} {
		t.Run(name, func(t *testing.T) {
			err := CheckSuccessor(old(base), old(with(c.next)))
			switch {
			case c.want == "" && err != nil:
				t.Errorf("refused: %v", err)
			case c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)):
				t.Errorf("err = %v, want %q", err, c.want)
			}
		})
	}
}

func TestCheckSuccessorKeepsServices(t *testing.T) {
	next := decode(t, changed(t, "nordvpn", obj{"services": nil}))
	if err := CheckSuccessor(Current(), next); err == nil || !strings.Contains(err.Error(), "services") {
		t.Errorf("err = %v", err)
	}
}

func TestRemovedNeedsAnEntryCodeDoesNotUse(t *testing.T) {
	if _, err := DecodeCatalog(changed(t, idFirefox, obj{"removed": "x"})); err == nil {
		t.Error("removed an entry the browser policy finds by id")
	}
}

// Hiding a removed entry from Discover would hand its live vault policies to the orphan cleanup.
func TestRemovedEntryIsKnownButNotOffered(t *testing.T) {
	home := t.TempDir()
	aws := filepath.Join(home, ".aws")
	if err := os.Mkdir(aws, 0o700); err != nil {
		t.Fatal(err)
	}
	users := []User{{Name: "u", Home: home}}
	cat := decode(t, changed(t, "aws", obj{"removed": "unsafe"}))
	has := func(cands []Candidate) bool {
		return slices.ContainsFunc(cands, func(c Candidate) bool { return c.Path == aws })
	}
	guarded := func(p string) bool { return p == aws }
	none := func(string) bool { return false }
	if !has(cat.DiscoverForUsers(users)) {
		t.Error("not discovered")
	}
	if e, _ := cat.ResolveEntry(aws, users); e == nil {
		t.Error("a configured section no longer resolves")
	}
	if has(cat.Offers(users, none)) {
		t.Error("offered to a host without it")
	}
	if !has(cat.Offers(users, guarded)) {
		t.Error("a host that guards it would lose the section on a wizard re-run")
	}
	if !has(Current().Offers(users, none)) {
		t.Error("the same entry, not removed, is not offered")
	}
}

func TestCatalogDiffShowsEveryField(t *testing.T) {
	next := decode(t, changed(t, "aws", obj{"whitelist": obj{"/usr/bin/aws": []string{"READ"}, "/opt/aws": []string{"*"}},
		"retired": []string{"/usr/local/bin/old"}, "removed": "gone"}))
	diff, err := next.Diff(decode(t, changed(t, "aws", obj{"whitelist": all("/usr/bin/aws"), "launch_rules": nil})))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"- aws: whitelist /usr/bin/aws every event",
		`+ aws: whitelist /usr/bin/aws "READ"`,
		"+ aws: whitelist /opt/aws every event",
		`+ aws: retired "/usr/local/bin/old"`,
		`+ aws: removed "gone"`,
	} {
		if !slices.Contains(diff, want) {
			t.Errorf("no line %q in %q", want, diff)
		}
	}
	if same, _ := Current().Diff(Current()); len(same) != 0 {
		t.Errorf("a catalog differs from itself: %q", same)
	}
}

func TestLaunchRuleDiff(t *testing.T) {
	one := func(rules ...daemonconfig.LaunchRule) *Catalog {
		c, err := NewCatalog([]CandidateDir{{ID: "x", LaunchRules: map[string][]daemonconfig.LaunchRule{"x": rules}}})
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	diff, err := one(deny("a")).Diff(one(deny("a"), deny("b")))
	if err != nil || len(diff) != 1 || !strings.HasPrefix(diff[0], "- x: launch_rules x ") || !strings.Contains(diff[0], `"b"`) {
		t.Errorf("diff = %q, %v", diff, err)
	}
}
