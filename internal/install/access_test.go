package install

import (
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/Virgula0/app-listener/internal/daemonconfig"
)

func TestAccessRulesCoverEveryField(t *testing.T) {
	typ := reflect.TypeFor[CandidateDir]()
	fields := map[string]bool{}
	for i := range typ.NumField() {
		name, _, _ := strings.Cut(typ.Field(i).Tag.Get("json"), ",")
		fields[name] = true
		if accessRules[name] == nil {
			t.Errorf("%s: say in accessRules what a change of it allows", name)
		}
	}
	for name := range accessRules {
		if !fields[name] {
			t.Errorf("accessRules has %q, no such field", name)
		}
	}
	// A FieldByName typo would panic only once a catalog changes that field.
	for _, rule := range accessRules {
		rule(&CandidateDir{}, &CandidateDir{})
	}
}

func TestAccessChanges(t *testing.T) {
	users := []User{{Name: "u", Home: "/home/u"}}
	section := func(path string) *daemonconfig.Config {
		return &daemonconfig.Config{Resources: []daemonconfig.Resource{{Path: path}}}
	}
	aws, other := section("/home/u/.aws"), section("/home/u/.other")
	base := obj{"whitelist": obj{"/usr/bin/aws": []string{"READ", "WRITE"}, "/opt/*/aws": []string{"*"}},
		"launch_rules": obj{"aws": []obj{{"env": "X"}}}, "retired": []string{"/old/aws"},
		"reserved_names": []string{"%HOME%/.aws-in/a"}, "lib_dir_writers": []string{"/usr/bin/w"},
		"lib_dir_rel_paths": []string{".aws-libs"}}
	with := func(fields obj) *Catalog {
		all := obj{}
		for _, m := range []obj{base, fields} {
			for k, v := range m {
				all[k] = v
			}
		}
		return decode(t, changed(t, "aws", all))
	}
	wl := func(p string, events ...string) obj {
		return obj{"whitelist": obj{"/usr/bin/aws": []string{"READ", "WRITE"}, "/opt/*/aws": []string{"*"}, p: events}}
	}
	prev := with(nil)
	for name, c := range map[string]struct {
		cfg  *daemonconfig.Config
		next obj
		want string // "" = applies alone
	}{
		"same":                   {aws, nil, ""},
		"line added":             {aws, wl("/usr/bin/aws2", "READ"), "/usr/bin/aws2 may READ"},
		"line added, unguarded":  {other, wl("/usr/bin/aws2", "READ"), ""},
		"event added":            {aws, wl("/usr/bin/aws", "READ", "WRITE", "DELETE"), "/usr/bin/aws may READ,WRITE,DELETE"},
		"every event":            {aws, wl("/usr/bin/aws", "*"), "/usr/bin/aws may do everything"},
		"event removed":          {aws, wl("/usr/bin/aws", "READ"), ""},
		"pattern already within": {aws, wl("/opt/v1/aws", "READ"), ""},
		"pattern widened":        {aws, wl("/opt/*/*/aws", "READ"), "/opt/*/*/aws may READ"},
		"line removed":           {aws, obj{"whitelist": obj{"/opt/*/aws": []string{"*"}}}, ""},
		"line retired":           {aws, obj{"retired": []string{"/old/aws", "/older/aws"}}, ""},
		"retired dropped":        {aws, obj{"retired": nil}, "/old/aws is no longer refused"},
		"name reserved":          {aws, obj{"reserved_names": []string{"%HOME%/.aws-in/a", "%HOME%/.aws-in/b"}}, ""},
		"name released":          {aws, obj{"reserved_names": nil}, "any program may write %HOME%/.aws-in/a"},
		"library writer added":   {aws, obj{"lib_dir_writers": []string{"/usr/bin/w", "/usr/bin/w2"}}, "/usr/bin/w2 may write its libraries"},
		"library writer of READ,WRITE": {aws, obj{"lib_dir_writers": []string{"/usr/bin/w", "/usr/bin/aws"}},
			"/usr/bin/aws may write its libraries"},
		"library writer dropped": {aws, obj{"lib_dir_writers": nil}, ""},
		"library allowed":        {aws, obj{"libs": []string{"/usr/lib/l.so"}}, "Libs changes"},
		"location added":         {aws, obj{"rel_paths": []string{".aws", ".aws2"}}, "RelPaths changes"},
		"location of a manual section": {other, obj{"rel_paths": []string{".aws", ".other"}},
			"now sets the whitelist of /home/u/.other"},
		"launch rule added":              {aws, obj{"launch_rules": obj{"aws": []obj{{"env": "X"}, {"env": "Y"}}}}, ""},
		"launch rule dropped":            {aws, obj{"launch_rules": nil}, "launch rule dropped: X"},
		"launch rule dropped, unguarded": {other, obj{"launch_rules": nil}, "launch rule dropped: X"},
		"option letters added": {aws, obj{"launch_rules": obj{"aws": []obj{{"env": "X"},
			{"short": obj{"deny": "a", "args": "b"}}}}}, "short option rule changed"},
	} {
		t.Run(name, func(t *testing.T) {
			got := AccessChanges(prev, with(c.next), c.cfg, users)
			switch {
			case c.want == "" && len(got) != 0:
				t.Errorf("needs a yes: %q", got)
			case c.want != "" && !slices.ContainsFunc(got, func(l string) bool { return strings.Contains(l, c.want) }):
				t.Errorf("changes %q, want %q", got, c.want)
			}
		})
	}
}

func TestAccessChangesAgentSocket(t *testing.T) {
	prev := Current()
	i := slices.IndexFunc(prev.Entries(), func(e CandidateDir) bool { return e.AgentSocket != "" && e.IsRuntime() })
	if i < 0 {
		t.Skip("no runtime entry with an agent socket")
	}
	e := prev.Entries()[i]
	cfg := &daemonconfig.Config{RuntimePaths: []string{"/run/user/1000/" + e.RuntimeDir}}
	next := decode(t, changed(t, e.ID, obj{"agent_socket": e.AgentSocket + "2"}))
	if got := AccessChanges(prev, next, cfg, nil); len(got) != 2 || !strings.Contains(got[0], "ssh may hand its keys") {
		t.Errorf("changes = %q", got)
	}
}

func TestAccessChangesAgentSocketDropped(t *testing.T) {
	prev := Current()
	for _, e := range prev.Entries() {
		if e.AgentSocket == "" || !e.IsRuntime() {
			continue
		}
		cfg := &daemonconfig.Config{RuntimePaths: []string{"/run/user/1000/" + e.RuntimeDir}}
		got := AccessChanges(prev, decode(t, changed(t, e.ID, obj{"agent_socket": nil})), cfg, nil)
		if !slices.ContainsFunc(got, func(l string) bool { return strings.Contains(l, "no longer only for ssh agents") }) {
			t.Errorf("%s: changes = %q", e.ID, got)
		}
	}
}

func TestTightenedOnlyRestricts(t *testing.T) {
	prev := decode(t, changed(t, "aws", obj{"whitelist": all("/usr/bin/aws"), "launch_rules": obj{"aws": []obj{{"env": "X"}}},
		"reserved_libs": nil}))
	next := decode(t, changed(t, "aws", obj{"whitelist": all("/usr/bin/aws", "%HOME%/aws/*/aws2"),
		"launch_rules":   obj{"aws": []obj{{"env": "Y"}}, "aws2": []obj{{"env": "Z"}}},
		"reserved_names": []string{"%HOME%/.aws-in/a"}, "reserved_libs": []string{"%HOME%/aws/lib*"}}))
	got := prev.Tightened(next)
	if n := len(got.LaunchRules("aws")); n != 2 {
		t.Errorf("%d rules for aws, want the old one and the new one", n)
	}
	if n := len(got.LaunchRules("aws2")); n != 1 {
		t.Errorf("%d rules for aws2", n)
	}
	e := got.Entry("aws")
	if !slices.Contains(e.ReservedNames, "%HOME%/.aws-in/a") || len(e.TrustGlobs("u", "/home/u")) != 1 {
		t.Errorf("the new names are not reserved: %+v", e)
	}
	if len(e.ReservedLibs) != 0 {
		t.Errorf("libraries are loadable early: %v", e.ReservedLibs)
	}
	if old := prev.Entry("aws"); len(old.Whitelist) != 1 || len(old.ReservedNames) != 0 {
		t.Errorf("the running catalog changed: %+v", old)
	}
}

func TestRollbackDropsWhatOnlyTheNewerCatalogAdmits(t *testing.T) {
	bin, home := t.TempDir(), t.TempDir()
	section := filepath.Join(home, ".aws")
	if err := os.Mkdir(section, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"aws", "aws2", "mine"} {
		if err := os.WriteFile(filepath.Join(bin, name), []byte("x"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	at := func(name string) string { return filepath.Join(bin, name) }
	older := decode(t, changed(t, "aws", obj{"whitelist": all(at("aws")), "launch_rules": nil}))
	newer := decode(t, changed(t, "aws", obj{"whitelist": all(at("aws"), at("aws2")), "launch_rules": nil}))
	text := "[watch " + section + "]\nneed_encryption: false\n" + at("aws") + "\n" + at("aws2") + "\n" + at("mine") + "\n"
	cfg, err := daemonconfig.Parse([]byte(text))
	if err != nil {
		t.Fatal(err)
	}
	for leaving, want := range map[*Catalog][]string{nil: {"aws", "aws2", "mine"}, newer: {"aws", "mine"}} {
		got, _, err := older.Refresh(text, cfg, []User{{Name: "u", Home: home}}, RefreshOptions{Live: true, KeepExisting: true, Leaving: leaving,
			Scan: func(_ *daemonconfig.Resource, expand func() []BinaryRule) ([]BinaryRule, bool, error) {
				return expand(), false, nil
			}})
		if err != nil {
			t.Fatal(err)
		}
		for _, name := range []string{"aws", "aws2", "mine"} {
			if has := strings.Contains(got, `"`+at(name)+`"`); has != slices.Contains(want, name) {
				t.Errorf("rollback %v: %s listed: %v\n%s", leaving != nil, name, has, got)
			}
		}
	}
}

// A catalog names a harmless path; what is there decides.
func TestCatalogMatchThatResolvesToARunnerIsRefused(t *testing.T) {
	dir := t.TempDir()
	for name, target := range map[string]string{"editor": "/usr/bin/vim", "ld": "ld-linux-x86-64.so.2", "aws": ""} {
		file := filepath.Join(dir, name)
		if target != "" {
			real := filepath.Join(dir, filepath.Base(target))
			if err := os.Symlink(real, file); err != nil {
				t.Fatal(err)
			}
			file = real
		}
		if err := os.WriteFile(file, []byte("x"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := RefusedBinary(filepath.Join(dir, name)); (err != nil) != (target != "") {
			t.Errorf("%s -> %s: %v", name, target, err)
		}
	}
}
