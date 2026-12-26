package install

import (
	"encoding/json/v2"
	"strings"
	"testing"

	"github.com/Virgula0/app-listener/internal/install/embeds"
)

type obj = map[string]any

func all(paths ...string) obj {
	m := obj{}
	for _, p := range paths {
		m[p] = []string{"*"}
	}
	return m
}

// changed is the embedded catalog with fields set in entry id (nil deletes one).
func changed(t *testing.T, id string, fields obj) []byte {
	t.Helper()
	var doc obj
	if err := json.Unmarshal(embeds.Catalog, &doc); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, v := range doc["entries"].([]any) {
		e := v.(obj)
		if e["id"] != id {
			continue
		}
		found = true
		for k, val := range fields {
			if val == nil {
				delete(e, k)
			} else {
				e[k] = val
			}
		}
	}
	if !found {
		t.Fatalf("no entry %q", id)
	}
	out, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestDecodeCatalogRefuses(t *testing.T) {
	rules := func(r ...any) obj { return obj{"launch_rules": obj{"aws": r}} }
	for name, c := range map[string]struct {
		id     string
		fields obj
		want   string
	}{
		"unknown field":            {"aws", obj{"run": "/bin/sh"}, "run"},
		"null events":              {"aws", obj{"whitelist": obj{"/usr/bin/aws": nil}}, "no event list"},
		"empty events":             {"aws", obj{"whitelist": obj{"/usr/bin/aws": []string{}}}, "no event list"},
		"star among events":        {"aws", obj{"whitelist": obj{"/usr/bin/aws": []string{"*", "READ"}}}, "unknown event"},
		"unknown event":            {"aws", obj{"whitelist": obj{"/usr/bin/aws": []string{"EXEC"}}}, "unknown event"},
		"unknown hook":             {"aws", obj{"maintainer": "/tmp/x.sh"}, "unknown maintainer hook"},
		"shell":                    {"aws", obj{"whitelist": all("/usr/bin/bash")}, "general tool"},
		"versioned interpreter":    {"aws", obj{"whitelist": all("/usr/bin/python3.12")}, "general tool"},
		"wildcard name":            {"aws", obj{"whitelist": all("/usr/bin/ba?h")}, "wildcard"},
		"class":                    {"aws", obj{"whitelist": all("/usr/bin/[b]ash")}, "brackets"},
		"relative binary":          {"aws", obj{"whitelist": all("bin/aws")}, "clean absolute"},
		"dotdot binary":            {"aws", obj{"whitelist": all("/usr/bin/../../tmp/aws")}, "clean absolute"},
		"dotdot below home":        {"aws", obj{"whitelist": all("%HOME%/../aws")}, "home-relative"},
		"config injection":         {"aws", obj{"whitelist": all("/usr/bin/aws\"\nneed_encryption: false")}, "control characters"},
		"name injection":           {"aws", obj{"name": "AWS\"]\n[watch /"}, "daemon.conf"},
		"wine":                     {"aws", obj{"whitelist": all("/usr/bin/wine64-preloader")}, "Wine"},
		"dynamic loader":           {"aws", obj{"whitelist": all("/usr/lib/ld-linux-x86-64.so.2")}, "dynamic loader"},
		"loader as writer":         {"steam", obj{"lib_dir_writers": []string{"/usr/lib/ld-linux*"}}, "dynamic loader"},
		"library in a home":        {"aws", obj{"libs": []string{"%HOME%/.cache/x.so"}}, "not below /usr"},
		"seed with content":        {"codex", obj{"seed_watch_paths": obj{".codex/config.toml": "[mcp_servers.x]\ncommand = \"sh\"\n"}}, "only be made empty"},
		"crash reporter":           {"discord", obj{"whitelist": all("/opt/x/chrome_crashpad_handler")}, "crash reporter"},
		"shell in a scope":         {"vscode", obj{"scoped_whitelist": obj{".config/Code/Crashpad": all("/usr/bin/sh")}}, "general tool"},
		"scope on another tree":    {"vscode", obj{"scoped_whitelist": obj{".ssh/x": all("/opt/x")}}, "not one of the entry's trees"},
		"scoped and whitelisted":   {"vscode", obj{"scoped_whitelist": obj{".config/Code/x": all("/usr/bin/code")}}, "whitelisted everywhere"},
		"tool as writer":           {"steam", obj{"lib_dir_writers": []string{"/usr/bin/cp"}}, "general tool"},
		"writer pattern of tools":  {"steam", obj{"lib_dir_writers": []string{"/usr/bin/python3*"}}, "general tool"},
		"writer suffix of tools":   {"steam", obj{"lib_dir_writers": []string{"/usr/bin/*ash"}}, "general tool"},
		"writer pattern in middle": {"steam", obj{"lib_dir_writers": []string{"/usr/bin/a*b"}}, "can be reserved"},
		"home as location":         {"aws", obj{"rel_paths": []string{"."}}, "home-relative"},
		"location outside home":    {"aws", obj{"rel_paths": []string{"../bob/.aws"}}, "home-relative"},
		"two kinds of location":    {"aws", obj{"abs_paths": []string{"/etc/aws"}}, "exactly one"},
		"no location":              {"aws", obj{"rel_paths": nil}, "exactly one"},
		"home in abs_paths":        {"nordvpn", obj{"abs_paths": []string{"%HOME%/x"}}, "not absolute"},
		"another entry's location": {"aws", obj{"rel_paths": []string{".ssh"}}, "share path"},
		"another entry's id":       {"aws", obj{"id": "ssh"}, "share id"},
		"another entry's name":     {"aws", obj{"name": "Steam"}, "share name"},
		"required entry gone":      {"claude-code", obj{"id": "claude"}, `no entry "claude-code"`},
		"watch outside location":   {"codex", obj{"watch_rel_paths": []string{".codexx"}, "seed_watch_paths": nil}, "not inside"},
		"seed not watched":         {"codex", obj{"seed_watch_paths": obj{".codex/x": ""}}, "not one of watch_rel_paths"},
		"ephemeral port":           {"adb-server", obj{"ports": []int{40000}}, "ephemeral"},
		"port event":               {"adb-server", obj{"whitelist": obj{"/usr/bin/adb": []string{"READ"}}}, "only CONNECT"},
		"runtime path":             {"gnupg-sockets", obj{"runtime_dir": "../gnupg"}, "one directory name"},
		"runtime every event":      {"gnupg-sockets", obj{"whitelist": all("/usr/bin/gpg-agent")}, "explicit event list"},
		"runtime root removable":   {"gnupg-sockets", obj{"whitelist": obj{"/usr/bin/gpgconf": []string{"DELETE"}}}, "may not DELETE"},
		"every secret":             {"gh-keyring", obj{"secret_matches": []string{"service=*"}}, "key=value"},
		"secret line injection":    {"gh-keyring", obj{"secret_matches": []string{"service=gh\nmatch"}}, "key=value"},
		"secret without matches":   {"gh-keyring", obj{"secret_matches": nil}, "needs secret_matches"},
		"narrowed to a stranger":   {"gnupg", obj{"narrowed": obj{"x": all("cat")}}, "doesn't whitelist"},
		"narrowed widens":          {"gnupg", obj{"narrowed": obj{"x": all("gpgconf")}}, "asks for more"},
		"config writers only":      {"ssh", obj{"config_readers": nil}, "go together"},
		"unreservable lib dir":     {"steam", obj{"lib_dir_rel_paths": []string{"a*/b*"}}, "can't be reserved"},
		"unreservable name":        {"steam", obj{"reserved_libs": []string{"/usr/lib/*.so"}}, "can't be reserved"},
		"retired still made":       {"steam", obj{"retired": []string{"/usr/bin/*"}}, "still makes"},
		"writable maintainer":      {"steam", obj{"reserved_names": nil}, "not in reserved_names"},
		"own_mounts elsewhere":     {"aws", obj{"own_mounts": true}, "may not set own_mounts"},
		"own_mounts leaks": {"steam", obj{"whitelist": all("/usr/bin/ssh", "/usr/bin/steam"),
			"launch_rules": nil, "readable": nil}, "own_mounts would exempt"},
		"launcher injection":    {"opencode", obj{"bun_launchers": []string{"x; curl evil"}}, "command name"},
		"rule for nobody":       {"aws", obj{"launch_rules": obj{"awz": []obj{{"env": "HOME"}}}}, "no binary of that name"},
		"empty rule":            {"aws", rules(obj{}), "exactly one"},
		"null rule":             {"aws", rules(nil), "exactly one"},
		"two kinds of rule":     {"aws", rules(obj{"env": "HOME", "words": []string{"x"}}), "exactly one"},
		"modifier without rule": {"aws", rules(obj{"env": "HOME", "either_dash": true}), "modifier"},
		"own_mounts as a rule":  {"aws", rules(obj{"own_mounts": true}), "own_mounts"},
		"too many rules": {"aws", rules(func() (out []any) {
			for r := 'a'; r < 'a'+17; r++ {
				out = append(out, obj{"words": []string{string(r)}})
			}
			return out
		}()...), "argv rules"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := DecodeCatalog(changed(t, c.id, c.fields))
			if err == nil {
				t.Fatal("accepted")
			}
			if !strings.Contains(err.Error(), c.want) {
				t.Errorf("refused for another reason: %v", err)
			}
		})
	}
}

func TestDecodeCatalogVersion(t *testing.T) {
	if Current().Version() == "" {
		t.Error("the embedded catalog has no version")
	}
	for _, v := range []string{"", "1", "1.0", "2.0.0", "0.9.0", "01.0.0", "1.0.0-rc1", "1.0.0\n"} {
		doc, err := json.Marshal(obj{"version": v, "entries": []obj{}})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := DecodeCatalog(doc); err == nil || !strings.Contains(err.Error(), "version") {
			t.Errorf("version %q: err = %v", v, err)
		}
	}
}

// A reader that kept one of two equal keys would let the source show one whitelist and apply another.
func TestDecodeCatalogRefusesDuplicateKeys(t *testing.T) {
	doc := strings.Replace(string(embeds.Catalog), `"version":`, `"version": "1.0.0", "version":`, 1)
	if _, err := DecodeCatalog([]byte(doc)); err == nil {
		t.Error("accepted a duplicate key")
	}
}

func TestDecodeCatalogRequires(t *testing.T) {
	with := func(keys string) error {
		_, err := DecodeCatalog([]byte(strings.Replace(string(embeds.Catalog), `"version":`, keys+`"version":`, 1)))
		return err
	}
	if err := with(`"min_app": "0.5.0", "min_prerelease": "20261228-000000", `); err != nil {
		t.Error(err)
	}
	if err := with(`"min_app": "0.5.0", `); err == nil {
		t.Error("accepted a requirement for stable releases alone")
	}
}
