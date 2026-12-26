package daemon

import (
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/Virgula0/app-listener/internal/daemonconfig"
	"github.com/Virgula0/app-listener/internal/install"
)

func TestLaunchRulesByPath(t *testing.T) {
	const pending = "/home/u/.local/bin/aws"
	cfg := &daemonconfig.Config{
		Resources: []daemonconfig.Resource{
			{Binaries: []daemonconfig.BinaryRule{
				{Path: "/opt/gh/2.80/gh-real", Link: "/home/u/.local/bin/gh"},
				{Path: "/usr/bin/ssh"},
				{Path: "/usr/bin/gh-helper", LibBinary: true},
			}},
			{PendingBinaries: []daemonconfig.BinaryRule{{Path: pending}}},
		},
		LaunchRules: []daemonconfig.LaunchRule{
			{Path: "/home/u/.local/bin/gh", Words: []string{"repo", "delete"}},
			{Path: "/usr/bin/ssh", Env: "SSH_ASKPASS"},
			{Path: "/usr/bin/nowhere", Words: []string{"x"}},
		},
	}
	got := launchRulesByPath(install.Current(), cfg)
	gh := got["/opt/gh/2.80/gh-real"]
	ghRules := len(install.Current().LaunchRules("gh"))
	if len(gh) != ghRules+1 || gh[ghRules].Words[0] != "repo" {
		t.Errorf("gh (via its link's name, plus the rule naming the link) = %+v", gh)
	}
	sshRules := len(install.Current().LaunchRules("ssh"))
	if ssh := got["/usr/bin/ssh"]; len(ssh) != sshRules+1 || ssh[0].Short == nil || ssh[sshRules].Env != "SSH_ASKPASS" {
		t.Errorf("ssh = %+v", ssh)
	}
	if want := install.Current().LaunchRules("aws"); len(want) == 0 || len(got[pending]) != len(want) {
		t.Errorf("a pending binary gets its catalog rules: %+v", got[pending])
	}
	if _, ok := got["/usr/bin/gh-helper"]; ok {
		t.Error("a lib_binary line is no whitelisted exe")
	}
	if len(got) != 3 {
		t.Errorf("binaries without rules are left out: %v", got)
	}
}

func TestAllowedEnvKeepsOnlyRootPlaced(t *testing.T) {
	cfg := &daemonconfig.Config{AllowEnv: []string{
		"SSL_CERT_FILE=/etc/passwd", "SSL_CERT_FILE=" + t.TempDir() + "/ca.pem", "SSL_CERT_DIR=/tmp",
	}}
	got := allowedEnv(install.Current(), cfg)
	for _, empty := range []string{"XUL_APP_FILE=", "SSH_AUTH_SOCK="} {
		if !slices.Contains(got, empty) {
			t.Errorf("%s (set by Firefox's or a login's own children) is not allowed: %v", empty, got)
		}
	}
	const tls = "NODE_TLS_REJECT_UNAUTHORIZED="
	if i := slices.IndexFunc(got, func(a string) bool { return strings.HasPrefix(a, tls) && a != tls+"1" }); i >= 0 {
		t.Errorf("a value that can turn TLS verification off is allowed: %s", got[i])
	}
	if !slices.Contains(got, tls+"1") {
		t.Errorf("TLS verification pinned on (install.ClaudePolicy) is refused: %v", got)
	}
	if !slices.Contains(got, "SSL_CERT_FILE=/etc/passwd") {
		t.Errorf("a root-placed allow_env is dropped: %v", got)
	}
	for _, a := range got {
		if strings.HasPrefix(a, "SSL_CERT_DIR=/tmp") || strings.Contains(a, os.TempDir()) {
			t.Errorf("a user-fillable path is allowed: %s", a)
		}
	}
}

// The inode's rules gather every spelling that names it, whichever section lists it first.
func TestLaunchRulesByPathMergesSpellings(t *testing.T) {
	cfg := &daemonconfig.Config{
		Resources: []daemonconfig.Resource{
			{Binaries: []daemonconfig.BinaryRule{{Path: "/opt/t/tool"}}},
			{Binaries: []daemonconfig.BinaryRule{{Path: "/opt/t/tool", Link: "/opt/t/gh"}}},
		},
		LaunchRules: []daemonconfig.LaunchRule{{Path: "/opt/t/gh", Words: []string{"--leak"}}},
	}
	tool := launchRulesByPath(install.Current(), cfg)["/opt/t/tool"]
	if !slices.ContainsFunc(tool, func(r daemonconfig.LaunchRule) bool { return slices.Equal(r.Words, []string{"--leak"}) }) {
		t.Errorf("the link's [launch_rules] line was dropped: %+v", tool)
	}
	if !slices.ContainsFunc(tool, func(r daemonconfig.LaunchRule) bool { return slices.Equal(r.Words, []string{"auth", "token"}) }) {
		t.Errorf("the link name's catalog rules were dropped: %+v", tool)
	}
}

func TestRefuseUnfitLaunchRules(t *testing.T) {
	cfg := &daemonconfig.Config{Resources: []daemonconfig.Resource{{Binaries: []daemonconfig.BinaryRule{{Path: "/usr/bin/gpg"}}}}}
	if err := refuseUnfitLaunchRules(install.Current(), cfg); err != nil {
		t.Fatalf("the catalog's gpg rules fit: %v", err)
	}
	for i := range 11 {
		cfg.LaunchRules = append(cfg.LaunchRules, daemonconfig.LaunchRule{Path: "/usr/bin/gpg",
			Words: []string{"--x" + strings.Repeat("y", i)}})
	}
	if err := refuseUnfitLaunchRules(install.Current(), cfg); err == nil || !strings.Contains(err.Error(), "/usr/bin/gpg") {
		t.Fatalf("17 argv rules must be refused, naming the binary: %v", err)
	}
}

func TestHomeEnvAllowsEachUsersOwnDirs(t *testing.T) {
	got := homeEnv([]install.User{{Name: "u", Home: "/home/u"}, {Name: "l", Home: "/home/" + strings.Repeat("l", 40)}})
	for _, want := range []string{"HOME=/home/u", "XDG_CONFIG_HOME=/home/u/.config", "XDG_DATA_HOME=/home/u/.local/share",
		"XDG_CACHE_HOME=/home/u/.cache", "HOME=/home/" + strings.Repeat("l", 40)} {
		if !slices.Contains(got, want) {
			t.Errorf("%s not allowed: %v", want, got)
		}
	}
	for _, a := range got {
		if len(a) > daemonconfig.MaxAllowEnvLen {
			t.Errorf("%s is longer than a launch rule key", a)
		}
	}
}

func TestAgentSocketEnvLeavesOutWhatDoesNotFit(t *testing.T) {
	short := "/run/user/1000/ssh-agent"
	mid := "/home/" + strings.Repeat("u", 26) + "/.gnupg" // its S.gpg-agent.ssh: 55 bytes
	long := "/home/" + strings.Repeat("u", 40) + "/.gnupg"
	cfg := &daemonconfig.Config{RuntimePaths: []string{short},
		Resources: []daemonconfig.Resource{{Path: mid}, {Path: long}}}
	paths := agentSocketPaths(install.Current(), cfg)
	if !slices.Equal(paths, []string{short + "/socket", mid + "/S.gpg-agent.ssh"}) {
		t.Fatalf("paths = %v: each one the guard's key holds, nothing longer", paths)
	}
	// An unlisted value is judged as a dial (the catalog's Dial rule), so a socket too long for an
	// allowed value only drops out of the list.
	env := agentSocketEnv(install.Current(), cfg)
	if !slices.Equal(env, []string{"SSH_AUTH_SOCK=", "SSH_AUTH_SOCK=" + short + "/socket"}) {
		t.Fatalf("env = %v", env)
	}
}
