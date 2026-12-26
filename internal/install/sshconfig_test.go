package install

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestSSHIncludeArgs(t *testing.T) {
	for line, want := range map[string][]string{
		"Include a b":                  {"a", "b"},
		"  include=a":                  {"a"},
		"INCLUDE = \"x y\" z # c":      {"x y", "z"},
		"\tInclude\t~/.ssh/config.d/*": {"~/.ssh/config.d/*"},
	} {
		got, ok, err := sshIncludeArgs(line)
		require.NoError(t, err, line)
		require.True(t, ok, line)
		require.Equal(t, want, got, line)
	}
	for _, line := range []string{"", "# Include x", "Host x", "Includes x", "IdentityFile x"} {
		_, ok, err := sshIncludeArgs(line)
		require.NoError(t, err, line)
		require.False(t, ok, line)
	}
	_, _, err := sshIncludeArgs(`Include "x`)
	require.Error(t, err)
}

func TestSSHConfigInputs(t *testing.T) {
	setup := func(t *testing.T, files map[string]string) string {
		t.Helper()
		loc := filepath.Join(t.TempDir(), ".ssh")
		require.NoError(t, os.MkdirAll(loc, 0o700))
		for rel, content := range files {
			p := filepath.Join(loc, rel)
			require.NoError(t, os.MkdirAll(filepath.Dir(p), 0o700))
			require.NoError(t, os.WriteFile(p, []byte(content), 0o600))
		}
		return loc
	}
	t.Run("no config: made at install", func(t *testing.T) {
		got, err := sshConfigInputs(setup(t, nil))
		require.NoError(t, err)
		require.Equal(t, map[string]bool{"config": false}, got)
	})
	t.Run("includes inside the tree", func(t *testing.T) {
		loc := setup(t, map[string]string{
			"config":     "Include config.d/*\nInclude ~/.ssh/extra local\nHost x\n",
			"config.d/a": "Include nested\n",
			"extra":      "",
			"nested":     "",
		})
		got, err := sshConfigInputs(loc)
		require.NoError(t, err)
		require.Equal(t, map[string]bool{"config": false, "config.d": true, "config.d/a": false, "extra": false,
			"nested": false, "local": false}, got)
	})
	refused := map[string]map[string]string{
		"outside the tree":     {"config": "Include ~/.orbstack/ssh/config\n"},
		"absolute outside":     {"config": "Include /tmp/x\n"},
		"dotdot":               {"config": "Include ../x\n"},
		"token":                {"config": "Include %d/x\n"},
		"env":                  {"config": "Include ${HOME}/x\n"},
		"other user":           {"config": "Include ~root/x\n"},
		"glob in ~/.ssh":       {"config": "Include *.conf\n"},
		"glob over dirs":       {"config": "Include */config\n"},
		"nested outside":       {"config": "Include a\n", "a": "Include /etc/x\n"},
		"included glob escape": {"config": "Include d/*\n", "d/x": "Include ~/../x\n"},
	}
	for name, files := range refused {
		t.Run("refused: "+name, func(t *testing.T) {
			_, err := sshConfigInputs(setup(t, files))
			require.Error(t, err)
		})
	}
	t.Run("refused: config is a symlink", func(t *testing.T) {
		loc := setup(t, map[string]string{"real": ""})
		require.NoError(t, os.Symlink(filepath.Join(loc, "real"), filepath.Join(loc, "config")))
		_, err := sshConfigInputs(loc)
		require.Error(t, err)
	})
	t.Run("refused: hard-linked config", func(t *testing.T) {
		loc := setup(t, map[string]string{"config": ""})
		require.NoError(t, os.Link(filepath.Join(loc, "config"), filepath.Join(t.TempDir(), "x")))
		_, err := sshConfigInputs(loc)
		require.Error(t, err)
	})
	t.Run("refused: included dir is a symlink", func(t *testing.T) {
		loc := setup(t, map[string]string{"config": "Include d/*\n"})
		require.NoError(t, os.Symlink(t.TempDir(), filepath.Join(loc, "d")))
		_, err := sshConfigInputs(loc)
		require.Error(t, err)
	})
}

func TestSSHEntryNarrowsItsConfig(t *testing.T) {
	var ssh *CandidateDir
	for i := range Current().Entries() {
		if Current().Entries()[i].Name == "SSH client configuration and keys" {
			ssh = &Current().Entries()[i]
		}
	}
	require.NotNil(t, ssh)
	loc := filepath.Join(t.TempDir(), ".ssh")
	require.NoError(t, os.MkdirAll(filepath.Join(loc, "config.d"), 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(loc, "config"), []byte("Include config.d/*\n"), 0o600))
	allow := []BinaryRule{{Path: "/usr/bin/ssh", Events: []string{"READ", "WRITE", "MKNOD"}},
		{Path: "/usr/bin/ssh-keygen"}}
	got := map[string][]BinaryRule{}
	for _, n := range ssh.NarrowSectionsFor(loc, allow) {
		got[n.Path] = n.Allow
	}
	want := []BinaryRule{{Path: "/usr/bin/ssh", Events: []string{"READ"}}}
	require.Equal(t, map[string][]BinaryRule{filepath.Join(loc, "config"): want,
		filepath.Join(loc, "config.d"): want}, got)
}
