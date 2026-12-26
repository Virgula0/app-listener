package forensics

import (
	"slices"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/require"
)

func subNames(c *cobra.Command) []string {
	var out []string
	for _, s := range c.Commands() {
		out = append(out, s.Name())
	}
	slices.Sort(out)
	return out
}

func find(t *testing.T, root *cobra.Command, path ...string) *cobra.Command {
	t.Helper()
	c, rest, err := root.Find(path)
	require.NoError(t, err)
	require.Empty(t, rest)
	require.Equal(t, path[len(path)-1], c.Name())
	return c
}

func TestForensicsCmd_Tree(t *testing.T) {
	root := newTree()
	require.Equal(t, "forensics", root.Name())
	require.Equal(t, []string{"analyze", "console", "dataset", "findings", "model", "report", "suggest", "verdict"}, subNames(root))
	require.Equal(t, []string{"baseline", "ls", "resume", "rm", "start", "stats", "stop"}, subNames(find(t, root, "dataset")))
	require.Equal(t, []string{"restart", "stop"}, subNames(find(t, root, "dataset", "baseline")))
	require.Equal(t, []string{"ls"}, subNames(find(t, root, "findings")))
	require.Equal(t, []string{"apply"}, subNames(find(t, root, "suggest")))
	require.Equal(t, []string{"dataset", "episode", "finding"}, subNames(find(t, root, "report")))
	require.Equal(t, []string{"load", "ls", "review", "rm", "train", "unload"}, subNames(find(t, root, "model")))

	args := []struct {
		path []string
		ok   [][]string
		bad  [][]string
	}{
		{[]string{"dataset", "start"}, [][]string{{"laptop"}}, [][]string{nil, {""}, {" "}, {"a", "b"}}},
		{[]string{"dataset", "stop"}, [][]string{nil}, [][]string{{"x"}}},
		{[]string{"dataset", "baseline", "stop"}, [][]string{nil}, [][]string{{"x"}}},
		{[]string{"dataset", "baseline", "restart"}, [][]string{nil}, [][]string{{"x"}}},
		{[]string{"dataset", "resume"}, [][]string{{"abc"}}, [][]string{nil, {"a", "b"}}},
		{[]string{"dataset", "ls"}, [][]string{nil}, [][]string{{"x"}}},
		{[]string{"dataset", "rm"}, [][]string{{"abc"}}, [][]string{nil, {""}, {"a", "b"}}},
		{[]string{"model", "review"}, [][]string{{"abc"}}, [][]string{nil, {"a", "b"}}},
		{[]string{"model", "train"}, [][]string{{"abc"}}, [][]string{nil, {"a", "b"}}},
		{[]string{"model", "ls"}, [][]string{nil}, [][]string{{"x"}}},
		{[]string{"model", "load"}, [][]string{{"laptop"}}, [][]string{nil, {""}, {"a", "b"}}},
		{[]string{"model", "unload"}, [][]string{{"laptop"}}, [][]string{nil, {""}, {"a", "b"}}},
		{[]string{"model", "rm"}, [][]string{{"laptop"}}, [][]string{nil, {""}, {"a", "b"}}},
		{[]string{"findings", "ls"}, [][]string{nil}, [][]string{{"x"}}},
		{
			[]string{"verdict"},
			[][]string{
				{"7", "benign"}, {"7", "malicious"}, {"7", "ignore-exe"}, {"7", "unmarked"},
				{"211..218", "benign"}, {"211,213,214", "malicious"}, {"211,213..215", "ignore-exe"},
			},
			[][]string{
				nil, {"7"}, {"7", "evil"}, {"x", "benign"}, {"0", "benign"}, {"-3", "benign"}, {"7", ""},
				{"218..211", "benign"}, {"211,", "benign"}, {"211..212..213", "benign"}, {"1..10001", "benign"},
			},
		},
		{[]string{"report", "finding"}, [][]string{{"12"}}, [][]string{nil, {"x"}, {"0"}, {"1", "2"}}},
		{[]string{"report", "episode"}, [][]string{{"boot:1:2#3"}}, [][]string{nil, {"a", "b"}}},
		{[]string{"report", "dataset"}, [][]string{{"abc"}}, [][]string{nil, {"a", "b"}}},
	}
	for _, a := range args {
		c := find(t, root, a.path...)
		for _, ok := range a.ok {
			require.NoError(t, c.Args(c, ok), "%v %q", a.path, ok)
		}
		for _, bad := range a.bad {
			require.Error(t, c.Args(c, bad), "%v %q", a.path, bad)
		}
	}

	flags := map[string][]string{
		"dataset start":  {"retention", "baseline-max"},
		"findings ls":    {"since", "severity", "dataset", "source", "verdict", "limit", "all", "before", "group"},
		"model review":   {"top"},
		"model train":    {"name", "exclude", "attacks"},
		"report finding": {"format", "output"},
		"report episode": {"format", "output", "dataset"},
		"report dataset": {"format", "output"},
	}
	for path, names := range flags {
		c := find(t, root, strings.Fields(path)...)
		for _, n := range names {
			require.NotNil(t, c.Flags().Lookup(n), "%s --%s", path, n)
		}
	}
	require.Equal(t, "o", find(t, root, "report", "finding").Flags().Lookup("output").Shorthand)
	for _, path := range []string{"report finding", "report episode", "report dataset"} {
		c := find(t, root, strings.Fields(path)...)
		for _, n := range []string{"format", "output"} {
			require.Equal(t, []string{"true"}, c.Flags().Lookup(n).Annotations[cobra.BashCompOneRequiredFlag],
				"%s --%s required", path, n)
		}
	}
	require.Equal(t, []string{"true"},
		find(t, root, "report", "episode").Flags().Lookup("dataset").Annotations[cobra.BashCompOneRequiredFlag])
}
