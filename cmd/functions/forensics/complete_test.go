package forensics

import (
	"strconv"
	"testing"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/require"

	"github.com/Virgula0/app-listener/internal/forensics/doc"
	"github.com/Virgula0/app-listener/internal/forensics/graph"
	"github.com/Virgula0/app-listener/internal/forensics/report"
	"github.com/Virgula0/app-listener/internal/forensics/store"
	"github.com/Virgula0/app-listener/internal/forensics/wire"
)

func knownNames() *names {
	n := newNames()
	n.learn(&wire.Request{Op: wire.OpDatasetLs}, &wire.Response{Datasets: []store.Dataset{
		{ID: "id1", Hash: "abc123", Config: store.DatasetConfig{Name: "laptop"}},
		{ID: "id2", Config: store.DatasetConfig{Name: "my desk"}},
		{ID: "id3", Config: store.DatasetConfig{Name: "bad\x1bname"}},
	}})
	n.learn(&wire.Request{Op: wire.OpModelLs}, &wire.Response{Models: []wire.ModelRow{
		{ModelInfo: store.ModelInfo{Name: "laptop-1"}}}})
	n.learn(&wire.Request{Op: wire.OpFindingsLs}, &wire.Response{Findings: []*doc.Finding{
		{ID: 9, Episode: graph.Episode{ID: "ep9"}}, {ID: 12, Episode: graph.Episode{ID: "ep12"}}, nil}})
	n.learn(&wire.Request{Op: wire.OpModelReview}, &wire.Response{Rare: []wire.Rare{{Episode: "rare1"}}})
	return n
}

func TestCompleter(t *testing.T) {
	c := newCompleter(knownNames())
	for line, want := range map[string][]string{
		"da":                                {"dataset"},
		"c":                                 {"clear"},
		"cons":                              nil,
		"dataset b":                         {"baseline"},
		"sudo app-listener forensics mod":   {"model"},
		"dataset stats ":                    {"laptop", "'my desk'"},
		"dataset stats my":                  {"'my desk'"},
		"dataset stats 'my d":               {"'my desk'"},
		"dataset rm laptop ":                nil,
		"dataset start ":                    {"--retention", "--baseline-max"},
		"model review ":                     {"laptop", "'my desk'", "abc123"},
		"model load ":                       {"laptop-1"},
		"model train laptop --exclude ":     {"rare1"},
		"model train laptop --exclude r --": {"--attacks", "--exclude", "--name"},
		"model train laptop --attacks=s":    {"scripted"},
		"findings ls --severity ":           {"low", "medium", "high", "critical"},
		"findings ls --severity high --se":  nil,
		"findings ls --dataset la":          {"laptop"},
		"findings ls --since ":              nil,
		"findings ls --all --g":             {"--group"},
		"findings ls --nonsense x":          nil,
		"verdict ":                          {"12", "9"},
		"verdict 12 ":                       {"benign", "malicious", "ignore-exe", "unmarked"},
		"verdict 12 m":                      {"malicious"},
		"suggest ":                          {"apply", "12", "9"},
		"suggest apply 1":                   {"12"},
		"report finding ":                   {"12", "9"},
		"report episode ":                   {"ep9", "ep12", "rare1"},
		"report episode ep9 --dataset ":     {"laptop", "'my desk'"},
		"report finding 12 -o x --format h": {"html"},
		"report finding 12 -o ":             nil,
		"help mod":                          {"model"},
		"help model tr":                     {"train"},
		"nonsense ":                         nil,
	} {
		got := []string{}
		comp := c.complete(line)
		for _, ch := range comp.Choices {
			got = append(got, ch.Text)
		}
		require.ElementsMatch(t, want, got, "%q", line)
		require.LessOrEqual(t, comp.From, len(line))
	}
	require.Equal(t, len("model train x --attacks="), c.complete("model train x --attacks=s").From)
	require.Equal(t, len("dataset stats "), c.complete("dataset stats 'my d").From, "the open quote stays")
	require.Equal(t, "dataset start NAME [flags]", c.complete("dataset start ").Hint)
}

// The value lists stand beside the parsers: each must be taken.
func TestCompleter_ValuesParse(t *testing.T) {
	for _, c := range flagChoices[flagSeverity] {
		_, err := parseSeverity(c.Text)
		require.NoError(t, err)
	}
	for _, c := range flagChoices[flagVerdict] {
		_, err := parseVerdict(c.Text)
		require.NoError(t, err)
	}
	for _, c := range flagChoices[flagFormat] {
		_, err := report.ParseFormat(c.Text)
		require.NoError(t, err)
	}
	known := map[string]bool{}
	var walk func(c *cobra.Command)
	walk = func(c *cobra.Command) {
		for name := range flagChoices {
			known[name] = known[name] || c.Flags().Lookup(name) != nil
		}
		for _, sub := range c.Commands() {
			walk(sub)
		}
	}
	walk(newTree())
	for name, ok := range known {
		require.True(t, ok, "no command has --%s", name)
	}
}

func TestQuoteWord_ReadsBack(t *testing.T) {
	for _, s := range []string{"a", "a b", "it's", `a "b" 'c' \d`, "nb\u00a0sp", `\`} {
		got, err := splitLine("x " + quoteWord(s))
		require.NoError(t, err)
		require.Equal(t, []string{"x", s}, got)
	}
}

func TestNames(t *testing.T) {
	n := knownNames()
	n.learn(&wire.Request{Op: wire.OpDatasetRm, Dataset: "laptop"}, &wire.Response{})
	n.learn(&wire.Request{Op: wire.OpModelRm, Model: "laptop-1"},
		&wire.Response{Model: &store.ModelInfo{Name: "laptop-1"}})
	n.learn(&wire.Request{Op: wire.OpDatasetStart}, &wire.Response{Dataset: &store.Dataset{ID: "id4"}})
	require.Empty(t, n.of(kindModel))
	var got []string
	for _, c := range n.of(kindDataset) {
		got = append(got, c.Text)
	}
	require.Equal(t, []string{"my desk", "id4"}, got)

	fs := make([]*doc.Finding, 0, maxNames)
	for i := range maxNames {
		fs = append(fs, &doc.Finding{ID: int64(i + 100)})
	}
	n.learn(&wire.Request{Op: wire.OpFindingsLs}, &wire.Response{Findings: fs})
	ids := n.of(kindFinding)
	require.Len(t, ids, maxNames)
	require.Equal(t, strconv.Itoa(maxNames+99), ids[0].Text)
	require.Equal(t, "100", ids[maxNames-1].Text, "kept an old finding over a new one")
}
