package forensics

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync"
	"unicode"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/Virgula0/app-listener/internal/forensics/doc"
	"github.com/Virgula0/app-listener/internal/forensics/report"
	"github.com/Virgula0/app-listener/internal/forensics/store"
	"github.com/Virgula0/app-listener/internal/forensics/view"
	"github.com/Virgula0/app-listener/internal/forensics/wire"
	"github.com/Virgula0/app-listener/internal/logging"
	"github.com/Virgula0/app-listener/internal/tui"
)

// maxNames bounds how many names of one kind are kept (findings: the newest).
const maxNames = 1000

// names is what the daemon's answers named so far, by the word a command's usage line has for it
// (DATASET, SNAPSHOT, MODEL, FINDING, EPISODE; kindRare has none). Completing never asks the daemon: it would mean a
// connection per key.
type names struct {
	mu sync.Mutex // analyze's views and jobs answer on their own goroutines
	by map[string][]tui.Choice
}

func newNames() *names { return &names{by: map[string][]tui.Choice{}} }

func (n *names) of(kind string) []tui.Choice {
	n.mu.Lock()
	defer n.mu.Unlock()
	return slices.Clone(n.by[kind])
}

// put adds text, or renews its help. A name with control characters is left out: it can't be shown
// as it is, nor typed.
func (n *names) put(kind, text, help string) {
	if text == "" || logging.SanitizeText(text) != text {
		return
	}
	c, list := tui.Choice{Text: text, Help: help}, n.by[kind]
	if i := slices.IndexFunc(list, func(o tui.Choice) bool { return o.Text == text }); i >= 0 {
		list[i] = c
		return
	}
	at := len(list)
	if kind == kindFinding {
		if i := slices.IndexFunc(list, func(o tui.Choice) bool { return newerFinding(text, o.Text) }); i >= 0 {
			at = i
		}
	}
	list = slices.Insert(list, at, c)
	n.by[kind] = list[:min(len(list), maxNames)]
}

// newerFinding compares two finding ids, which are positive and have no leading zeros.
func newerFinding(a, b string) bool {
	return len(a) > len(b) || (len(a) == len(b) && a > b)
}

func (n *names) drop(kind, text string) {
	n.by[kind] = slices.DeleteFunc(n.by[kind], func(o tui.Choice) bool { return o.Text == text })
}

// learn notes what resp, the answer to req, names.
func (n *names) learn(req *wire.Request, resp *wire.Response) {
	n.mu.Lock()
	defer n.mu.Unlock()
	switch req.Op {
	case wire.OpDatasetLs:
		n.by[kindDataset], n.by[kindSnapshot] = nil, nil
	case wire.OpModelLs:
		n.by[kindModel] = nil
	case wire.OpModelReview:
		n.by[kindRare] = nil
	case wire.OpDatasetRm:
		n.drop(kindDataset, req.Dataset)
	case wire.OpModelRm:
		n.drop(kindModel, req.Model)
	}
	for i := range resp.Datasets {
		n.dataset(&resp.Datasets[i])
	}
	if resp.Dataset != nil {
		n.dataset(resp.Dataset)
	}
	for i := range resp.Models {
		n.put(kindModel, resp.Models[i].Name, "of "+resp.Models[i].Card.Dataset)
	}
	if resp.Model != nil && req.Op != wire.OpModelRm {
		n.put(kindModel, resp.Model.Name, "of "+resp.Model.Card.Dataset)
	}
	n.findings(resp)
	for i := range resp.Rare {
		r := &resp.Rare[i]
		n.put(kindRare, r.Episode, strings.Join(r.Lineage, " > "))
		n.put(kindEpisode, r.Episode, strings.Join(r.Lineage, " > "))
	}
}

func (n *names) dataset(d *store.Dataset) {
	text := d.Config.Name
	if text == "" {
		text = d.ID
	}
	n.put(kindDataset, text, fmt.Sprintf("%s, segments: %d", d.Phase, d.Segments))
	n.put(kindSnapshot, d.Hash, "of "+text)
}

func (n *names) findings(resp *wire.Response) {
	fs := slices.Clone(resp.Findings)
	if resp.Finding != nil {
		fs = append(fs, resp.Finding)
	}
	for i := range resp.Groups {
		fs = append(fs, resp.Groups[i].Newest)
	}
	for _, f := range fs {
		if f == nil {
			continue
		}
		help := fmt.Sprintf("%-8s  %s", f.Severity, view.FindingTitle(f))
		n.put(kindFinding, strconv.FormatInt(f.ID, 10), help)
		n.put(kindEpisode, f.Episode.ID, help)
	}
}

const (
	kindDataset  = "DATASET"
	kindSnapshot = "SNAPSHOT"
	kindModel    = "MODEL"
	kindFinding  = "FINDING"
	kindEpisode  = "EPISODE"
	// kindRare is the episodes of the last model review: what a training can leave out.
	kindRare = "rare"
)

// flagKinds are the flags that take a name.
var flagKinds = map[string]string{flagDataset: kindDataset, flagFinding: kindFinding, flagBefore: kindFinding,
	flagExclude: kindRare}

// flagChoices are the flags that take one of a few values.
var flagChoices = map[string][]tui.Choice{
	flagSeverity: {{Text: string(doc.SeverityLow), Help: "everything"}, {Text: string(doc.SeverityMedium), Help: "and above"},
		{Text: string(doc.SeverityHigh), Help: "and above"}, {Text: string(doc.SeverityCritical)}},
	flagSource:  {{Text: string(doc.SourceRule)}, {Text: string(doc.SourceModel)}},
	flagVerdict: words(verdictUnmarked, string(doc.VerdictBenign), string(doc.VerdictMalicious), string(doc.VerdictIgnoreExe)),
	flagFormat: words(string(report.FormatHTML), string(report.FormatCSV), string(report.FormatJSON),
		string(report.FormatYAML)),
	flagAttacks: attackChoices(),
}

func words(texts ...string) []tui.Choice {
	out := make([]tui.Choice, len(texts))
	for i, t := range texts {
		out[i].Text = t
	}
	return out
}

func attackChoices() []tui.Choice {
	out := make([]tui.Choice, len(view.AttackChoices))
	for i, a := range view.AttackChoices {
		out[i] = tui.Choice{Text: a.Value, Help: a.Label}
	}
	return out
}

// completer completes the console's lines from the command tree itself: the subcommands, their flags,
// and the words of their usage lines.
type completer struct {
	root  *cobra.Command // only read, never run: cobra keeps flag values across runs
	names *names
}

func newCompleter(n *names) *completer {
	root := consoleTree()
	root.InitDefaultHelpCmd()
	return &completer{root: root, names: n}
}

// typedCommand is what a line says before the word being typed.
type typedCommand struct {
	cmd  *cobra.Command
	args int
	used map[string]bool
	// value is the flag whose value comes next.
	value *pflag.Flag
	help  bool
}

func (c *completer) parse(done []string) *typedCommand {
	t := &typedCommand{cmd: c.root, used: map[string]bool{}}
	if len(done) > 0 && done[0] == "help" {
		t.help, done = true, done[1:]
	}
	for _, w := range done {
		switch {
		case t.value != nil:
			t.value = nil
		case strings.HasPrefix(w, "-"):
			t.flag(w)
		default:
			if sub := subcommand(t.cmd, w); sub != nil && t.args == 0 {
				t.cmd = sub
			} else {
				t.args++
			}
		}
	}
	return t
}

func (t *typedCommand) flag(w string) {
	name, _, valued := strings.Cut(strings.TrimLeft(w, "-"), "=")
	f := t.cmd.Flags().Lookup(name)
	if f == nil && len(name) == 1 && !strings.HasPrefix(w, "--") {
		f = t.cmd.Flags().ShorthandLookup(name)
	}
	if f == nil {
		return
	}
	t.used[f.Name] = true
	if !valued && f.NoOptDefVal == "" {
		t.value = f
	}
}

func subcommand(c *cobra.Command, name string) *cobra.Command {
	for _, sub := range c.Commands() {
		if sub.Name() == name || sub.HasAlias(name) {
			return sub
		}
	}
	return nil
}

func (c *completer) complete(before string) tui.Completion {
	sc := scanLine(before)
	typed, start, word := sc.words, sc.start, ""
	if sc.open {
		typed, word = typed[:len(typed)-1], typed[len(typed)-1]
	}
	t := c.parse(bareArgs(typed))
	if name, value, ok := strings.Cut(word, "="); ok && t.value == nil && strings.HasPrefix(name, "--") {
		// Quotes in the word would move the value: leave those alone.
		if f := t.cmd.Flags().Lookup(name[2:]); f != nil && before[start:] == word {
			return matching(c.flagValues(f), value, start+len(name)+1, f.Usage)
		}
		return tui.Completion{From: start}
	}
	switch {
	case t.value != nil:
		return matching(c.flagValues(t.value), word, start, t.value.Usage)
	case t.help:
		return matching(subcommandChoices(t.cmd), word, start, t.cmd.Short)
	case strings.HasPrefix(word, "-"):
		return matching(t.flags(), word, start, usage(t.cmd))
	}
	choices := c.args(t)
	if t.args == 0 {
		choices = append(subcommandChoices(t.cmd), choices...)
	}
	if len(choices) == 0 && word == "" {
		choices = t.flags()
	}
	return matching(choices, word, start, usage(t.cmd))
}

// matching keeps the choices that go on from word, written as the line needs them.
func matching(choices []tui.Choice, word string, from int, hint string) tui.Completion {
	out := tui.Completion{From: from, Hint: hint}
	for _, ch := range choices {
		if strings.HasPrefix(ch.Text, word) {
			ch.Text = quoteWord(ch.Text)
			out.Choices = append(out.Choices, ch)
		}
	}
	return out
}

// usage is c's usage line, or what it is for if it only groups others.
func usage(c *cobra.Command) string {
	if !c.Runnable() {
		return c.Short
	}
	_, line, ok := strings.Cut(c.UseLine(), " ") // without the root's name
	if !ok {
		return ""
	}
	return line
}

func subcommandChoices(c *cobra.Command) []tui.Choice {
	var out []tui.Choice
	for _, sub := range c.Commands() {
		if sub.IsAvailableCommand() || sub.Name() == "help" {
			out = append(out, tui.Choice{Text: sub.Name(), Help: sub.Short})
		}
	}
	return out
}

func (t *typedCommand) flags() []tui.Choice {
	var out []tui.Choice
	t.cmd.Flags().VisitAll(func(f *pflag.Flag) {
		if _, repeatable := f.Value.(pflag.SliceValue); !f.Hidden && (repeatable || !t.used[f.Name]) {
			out = append(out, tui.Choice{Text: "--" + f.Name, Help: f.Usage})
		}
	})
	return out
}

func (c *completer) flagValues(f *pflag.Flag) []tui.Choice {
	if kind, ok := flagKinds[f.Name]; ok {
		return c.names.of(kind)
	}
	return flagChoices[f.Name]
}

// args are the values the next word of the command's usage line stands for: names of a kind
// ("DATASET|SNAPSHOT"), or the words themselves ("benign|malicious").
func (c *completer) args(t *typedCommand) []tui.Choice {
	fields := strings.Fields(t.cmd.Use)[1:]
	if t.args >= len(fields) || slices.ContainsFunc(fields[:t.args+1], func(f string) bool { return f[0] == '-' }) {
		return nil
	}
	var out []tui.Choice
	for alt := range strings.SplitSeq(fields[t.args], "|") {
		kind, _, _ := strings.Cut(alt, "[") // FINDING[,FINDING
		switch {
		case kind == "ID": // report finding ID, report episode ID
			out = append(out, c.names.of(strings.ToUpper(t.cmd.Name()))...)
		case strings.ToUpper(kind) == kind:
			out = append(out, c.names.of(kind)...)
		default:
			out = append(out, tui.Choice{Text: alt})
		}
	}
	return out
}

// quoteWord writes s as splitLine reads it back.
func quoteWord(s string) string {
	switch {
	case !strings.ContainsFunc(s, func(r rune) bool { return unicode.IsSpace(r) || strings.ContainsRune(`'"\`, r) }):
		return s
	case !strings.Contains(s, "'"):
		return "'" + s + "'"
	}
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(s) + `"`
}
