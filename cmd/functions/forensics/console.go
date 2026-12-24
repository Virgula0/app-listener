package forensics

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"slices"
	"strings"
	"sync"
	"unicode"

	"github.com/charmbracelet/x/term"
	"github.com/spf13/cobra"

	"github.com/Virgula0/app-listener/cmd/functions/editprotected"
	"github.com/Virgula0/app-listener/internal/forensics"
	"github.com/Virgula0/app-listener/internal/forensics/view"
	"github.com/Virgula0/app-listener/internal/forensics/wire"
	"github.com/Virgula0/app-listener/internal/logging"
	"github.com/Virgula0/app-listener/internal/tui"
)

const consoleName = "console"

func init() { register(newConsoleCmd) }

func newConsoleCmd() *cobra.Command {
	return &cobra.Command{
		Use:   consoleName,
		Short: "Ask the password once and run any number of forensics commands",
		Long: `Open a prompt that takes the other forensics subcommands, without the
"sudo app-listener forensics" in front, and asks the edit-protected password only
once. Each command still authenticates to the daemon on a connection of its own.
Tab completes commands, flags and the names the daemon has listed so far; "clear"
erases the terminal, its scrollback too.

The password stays in this process's memory only: another terminal, or a command
outside the console, asks for it. The console closes after 10 minutes without a
key (a running command counts as use), on "exit" or on Ctrl-D. Ctrl-C stops the
running command and comes back to the prompt.`,
		Example: `  sudo app-listener forensics console
  forensics> dataset ls
  forensics> findings ls --severity high
  forensics> verdict 12 benign`,
		Args: cobra.NoArgs,
		RunE: runConsole,
	}
}

var (
	errInterrupted = errors.New("interrupted")
	errLeave       = errors.New("leave the console")
)

// consoleTree is the commands a console takes: the others of `forensics`, and its own.
func consoleTree() *cobra.Command {
	root := newTree()
	for _, sub := range root.Commands() {
		if sub.Name() == consoleName {
			root.RemoveCommand(sub)
		}
	}
	root.Args = nil // cobra names an unknown command only without one
	root.CompletionOptions.DisableDefaultCmd = true
	root.AddCommand(
		&cobra.Command{Use: "clear", Short: "Erase the terminal and its scrollback", Args: cobra.NoArgs,
			RunE: func(*cobra.Command, []string) error { return ui.clear() }},
		&cobra.Command{Use: "exit", Aliases: []string{"quit"}, Short: "Leave the console", Args: cobra.NoArgs,
			RunE: func(*cobra.Command, []string) error { return errLeave }},
	)
	return root
}

// console is what one `forensics console` keeps between its commands.
type console struct {
	dialDaemon func(password string) (session, error)
	names      *names

	mu          sync.Mutex
	open        []session // the running command's
	interrupted bool
}

func runConsole(cmd *cobra.Command, _ []string) error {
	if err := gate(); err != nil {
		return err
	}
	password, err := sys.password()
	if err != nil {
		return err
	}
	s, err := sys.dial(password) // a wrong password ends here, not at the first command
	if err != nil {
		return err
	}
	outside := sys
	defer func() { sys = outside }()
	c := &console{dialDaemon: outside.dial, names: newNames()}
	c.greet(cmd.OutOrStdout(), &learner{session: s, names: c.names})
	_ = s.Close()
	sys.password = func() (string, error) { return password, nil }
	sys.dial = c.dial
	return c.loop(cmd)
}

// learner notes the names in a session's answers for the completion.
type learner struct {
	session
	names *names
}

func (l *learner) Do(req *wire.Request) (*wire.Response, error) {
	resp, err := l.session.Do(req)
	if err == nil {
		l.names.learn(req, resp)
	}
	return resp, err
}

func (l *learner) DoProgress(req *wire.Request, onProgress func(forensics.Progress)) (*wire.Response, error) {
	resp, err := l.session.DoProgress(req, onProgress)
	if err == nil {
		l.names.learn(req, resp)
	}
	return resp, err
}

// greet shows what the daemon is doing. An answer that fails shows as such: the console opens anyway.
func (c *console) greet(out io.Writer, s session) {
	questions := []struct {
		label string
		req   *wire.Request
		text  func(*wire.Response) string
	}{
		{"dataset", &wire.Request{Op: wire.OpDatasetLs}, datasetSummary},
		{"model", &wire.Request{Op: wire.OpModelLs}, modelSummary},
		{"findings", &wire.Request{Op: wire.OpFindingsLs, Limit: defaultListLimit}, findingsSummary},
	}
	rows := make([]tui.BannerRow, 0, len(questions))
	for _, q := range questions {
		var text string
		if resp, err := s.Do(q.req); err != nil {
			text = "unknown: " + err.Error()
		} else {
			text = q.text(resp)
		}
		rows = append(rows, tui.BannerRow{Label: q.label, Value: text})
	}
	width := 0
	if f, ok := out.(*os.File); ok {
		width, _, _ = term.GetSize(f.Fd()) // 0 when it isn't a terminal
	}
	fmt.Fprintln(out, tui.Banner(out, width, "app-listener forensics", rows))
	fmt.Fprintln(out, `Type a forensics command, "help" for the list, "exit" to leave.`)
}

func datasetSummary(resp *wire.Response) string {
	for i := range resp.Datasets {
		if d := &resp.Datasets[i]; resp.Active != nil && resp.Active.Dataset == d.ID {
			return fmt.Sprintf("%s  %s, %s", datasetLabel(d), datasetStatus(d, resp.Active), d.Phase)
		}
	}
	return fmt.Sprintf("none collecting, %d stored", len(resp.Datasets))
}

func modelSummary(resp *wire.Response) string {
	for i := range resp.Models {
		if m := &resp.Models[i]; m.Loaded {
			return m.Name + "  " + m.State
		}
	}
	return fmt.Sprintf("none loaded, %d stored", len(resp.Models))
}

func findingsSummary(resp *wire.Response) string {
	if len(resp.Findings) == 0 {
		return "none"
	}
	return view.FindingSummary(len(resp.Findings), resp.Tally)
}

func (c *console) loop(cmd *cobra.Command) error {
	var history []string
	complete := newCompleter(c.names).complete
	for {
		line, err := ui.line(&tui.LineOptions{Prompt: "forensics> ", History: history, Idle: view.NewIdle(sys.now),
			Complete: complete})
		switch {
		case errors.Is(err, io.EOF):
			return nil
		case errors.Is(err, tui.ErrLineIdle):
			return errIdle
		case err != nil:
			return err
		}
		if line = strings.TrimSpace(line); line == "" {
			continue
		}
		if len(history) == 0 || history[len(history)-1] != line {
			history = append(history, line)
		}
		args, err := splitLine(line)
		if err == nil {
			if args = bareArgs(args); len(args) == 0 {
				continue
			}
			err = c.run(cmd, args)
		}
		if errors.Is(err, errLeave) {
			return nil
		}
		if errors.Is(err, errIdle) || errors.Is(err, editprotected.ErrForensicsAuth) {
			return err // unattended, or the password changed: don't try the old one again
		}
		if err != nil {
			stderr := cmd.ErrOrStderr()
			fmt.Fprintln(stderr, tui.ErrorText(stderr, "error:")+" "+logging.SanitizeText(err.Error()))
		}
	}
}

// run runs one command. Ctrl-C drops its connection, as it would outside the console; a second one
// ends the console.
func (c *console) run(cmd *cobra.Command, args []string) error {
	c.mu.Lock()
	c.open, c.interrupted = nil, false
	c.mu.Unlock()
	sigs, done := make(chan os.Signal, 1), make(chan struct{})
	signal.Notify(sigs, os.Interrupt)
	defer signal.Stop(sigs)
	defer close(done)
	go func() {
		select {
		case <-sigs:
			signal.Stop(sigs)
			c.interrupt()
		case <-done:
		}
	}()

	root := consoleTree()
	root.SilenceErrors, root.SilenceUsage = true, true
	out := cmd.OutOrStdout()
	if useColor(out) {
		p := tui.NewPainter(out)
		defer p.Flush()
		out = p
	}
	root.SetOut(out)
	root.SetErr(cmd.ErrOrStderr())
	root.SetArgs(args)
	err := root.Execute()

	c.mu.Lock()
	defer c.mu.Unlock()
	if err != nil && c.interrupted {
		return errInterrupted
	}
	return err
}

func (c *console) dial(password string) (session, error) {
	s, err := c.dialDaemon(password)
	if err != nil {
		return nil, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.interrupted {
		_ = s.Close()
		return nil, errInterrupted
	}
	c.open = append(c.open, s)
	return &learner{session: s, names: c.names}, nil
}

func (c *console) interrupt() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.interrupted = true
	for _, s := range c.open {
		s.Abort()
	}
}

// bareArgs drops the front of a pasted full command.
func bareArgs(args []string) []string {
	for _, w := range []string{"sudo", "app-listener", "forensics"} {
		if len(args) > 0 && args[0] == w {
			args = args[1:]
		}
	}
	return slices.Clip(args)
}

// splitLine splits line into words like a shell: quotes and backslashes only, nothing is expanded.
func splitLine(line string) ([]string, error) {
	sc := scanLine(line)
	if sc.quote != 0 || sc.escaped {
		return nil, errors.New("unfinished quote or backslash")
	}
	return sc.words, nil
}

// lineScan is a line read as splitLine does, up to where it ends.
type lineScan struct {
	words []string
	// open: nothing ended the last word yet. It starts at byte start of the line.
	open    bool
	start   int
	quote   rune
	escaped bool
}

func scanLine(line string) *lineScan {
	sc := &lineScan{start: len(line)}
	var word strings.Builder
	begin := func(at int) {
		if !sc.open {
			sc.open, sc.start = true, at
		}
	}
	for i, r := range line {
		switch {
		case sc.escaped:
			word.WriteRune(r)
			sc.escaped = false
		case r == '\\' && sc.quote != '\'':
			begin(i)
			sc.escaped = true
		case sc.quote != 0:
			if r == sc.quote {
				sc.quote = 0
			} else {
				word.WriteRune(r)
			}
		case r == '\'' || r == '"':
			begin(i)
			sc.quote = r
		case unicode.IsSpace(r):
			if sc.open {
				sc.words = append(sc.words, word.String())
				word.Reset()
				sc.open, sc.start = false, len(line)
			}
		default:
			begin(i)
			word.WriteRune(r)
		}
	}
	if sc.open {
		sc.words = append(sc.words, word.String())
	}
	return sc
}

// clearTerminal writes past the painter: it is not text.
func clearTerminal() error {
	if !term.IsTerminal(os.Stdout.Fd()) {
		return nil
	}
	_, err := os.Stdout.WriteString(tui.ClearTerminal)
	return err
}
