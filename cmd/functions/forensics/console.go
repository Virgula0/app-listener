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

	"github.com/spf13/cobra"

	"github.com/Virgula0/app-listener/cmd/functions/editprotected"
	"github.com/Virgula0/app-listener/internal/forensics/view"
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

var errInterrupted = errors.New("interrupted")

// console is what one `forensics console` keeps between its commands.
type console struct {
	dialDaemon func(password string) (session, error)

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
	_ = s.Close()

	outside := sys
	defer func() { sys = outside }()
	c := &console{dialDaemon: outside.dial}
	sys.password = func() (string, error) { return password, nil }
	sys.dial = c.dial
	fmt.Fprintln(cmd.OutOrStdout(), `Type a forensics command, "help" for the list, "exit" to leave.`)
	return c.loop(cmd)
}

func (c *console) loop(cmd *cobra.Command) error {
	var history []string
	for {
		line, err := ui.line("forensics> ", history, view.NewIdle(sys.now))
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
		history = append(history, line)
		args, err := splitLine(line)
		if err == nil {
			if args = bareArgs(args); len(args) == 0 {
				continue
			}
			if args[0] == "exit" || args[0] == "quit" {
				return nil
			}
			err = c.run(cmd, args)
		}
		if errors.Is(err, errIdle) || errors.Is(err, editprotected.ErrForensicsAuth) {
			return err // unattended, or the password changed: don't try the old one again
		}
		if err != nil {
			fmt.Fprintln(cmd.ErrOrStderr(), "error: "+logging.SanitizeText(err.Error()))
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

	root := newTree()
	for _, sub := range root.Commands() {
		if sub.Name() == consoleName {
			root.RemoveCommand(sub)
		}
	}
	root.Args = nil // cobra names an unknown command only without one
	root.CompletionOptions.DisableDefaultCmd = true
	root.SilenceErrors, root.SilenceUsage = true, true
	root.SetOut(cmd.OutOrStdout())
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
	return s, nil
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
	var words []string
	var word strings.Builder
	var quote rune
	started, escaped := false, false
	for _, r := range line {
		switch {
		case escaped:
			word.WriteRune(r)
			escaped = false
		case r == '\\' && quote != '\'':
			started, escaped = true, true
		case quote != 0:
			if r == quote {
				quote = 0
			} else {
				word.WriteRune(r)
			}
		case r == '\'' || r == '"':
			started, quote = true, r
		case unicode.IsSpace(r):
			if started {
				words = append(words, word.String())
				word.Reset()
				started = false
			}
		default:
			started = true
			word.WriteRune(r)
		}
	}
	if quote != 0 || escaped {
		return nil, errors.New("unfinished quote or backslash")
	}
	if started {
		words = append(words, word.String())
	}
	return words, nil
}
