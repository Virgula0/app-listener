// Package forensics implements `app-listener forensics` (issue #139, detection only): it drives the
// daemon's dataset collector and analysis service over the control socket, after AUTH, since
// forensics data discloses protected paths.
package forensics

import (
	"github.com/spf13/cobra"
)

// subcommands builds the children of `forensics` (tests build fresh trees from it); a verb's
// file calls register from its init.
var subcommands []func() *cobra.Command

// ForensicsCmd is `app-listener forensics`.
var ForensicsCmd = newShell()

func register(sub func() *cobra.Command) {
	subcommands = append(subcommands, sub)
	ForensicsCmd.AddCommand(sub())
}

// newTree is a fresh `forensics` with its subcommands, for a run of its own: cobra keeps flag values
// across runs of one command.
func newTree() *cobra.Command {
	c := newShell()
	for _, sub := range subcommands {
		c.AddCommand(sub())
	}
	return c
}

func newShell() *cobra.Command {
	return &cobra.Command{
		Use:   "forensics",
		Short: "Collect activity datasets in the daemon and review its findings",
		Long: `Record kernel-observed activity around the protected directories into
datasets inside the running daemon, and review the findings its deterministic
rules raise. Detection only: what the guard allows changes only when you apply a
rule a finding suggests ("suggest apply").

Every subcommand needs the daemon running and the edit-protected password,
asked on the terminal: forensics data discloses protected paths. "console" asks
it once and runs any number of them.`,
		Example: `  sudo app-listener forensics dataset start laptop
  sudo app-listener forensics findings ls --severity high
  sudo app-listener forensics console
  sudo app-listener forensics report finding 12 --format html -o report.html`,
		Args: cobra.NoArgs,
	}
}
