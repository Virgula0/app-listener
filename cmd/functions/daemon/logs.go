package daemon

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"

	log "github.com/sirupsen/logrus"
	"github.com/spf13/cobra"

	"github.com/Virgula0/app-listener/internal/journal"
	"github.com/Virgula0/app-listener/internal/systemd"
	"github.com/Virgula0/app-listener/internal/wizard"
)

var (
	logsBlocked bool
	logsGrep    string
	logsLines   int
	logsFollow  bool
)

var logsCmd = &cobra.Command{
	Use:   "logs",
	Short: "Print the daemon unit's journal, optionally only its denials or lines matching a text",
	Long: `Print the newest lines of the daemon unit's journal (journalctl -u
app-listener-daemon), the logrus level and message read out of each line.
--blocked keeps only denials, --grep only lines containing a text (case
ignored); -f keeps printing new lines. Reading the journal needs root or the
systemd-journal group, as journalctl does.`,
	Example: `  sudo app-listener daemon logs --blocked -n 50
  sudo app-listener daemon logs -f --grep ssh`,
	Args: cobra.NoArgs,
	RunE: func(cmd *cobra.Command, _ []string) error {
		ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		return printLogs(ctx, cmd.OutOrStdout(), journal.Filter{Text: logsGrep, BlockedOnly: logsBlocked},
			journal.Options{Lines: logsLines, Follow: logsFollow})
	},
}

var logsClearCmd = &cobra.Command{
	Use:   "clear",
	Short: "Delete this host's whole systemd journal (asks first)",
	Long: `Rotate the journal and delete every archived journal file (journalctl --rotate,
then --vacuum-time=1s). journald can't delete one unit's entries alone: every
service's history goes, the daemon's denial records included. Asks first.`,
	Args: cobra.NoArgs,
	RunE: func(*cobra.Command, []string) error { return clearLogs() },
}

func init() {
	f := logsCmd.Flags()
	f.BoolVar(&logsBlocked, "blocked", false, "Only denials (DAEMON DENIED lines)")
	f.StringVar(&logsGrep, "grep", "", "Only lines containing this text (case ignored)")
	f.IntVarP(&logsLines, "lines", "n", 200, "Read this many of the newest lines before filtering (0 = all)")
	f.BoolVarP(&logsFollow, "follow", "f", false, "Keep printing new lines until interrupted")
	logsCmd.AddCommand(logsClearCmd)
	DaemonCmd.AddCommand(logsCmd)
}

func printLogs(ctx context.Context, w io.Writer, f journal.Filter, o journal.Options) error {
	var werr error
	err := followJournal(ctx, o, func(e journal.Entry) {
		if werr == nil && f.Match(&e) {
			_, werr = fmt.Fprintln(w, journal.Format(&e))
		}
	})
	return errors.Join(err, werr)
}

// Test seams.
var (
	followJournal = journal.Follow
	logsEUID      = os.Geteuid
	confirmClear  = func() (bool, error) {
		return wizard.ConfirmOnce("Delete this host's whole systemd journal? Every service's logs go, "+
			"the "+systemd.DaemonServiceName+" denial records included. This can't be undone.", "Delete the journal")
	}
	vacuumJournal = journal.Vacuum
)

func clearLogs() error {
	if logsEUID() != 0 {
		return errors.New("clearing the journal needs root: sudo app-listener daemon logs clear")
	}
	ok, err := confirmClear()
	if err != nil {
		return err
	}
	if !ok {
		log.Info("journal kept")
		return nil
	}
	report, err := vacuumJournal()
	if report != "" {
		log.Info(report)
	}
	return err
}
