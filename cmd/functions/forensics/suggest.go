package forensics

import (
	"errors"
	"fmt"
	"strings"

	"github.com/charmbracelet/huh"
	"github.com/spf13/cobra"

	"github.com/Virgula0/app-listener/internal/forensics/doc"
	"github.com/Virgula0/app-listener/internal/forensics/view"
	"github.com/Virgula0/app-listener/internal/forensics/wire"
	inst "github.com/Virgula0/app-listener/internal/install"
	"github.com/Virgula0/app-listener/internal/logging"
)

func init() { register(newSuggestCmd) }

func newSuggestCmd() *cobra.Command {
	c := &cobra.Command{
		Use:   "suggest FINDING",
		Short: "Show the tighter whitelist rule a finding suggests",
		Long: `Show the rule a finding suggests and the change to daemon.conf it means. A rule only
takes access away: it removes a program's whitelist line where the baseline never saw it
used, or limits the line to the operations the baseline did see.

Nothing changes until "suggest apply" sends it.`,
		Example: `  sudo app-listener forensics suggest 12
  sudo app-listener forensics suggest apply 12`,
		Args: findingArg,
		RunE: func(cmd *cobra.Command, args []string) error { return runSuggest(cmd, args[0], false) },
	}
	c.AddCommand(&cobra.Command{
		Use:   "apply FINDING",
		Short: "Apply the rule a finding suggests, after showing it and asking",
		Long: `Show the change to daemon.conf, ask, and send it to the daemon like "edit-protected config"
does: the daemon writes it only if the file is still the one shown, reloads, and puts the old
file back if the reload fails. A "# reviewed:" comment keeps catalog refreshes from undoing it.`,
		Args: findingArg,
		RunE: func(cmd *cobra.Command, args []string) error { return runSuggest(cmd, args[0], true) },
	})
	return c
}

func findingArg(cmd *cobra.Command, args []string) error {
	if err := cobra.ExactArgs(1)(cmd, args); err != nil {
		return err
	}
	_, err := parseFindingID(args[0])
	return err
}

func runSuggest(cmd *cobra.Command, arg string, apply bool) error {
	if err := gate(); err != nil {
		return err
	}
	id, err := parseFindingID(arg)
	if err != nil {
		return err
	}
	password, err := sys.password()
	if err != nil {
		return err
	}
	f, err := openedFinding(cmd, password, id)
	if err != nil {
		return err
	}
	out := cmd.OutOrStdout()
	if f.SuggestedRule == "" {
		if apply {
			return fmt.Errorf("finding %d suggests no rule", id)
		}
		fmt.Fprintf(out, "finding %d suggests no rule\n", id)
		return nil
	}
	fmt.Fprintln(out, clean(f.SuggestedRule))
	if len(f.RuleEdits) == 0 {
		if apply {
			return errors.New("this rule is to be made by hand (sudo app-listener edit-protected config)")
		}
		return nil
	}
	diff, send, err := prepareRule(password, f.RuleEdits)
	if err != nil {
		return err
	}
	fmt.Fprintln(out)
	for l := range strings.Lines(diff) {
		fmt.Fprintln(out, logging.SanitizeText(strings.TrimSuffix(l, "\n")))
	}
	if !apply {
		fmt.Fprintf(out, "\nto apply it: sudo app-listener forensics suggest apply %d\n", id)
		return nil
	}
	if ok, err := sys.confirm("Apply this change and reload the daemon?"); err != nil || !ok {
		return err
	}
	if err := send(); err != nil {
		return fmt.Errorf("not applied: %w", err)
	}
	fmt.Fprintln(out, "applied: the daemon saved daemon.conf and reloaded")
	return nil
}

func openedFinding(cmd *cobra.Command, password string, id int64) (*doc.Finding, error) {
	s, err := sys.dial(password)
	if err != nil {
		return nil, err
	}
	defer func() { _ = s.Close() }()
	resp, err := doNoted(cmd, s, &wire.Request{Op: wire.OpFinding, Finding: id})
	if err != nil {
		return nil, err
	}
	if resp.Finding == nil {
		return nil, fmt.Errorf("the daemon returned no finding %d", id)
	}
	return resp.Finding, nil
}

// prepareRule makes edits to the daemon's current daemon.conf: the diff to review, and the call that
// sends it, refused by the daemon's side if the file moved meanwhile.
func prepareRule(password string, edits []doc.RuleEdit) (diff string, apply func() error, err error) {
	base, err := sys.fetchConfig(password)
	if err != nil {
		return "", nil, err
	}
	edited, err := inst.RestrictLines(string(base), edits)
	if err != nil {
		return "", nil, fmt.Errorf("the suggested rule no longer fits daemon.conf: %w", err)
	}
	return inst.UnifiedDiff(string(base), edited),
		func() error { return sys.putConfig(password, base, []byte(edited)) }, nil
}

func confirmOnTerminal(question string) (bool, error) {
	ok := false
	err := huh.NewForm(huh.NewGroup(huh.NewConfirm().Title(question).
		Description("If the reload fails, the daemon keeps the current configuration and restores daemon.conf.").
		Affirmative("Apply").Negative("Cancel").Value(&ok))).WithTimeout(view.IdleLimit).Run()
	if errors.Is(err, huh.ErrTimeout) {
		return false, errIdle
	}
	return ok, err
}
