package forensics

import (
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/Virgula0/app-listener/internal/forensics/trainer"
	"github.com/Virgula0/app-listener/internal/forensics/wire"
)

func init() { register(newModelCmd) }

const flagExclude = "exclude"

func newModelCmd() *cobra.Command {
	c := &cobra.Command{
		Use:   "model",
		Short: "Learn what is normal from a dataset's baseline",
		Args:  cobra.NoArgs,
	}
	review := &cobra.Command{
		Use:   "review SNAPSHOT",
		Short: "List a snapshot's rarest episodes, to find what must not count as normal",
		Long: `List the episodes of a snapshot's baseline that stand out most among the
others. Whatever ran during the baseline would be learned as normal: look
here for anything you don't recognize, and leave it out of the training.

SNAPSHOT is a sealed segment's hash (dataset ls), or at least 8 digits of it.
Nothing is stored.`,
		Args: cobra.ExactArgs(1),
		RunE: runModelReview,
	}
	review.Flags().Int(flagTop, 10, fmt.Sprintf("Episodes to list (at most %d)", trainer.MaxTop))
	train := &cobra.Command{
		Use:   "train SNAPSHOT",
		Short: "Fit the anomaly models on a snapshot's baseline and store them",
		Long: `Fit the anomaly models on the baseline of a snapshot, in a jailed worker,
and store the result. The newest fifth of the baseline is not learned: it
sets the threshold to the findings a day the dataset was started with.

SNAPSHOT is a sealed segment's hash (dataset ls), or at least 8 digits of it.
Review it first. Ctrl-C stops the training.`,
		Example: `  sudo app-listener forensics model review 3fa9c1d2
  sudo app-listener forensics model train 3fa9c1d2 --name laptop --exclude 'EPISODE'`,
		Args: cobra.ExactArgs(1),
		RunE: runModelTrain,
	}
	train.Flags().String(flagName, "", "Name of the model (default: the dataset's name and the snapshot's hash)")
	train.Flags().StringArray(flagExclude, nil, "Leave this episode out (an id from model review; repeatable)")
	c.AddCommand(review, train)
	return c
}

func runModelReview(cmd *cobra.Command, args []string) error {
	top, _ := cmd.Flags().GetInt(flagTop)
	if top < 1 || top > trainer.MaxTop {
		return fmt.Errorf("--%s %d: want 1 to %d", flagTop, top, trainer.MaxTop)
	}
	resp, err := exchangeProgress(cmd, &wire.Request{Op: wire.OpModelReview, Snapshot: args[0], Top: top})
	if err != nil {
		return err
	}
	if resp.Snapshot == nil {
		return errors.New("the daemon answered without the snapshot")
	}
	out := cmd.OutOrStdout()
	printSnapshot(out, resp.Snapshot)
	printRare(out, "rarest episodes:", resp.Rare)
	fmt.Fprintf(out, "\nLeave out what should not count as normal: forensics model train %s --%s EPISODE\n",
		clean(resp.Snapshot.Hash), flagExclude)
	return nil
}

func runModelTrain(cmd *cobra.Command, args []string) error {
	name, _ := cmd.Flags().GetString(flagName)
	exclude, _ := cmd.Flags().GetStringArray(flagExclude)
	resp, err := exchangeProgress(cmd, &wire.Request{Op: wire.OpModelTrain, Snapshot: args[0], Name: name, Exclude: exclude})
	if err != nil {
		return err
	}
	m := resp.Model
	if m == nil || resp.Snapshot == nil {
		return errors.New("the daemon answered without the model")
	}
	out := cmd.OutOrStdout()
	fmt.Fprintf(out, "trained model %s (hash %s)\n", clean(m.Name), clean(m.Hash))
	printSnapshot(out, resp.Snapshot)
	fmt.Fprintf(out, "fitted on %d episodes, calibrated on the newest %d, %d excluded\n", m.Card.Fitted, m.Card.HeldOut,
		len(m.Card.Excluded))
	fmt.Fprintf(out, "threshold %.5f: about %.1f findings a day expected\n", m.Card.Threshold, m.Card.ExpectedPerDay)
	printRare(out, "rarest episodes it learned as normal:", resp.Rare)
	return nil
}

func printSnapshot(w io.Writer, s *wire.Snapshot) {
	at := func(ns int64) string { return time.Unix(0, ns).Local().Format(time.DateTime) }
	collected := time.Duration(s.CollectedSec) * time.Second
	span := humanSpan(collected)
	if collected < time.Minute {
		span = collected.String()
	}
	fmt.Fprintf(w, "snapshot %s of dataset %s: %d episodes in %s of collection, %s to %s\n", clean(s.Hash), clean(s.Dataset),
		s.Episodes, span, at(s.Window.From), at(s.Window.To))
}

func printRare(w io.Writer, title string, rare []wire.Rare) {
	if len(rare) == 0 {
		return
	}
	fmt.Fprintf(w, "\n%s\n", title)
	for i := range rare {
		r := &rare[i]
		fmt.Fprintf(w, "%.4f  %s  %s\n", r.Score, time.Unix(0, r.Start).Local().Format(time.DateTime), clean(r.Episode))
		fmt.Fprintf(w, "        %s\n", clean(strings.Join(r.Lineage, " > ")))
		for _, why := range r.Reasons {
			fmt.Fprintf(w, "        - %s\n", clean(why))
		}
	}
}
