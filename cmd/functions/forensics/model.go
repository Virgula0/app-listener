package forensics

import (
	"errors"
	"fmt"
	"io"
	"slices"
	"text/tabwriter"

	"github.com/spf13/cobra"

	"github.com/Virgula0/app-listener/internal/forensics/trainer"
	"github.com/Virgula0/app-listener/internal/forensics/view"
	"github.com/Virgula0/app-listener/internal/forensics/wire"
)

func init() { register(newModelCmd) }

const (
	flagExclude = "exclude"
	flagAttacks = "attacks"
)

func newModelCmd() *cobra.Command {
	c := &cobra.Command{
		Use:   "model",
		Short: "Learn what is normal from a dataset's baseline, and score new activity",
		Args:  cobra.NoArgs,
	}
	review := &cobra.Command{
		Use:   "review DATASET|SNAPSHOT",
		Short: "List a snapshot's rarest episodes, to find what must not count as normal",
		Long: `List the episodes of a snapshot's baseline that stand out most among the
others. Whatever ran during the baseline would be learned as normal: look
here for anything you don't recognize, and leave it out of the training.

DATASET is a dataset's name or id: its newest sealed segment is used, and
its hash printed. SNAPSHOT is a sealed segment's hash (dataset ls), or at
least 8 digits of it.
Nothing is stored.`,
		Args: cobra.ExactArgs(1),
		RunE: runModelReview,
	}
	review.Flags().Int(flagTop, 10, fmt.Sprintf("Episodes to list (at most %d)", trainer.MaxTop))
	train := &cobra.Command{
		Use:   "train DATASET|SNAPSHOT",
		Short: "Fit the anomaly models on a snapshot's baseline and store them",
		Long: `Fit the anomaly models on the baseline of a snapshot, in a jailed worker,
and store the result. The newest fifth of the baseline is not learned: it
sets the threshold to the findings a day the dataset was started with.

DATASET is a dataset's name or id: its newest sealed segment is used, and
its hash printed. SNAPSHOT is a sealed segment's hash (dataset ls), or at
least 8 digits of it.
Besides what is normal the model learns what attacks look like, from two
sources that --attacks chooses between:
  both      the two below (default)
  scripted  attacks this program writes itself, each continuing an episode of
            your baseline in which a program read a protected file; nothing is
            run, and harmless continuations go with them
  verdicts  the findings of every dataset you marked malicious or benign, at
            least 10 of each
  none      learn only what is normal
It mostly recognizes attacks like the ones it was shown.

Review it first. Ctrl-C stops the training.`,
		Example: `  sudo app-listener forensics model review laptop
  sudo app-listener forensics model train laptop --name laptop-1 --exclude 'EPISODE'`,
		Args: cobra.ExactArgs(1),
		RunE: runModelTrain,
	}
	train.Flags().String(flagName, "", "Name of the model (default: the dataset's name and the snapshot's hash)")
	train.Flags().StringArray(flagExclude, nil, "Leave this episode out (an id from model review; repeatable)")
	train.Flags().String(flagAttacks, wire.AttacksBoth, "Learn attacks from: both, scripted, verdicts or none")
	c.AddCommand(review, train, newModelLsCmd())
	for _, v := range []struct{ use, short, long, op, done string }{
		{"load MODEL", "Score new activity with a model",
			`Have the daemon score new activity of the collecting dataset with MODEL, in
place of any model loaded before. An episode it finds unusual becomes a
finding. The model stays loaded across restarts of the daemon.`, wire.OpModelLoad,
			"loaded model %s (%.12s): new activity is scored from now on\n"},
		{"unload MODEL", "Stop scoring with a model", "Stop scoring with MODEL. It stays stored, and the rules go on.",
			wire.OpModelUnload, "unloaded model %s (%.12s): only the rules raise findings now\n"},
		{"rm MODEL", "Remove a stored model", "Remove a stored model. Its findings stay. A loaded one is refused.",
			wire.OpModelRm, "removed model %s (%.12s)\n"},
	} {
		c.AddCommand(&cobra.Command{Use: v.use, Short: v.short, Args: oneModel,
			Long: v.long + "\n\nMODEL is a name from model ls, or at least 8 digits of the hash.",
			RunE: func(cmd *cobra.Command, args []string) error { return runOneModel(cmd, v.op, args[0], v.done) }})
	}
	return c
}

func newModelLsCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "ls",
		Short: "List the stored models and what the loaded one is doing",
		Args:  cobra.NoArgs,
		RunE:  runModelLs,
	}
}

func oneModel(cmd *cobra.Command, args []string) error {
	if err := cobra.ExactArgs(1)(cmd, args); err != nil {
		return err
	}
	if args[0] == "" {
		return errors.New("the model's name is empty")
	}
	return nil
}

func runOneModel(cmd *cobra.Command, op, ref, done string) error {
	resp, err := exchange(cmd, &wire.Request{Op: op, Model: ref})
	if err != nil {
		return err
	}
	if resp.Model == nil {
		return errors.New("the daemon answered without the model")
	}
	fmt.Fprintf(cmd.OutOrStdout(), done, clean(resp.Model.Name), clean(resp.Model.Hash))
	return nil
}

func runModelLs(cmd *cobra.Command, _ []string) error {
	resp, err := exchange(cmd, &wire.Request{Op: wire.OpModelLs})
	if err != nil {
		return err
	}
	out := cmd.OutOrStdout()
	if len(resp.Models) == 0 {
		fmt.Fprintln(out, "no models")
		return nil
	}
	tw := tabwriter.NewWriter(out, 0, 8, 2, ' ', 0)
	fmt.Fprintf(tw, "NAME\tHASH\tDATASET\tTRAINED\tTHRESHOLD\tSTATUS\tFINDINGS %[1]dD\tEXPECTED %[1]dD\n", wire.AlertDays)
	detail := ""
	for i := range resp.Models {
		r := view.ModelRowOf(&resp.Models[i])
		if r.Detail != "" {
			detail = fmt.Sprintf("\n%s: %s\n", clean(r.Name), clean(r.Detail))
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n", clean(r.Name), clean(r.Hash), clean(r.Dataset), r.Trained,
			r.Threshold, clean(r.Status), r.Findings, r.Expected)
	}
	if e := tw.Flush(); e != nil {
		return e
	}
	_, err = fmt.Fprint(out, detail)
	return err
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
	fmt.Fprintln(out, clean(view.SnapshotLine(resp.Snapshot)))
	printRare(out, "rarest episodes:", resp.Rare)
	fmt.Fprintf(out, "\nLeave out what should not count as normal: forensics model train %s --%s EPISODE\n",
		clean(resp.Snapshot.Hash), flagExclude)
	return nil
}

func runModelTrain(cmd *cobra.Command, args []string) error {
	name, _ := cmd.Flags().GetString(flagName)
	exclude, _ := cmd.Flags().GetStringArray(flagExclude)
	attacks, _ := cmd.Flags().GetString(flagAttacks)
	if !slices.ContainsFunc(view.AttackChoices, func(c view.AttackChoice) bool { return c.Value == attacks }) {
		return fmt.Errorf("--%s %q: want both, scripted, verdicts or none", flagAttacks, attacks)
	}
	resp, err := exchangeProgress(cmd, &wire.Request{Op: wire.OpModelTrain, Snapshot: args[0], Name: name, Attacks: attacks,
		Exclude: exclude})
	if err != nil {
		return err
	}
	m := resp.Model
	if m == nil || resp.Snapshot == nil {
		return errors.New("the daemon answered without the model")
	}
	out := cmd.OutOrStdout()
	fmt.Fprintf(out, "trained model %s (hash %s)\n", clean(m.Name), clean(m.Hash))
	fmt.Fprintln(out, clean(view.SnapshotLine(resp.Snapshot)))
	for _, line := range view.TrainingLines(&m.Card) {
		fmt.Fprintln(out, line)
	}
	printRare(out, "rarest episodes it learned as normal:", resp.Rare)
	return nil
}

func printRare(w io.Writer, title string, rare []wire.Rare) {
	if len(rare) == 0 {
		return
	}
	fmt.Fprintf(w, "\n%s\n", title)
	for i := range rare {
		r := view.RareRowOf(&rare[i])
		fmt.Fprintf(w, "%s  %s  %s\n", r.Score, r.Time, clean(r.Episode))
		fmt.Fprintf(w, "        %s\n", clean(r.Lineage))
		for _, why := range r.Reasons {
			fmt.Fprintf(w, "        - %s\n", clean(why))
		}
	}
}
