package forensics

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"github.com/Virgula0/app-listener/internal/forensics/store"
	"github.com/Virgula0/app-listener/internal/forensics/view"
	"github.com/Virgula0/app-listener/internal/forensics/wire"
)

func init() { register(newDatasetCmd) }

func newDatasetCmd() *cobra.Command {
	c := &cobra.Command{
		Use:   "dataset",
		Short: "Start, stop, resume, list and remove collection datasets",
		Args:  cobra.NoArgs,
	}
	start := &cobra.Command{
		Use:   "start NAME",
		Short: "Begin collecting a new dataset",
		Long: `Begin collecting a new dataset called NAME. No other dataset may have that name:
every command that takes a DATASET accepts its name or its id.`,
		Example: "  sudo app-listener forensics dataset start laptop",
		Args:    oneDataset,
		RunE:    runDatasetStart,
	}
	start.Flags().String(flagRetention, "",
		"Keep sealed detection segments this long: a Go duration or days, e.g. 90d, 36h (default 90d)")
	start.Flags().String(flagBaselineMax, "",
		"End the baseline after this much collection time: a Go duration or days (default 7d)")
	baseline := &cobra.Command{
		Use:   "baseline",
		Short: "End the collecting dataset's baseline, or go back to it",
		Args:  cobra.NoArgs,
	}
	baseline.AddCommand(
		&cobra.Command{
			Use:   "stop",
			Short: "End the baseline: keep collecting, now judged against it (findings)",
			Args:  cobra.NoArgs,
			RunE: func(cmd *cobra.Command, _ []string) error {
				return collecting(cmd, &wire.Request{Op: wire.OpDatasetBaselineStop})
			},
		},
		&cobra.Command{
			Use:   "restart",
			Short: "Go back to recording the baseline (until baseline stop or its cap)",
			Args:  cobra.NoArgs,
			RunE: func(cmd *cobra.Command, _ []string) error {
				return collecting(cmd, &wire.Request{Op: wire.OpDatasetBaselineRestart})
			},
		},
	)
	c.AddCommand(start, baseline,
		&cobra.Command{
			Use:   "stop",
			Short: "Seal the segment being collected (hash + HMAC)",
			Args:  cobra.NoArgs,
			RunE:  runDatasetStop,
		},
		&cobra.Command{
			Use:   "resume DATASET",
			Short: "Append a new segment to an existing dataset (its name or id)",
			Args:  oneDataset,
			RunE:  runDatasetResume,
		},
		&cobra.Command{
			Use:   "ls",
			Short: "List the datasets",
			Args:  cobra.NoArgs,
			RunE:  runDatasetLs,
		},
		statsCmd(),
		&cobra.Command{
			Use:   "rm DATASET",
			Short: "Remove a dataset (its name or id) and everything recorded in it",
			Args:  oneDataset,
			RunE:  runDatasetRm,
		},
	)
	return c
}

func oneDataset(cmd *cobra.Command, args []string) error {
	return oneNamed("dataset", cmd, args)
}

// oneNamed wants the name of one what.
func oneNamed(what string, cmd *cobra.Command, args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("%s needs the %s's name: %s", cmd.CommandPath(), what, cmd.UseLine())
	}
	if err := cobra.ExactArgs(1)(cmd, args); err != nil {
		return err
	}
	if strings.TrimSpace(args[0]) == "" {
		return fmt.Errorf("the %s's name is empty", what)
	}
	return nil
}

func runDatasetStart(cmd *cobra.Command, args []string) error {
	req := &wire.Request{Op: wire.OpDatasetStart, Name: args[0]}
	if v, _ := cmd.Flags().GetString(flagRetention); v != "" {
		d, err := parseSpan(v)
		if err != nil {
			return fmt.Errorf("--retention: %w", err)
		}
		req.RetentionSec = int64(d / time.Second)
	}
	if v, _ := cmd.Flags().GetString(flagBaselineMax); v != "" {
		d, err := parseSpan(v)
		if err != nil {
			return fmt.Errorf("--%s: %w", flagBaselineMax, err)
		}
		req.BaselineMaxSec = int64(d / time.Second)
	}
	return collecting(cmd, req)
}

func runDatasetResume(cmd *cobra.Command, args []string) error {
	return collecting(cmd, &wire.Request{Op: wire.OpDatasetResume, Dataset: args[0]})
}

// collecting runs start, resume or a baseline switch and names the dataset and the segment (with
// its phase) now being collected.
func collecting(cmd *cobra.Command, req *wire.Request) error {
	resp, err := exchangeProgress(cmd, req)
	if err != nil {
		return err
	}
	if resp.Dataset == nil || resp.Segment == nil {
		return errors.New("the daemon answered without the dataset and segment")
	}
	fmt.Fprintf(cmd.OutOrStdout(), "collecting dataset %s, %s segment %d\n", datasetLabel(resp.Dataset),
		resp.Segment.Phase, resp.Segment.ID)
	return nil
}

func datasetLabel(d *store.Dataset) string {
	if d.Config.Name == "" {
		return clean(d.ID)
	}
	return clean(d.Config.Name) + " (" + clean(d.ID) + ")"
}

func runDatasetStop(cmd *cobra.Command, _ []string) error {
	resp, err := exchangeProgress(cmd, &wire.Request{Op: wire.OpDatasetStop})
	if err != nil {
		return err
	}
	g := resp.Segment
	if g == nil {
		return errors.New("the daemon answered without the sealed segment")
	}
	out := cmd.OutOrStdout()
	fmt.Fprintf(out, "sealed segment %d of dataset %s: %d rows, %d dropped, hash %s\n",
		g.ID, clean(g.Dataset), g.Rows, g.Drops, clean(g.Hash))
	if len(g.Degraded) > 0 {
		probes := make([]string, len(g.Degraded))
		for i, p := range g.Degraded {
			probes[i] = clean(p)
		}
		fmt.Fprintf(out, "degraded probes: %s\n", strings.Join(probes, ", "))
	}
	return nil
}

func runDatasetLs(cmd *cobra.Command, _ []string) error {
	resp, err := exchange(cmd, &wire.Request{Op: wire.OpDatasetLs})
	if err != nil {
		return err
	}
	if len(resp.Datasets) == 0 {
		fmt.Fprintln(cmd.OutOrStdout(), "no datasets")
		return nil
	}
	tw := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 8, 2, ' ', 0)
	fmt.Fprintln(tw, "NAME\tID\tSTATUS\tCREATED\tPHASE\tBASELINE\tSEGMENTS\tROWS\tSIZE\tHASH\tOPEN\tPRUNED")
	for i := range resp.Datasets {
		d := &resp.Datasets[i]
		open := "-"
		if d.Open != 0 {
			open = strconv.FormatInt(d.Open, 10)
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s/%s\t%d\t%d\t%s\t%s\t%s\t%d\n", clean(d.Config.Name), clean(d.ID),
			datasetStatus(d, resp.Active), d.Created.Local().Format("2006-01-02 15:04"), d.Phase,
			view.Span(time.Duration(d.BaselineSec)*time.Second),
			view.Span(d.Config.BaselineMax()), d.Segments, d.Rows, humanSize(d.Size), clean(d.Hash), open, d.Pruned)
	}
	return tw.Flush()
}

// datasetStatus is ls's STATUS: the collector's activity on d, else "interrupted" for a segment a
// stopped daemon left open (sealed at the next start or resume), else "stopped".
func datasetStatus(d *store.Dataset, active *wire.Activity) string {
	switch {
	case active != nil && active.Dataset == d.ID:
		state := clean(active.State)
		if p := active.Progress; p != nil && p.Stage != "" {
			state += ": " + clean(p.Stage)
			if p.Total > 0 {
				state += fmt.Sprintf(" %d%%", min(max(p.Done, 0), p.Total)*100/p.Total)
			}
		}
		return state
	case d.Open != 0:
		return "interrupted"
	}
	return "stopped"
}

const flagTop = "top"

func statsCmd() *cobra.Command {
	c := &cobra.Command{
		Use:   "stats DATASET",
		Short: "Show what fills a dataset (its name or id): its rows by op, by program and by resource",
		Args:  oneDataset,
		RunE:  runDatasetStats,
	}
	c.Flags().Int(flagTop, 0, "Groups per table (default 15, at most 200)")
	return c
}

func runDatasetStats(cmd *cobra.Command, args []string) error {
	top, _ := cmd.Flags().GetInt(flagTop)
	resp, err := exchange(cmd, &wire.Request{Op: wire.OpDatasetStats, Dataset: args[0], Limit: top})
	if err != nil {
		return err
	}
	v := resp.Volume
	if v == nil {
		return errors.New("the daemon answered without the dataset's volume")
	}
	out := cmd.OutOrStdout()
	fmt.Fprintf(out, "dataset %s: %d rows\n", clean(args[0]), v.Rows)
	share := func(n int64) string {
		if v.Rows == 0 {
			return "-"
		}
		return fmt.Sprintf("%.1f%%", float64(n)*100/float64(v.Rows))
	}
	tables := []struct {
		title, head string
		groups      []store.VolumeGroup
		row         func(g *store.VolumeGroup) string
	}{
		{"by op", "KIND\tOP\tROWS\tSHARE", v.ByOp, func(g *store.VolumeGroup) string {
			return fmt.Sprintf("%s\t%s\t%d\t%s", g.Kind, clean(g.Op), g.Rows, share(g.Rows))
		}},
		{"by program", "KIND\tOP\tEXE\tCOMM\tDEV:INO\tROWS\tSHARE", v.ByExe, func(g *store.VolumeGroup) string {
			return fmt.Sprintf("%s\t%s\t%s\t%s\t%d:%d\t%d\t%s", g.Kind, clean(g.Op), clean(g.ExePath), clean(g.Comm),
				g.Exe.Dev, g.Exe.Ino, g.Rows, share(g.Rows))
		}},
		{"by resource", "KIND\tOP\tRESOURCE\tROWS\tSHARE", v.ByResource, func(g *store.VolumeGroup) string {
			return fmt.Sprintf("%s\t%s\t%s\t%d\t%s", g.Kind, clean(g.Op), clean(g.Resource), g.Rows, share(g.Rows))
		}},
	}
	for i := range tables {
		t := &tables[i]
		fmt.Fprintf(out, "\n%s\n", t.title)
		tw := tabwriter.NewWriter(out, 0, 8, 2, ' ', 0)
		fmt.Fprintln(tw, t.head)
		for j := range t.groups {
			fmt.Fprintln(tw, t.row(&t.groups[j]))
		}
		if err := tw.Flush(); err != nil {
			return err
		}
	}
	return nil
}

func runDatasetRm(cmd *cobra.Command, args []string) error {
	if _, err := exchangeProgress(cmd, &wire.Request{Op: wire.OpDatasetRm, Dataset: args[0]}); err != nil {
		return err
	}
	fmt.Fprintf(cmd.OutOrStdout(), "removed dataset %s\n", clean(args[0]))
	return nil
}
