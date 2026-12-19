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
		Use:   "start",
		Short: "Begin collecting a new dataset",
		Args:  cobra.NoArgs,
		RunE:  runDatasetStart,
	}
	start.Flags().String(flagName, "", "Dataset name (display only)")
	start.Flags().String(flagRetention, "",
		"Keep sealed segments this long: a Go duration or days, e.g. 90d, 36h (default 90d)")
	c.AddCommand(start,
		&cobra.Command{
			Use:   "stop",
			Short: "Seal the segment being collected (hash + HMAC)",
			Args:  cobra.NoArgs,
			RunE:  runDatasetStop,
		},
		&cobra.Command{
			Use:   "resume ID",
			Short: "Append a new segment to an existing dataset",
			Args:  cobra.ExactArgs(1),
			RunE:  runDatasetResume,
		},
		&cobra.Command{
			Use:   "ls",
			Short: "List the datasets",
			Args:  cobra.NoArgs,
			RunE:  runDatasetLs,
		},
		&cobra.Command{
			Use:   "rm ID",
			Short: "Remove a dataset and everything recorded in it",
			Args:  cobra.ExactArgs(1),
			RunE:  runDatasetRm,
		},
	)
	return c
}

func runDatasetStart(cmd *cobra.Command, _ []string) error {
	req := &wire.Request{Op: wire.OpDatasetStart}
	req.Name, _ = cmd.Flags().GetString(flagName)
	if v, _ := cmd.Flags().GetString(flagRetention); v != "" {
		d, err := parseSpan(v)
		if err != nil {
			return fmt.Errorf("--retention: %w", err)
		}
		req.RetentionSec = int64(d / time.Second)
	}
	return collecting(cmd, req)
}

func runDatasetResume(cmd *cobra.Command, args []string) error {
	return collecting(cmd, &wire.Request{Op: wire.OpDatasetResume, Dataset: args[0]})
}

// collecting runs start or resume and names the dataset and segment now being collected.
func collecting(cmd *cobra.Command, req *wire.Request) error {
	resp, err := exchange(cmd, req)
	if err != nil {
		return err
	}
	if resp.Dataset == nil || resp.Segment == nil {
		return errors.New("the daemon answered without the dataset and segment")
	}
	fmt.Fprintf(cmd.OutOrStdout(), "collecting dataset %s, segment %d\n", datasetLabel(resp.Dataset), resp.Segment.ID)
	return nil
}

func datasetLabel(d *store.Dataset) string {
	if d.Config.Name == "" {
		return clean(d.ID)
	}
	return clean(d.Config.Name) + " (" + clean(d.ID) + ")"
}

func runDatasetStop(cmd *cobra.Command, _ []string) error {
	resp, err := exchange(cmd, &wire.Request{Op: wire.OpDatasetStop})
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
	fmt.Fprintln(tw, "NAME\tID\tCREATED\tSEGMENTS\tROWS\tSIZE\tHASH\tOPEN\tPRUNED")
	for i := range resp.Datasets {
		d := &resp.Datasets[i]
		open := "-"
		if d.Open != 0 {
			open = strconv.FormatInt(d.Open, 10)
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%d\t%d\t%s\t%s\t%s\t%d\n", clean(d.Config.Name), clean(d.ID),
			d.Created.Local().Format("2006-01-02 15:04"), d.Segments, d.Rows, humanSize(d.Size),
			clean(d.Hash), open, d.Pruned)
	}
	return tw.Flush()
}

func runDatasetRm(cmd *cobra.Command, args []string) error {
	if _, err := exchange(cmd, &wire.Request{Op: wire.OpDatasetRm, Dataset: args[0]}); err != nil {
		return err
	}
	fmt.Fprintf(cmd.OutOrStdout(), "removed dataset %s\n", clean(args[0]))
	return nil
}
