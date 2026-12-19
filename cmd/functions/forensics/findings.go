package forensics

import (
	"fmt"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"github.com/Virgula0/app-listener/internal/forensics/doc"
	"github.com/Virgula0/app-listener/internal/forensics/wire"
)

func init() {
	register(newFindingsCmd)
	register(newVerdictCmd)
}

func newFindingsCmd() *cobra.Command {
	c := &cobra.Command{
		Use:   "findings",
		Short: "List the findings the daemon raised",
		Args:  cobra.NoArgs,
	}
	ls := &cobra.Command{
		Use:   "ls",
		Short: "List findings, newest first",
		Args:  cobra.NoArgs,
		RunE:  runFindingsLs,
	}
	ls.Flags().String(flagSince, "",
		"Only findings from this time on: RFC 3339, YYYY-MM-DD, or a span ago (24h, 7d)")
	ls.Flags().String(flagSeverity, "", "Only findings of at least this severity: low, medium, high, critical")
	c.AddCommand(ls)
	return c
}

func newVerdictCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "verdict FINDING benign|malicious|ignore-exe",
		Short: "Mark a finding benign, malicious, or ignore its executable from now on",
		Args: func(_ *cobra.Command, args []string) error {
			if len(args) != 2 {
				return fmt.Errorf("accepts 2 arg(s), received %d", len(args))
			}
			if _, err := parseFindingID(args[0]); err != nil {
				return err
			}
			_, err := parseVerdict(args[1])
			return err
		},
		RunE: runVerdict,
	}
}

func parseVerdict(s string) (doc.Verdict, error) {
	switch v := doc.Verdict(s); v {
	case doc.VerdictBenign, doc.VerdictMalicious, doc.VerdictIgnoreExe:
		return v, nil
	}
	return "", fmt.Errorf("unknown verdict %q (benign, malicious, ignore-exe)", s)
}

func runFindingsLs(cmd *cobra.Command, _ []string) error {
	req := &wire.Request{Op: wire.OpFindingsLs}
	if v, _ := cmd.Flags().GetString(flagSince); v != "" {
		since, err := parseSince(v)
		if err != nil {
			return fmt.Errorf("--since: %w", err)
		}
		req.Since = since.UTC()
	}
	if v, _ := cmd.Flags().GetString(flagSeverity); v != "" {
		sev, err := parseSeverity(v)
		if err != nil {
			return err
		}
		req.Severity = sev
	}
	resp, err := exchange(cmd, req)
	if err != nil {
		return err
	}
	if len(resp.Findings) == 0 {
		fmt.Fprintln(cmd.OutOrStdout(), "no findings")
		return nil
	}
	tw := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 8, 2, ' ', 0)
	fmt.Fprintln(tw, "ID\tTIME\tSEVERITY\tSOURCE\tTITLE")
	for _, f := range resp.Findings {
		if f == nil {
			continue
		}
		srcs := make([]string, len(f.Sources))
		for i, s := range f.Sources {
			srcs[i] = string(s)
		}
		fmt.Fprintf(tw, "%d\t%s\t%s\t%s\t%s\n", f.ID, time.Unix(0, f.Episode.Start).Local().Format(time.DateTime),
			clean(string(f.Severity)), clean(strings.Join(srcs, ",")), clean(findingTitle(f)))
	}
	return tw.Flush()
}

// findingTitle is a finding's first reason, else its first fact (doc.Finding has no title).
func findingTitle(f *doc.Finding) string {
	text := ""
	switch {
	case len(f.Reasons) > 0:
		text = f.Reasons[0].Text
	case len(f.Facts) > 0:
		text = f.Facts[0].Text
	}
	if r := []rune(text); len(r) > maxTitleRunes {
		text = string(r[:maxTitleRunes-1]) + "…"
	}
	return text
}

const maxTitleRunes = 96

// parseSince takes an RFC 3339 time, a local date, or a span back from now.
func parseSince(s string) (time.Time, error) {
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t, nil
	}
	if t, err := time.ParseInLocation(time.DateOnly, s, time.Local); err == nil {
		return t, nil
	}
	d, err := parseSpan(s)
	if err != nil {
		return time.Time{}, fmt.Errorf("bad time %q: want RFC 3339, YYYY-MM-DD, or a span ago (24h, 7d)", s)
	}
	return sys.now().Add(-d), nil
}

func parseSeverity(s string) (doc.Severity, error) {
	switch v := doc.Severity(s); v {
	case doc.SeverityLow, doc.SeverityMedium, doc.SeverityHigh, doc.SeverityCritical:
		return v, nil
	}
	return "", fmt.Errorf("unknown severity %q (low, medium, high, critical)", s)
}

func runVerdict(cmd *cobra.Command, args []string) error {
	id, err := parseFindingID(args[0])
	if err != nil {
		return err
	}
	v, err := parseVerdict(args[1])
	if err != nil {
		return err
	}
	if _, err := exchange(cmd, &wire.Request{Op: wire.OpVerdict, Finding: id, Verdict: v}); err != nil {
		return err
	}
	fmt.Fprintf(cmd.OutOrStdout(), "finding %d marked %s\n", id, v)
	return nil
}
