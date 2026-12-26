package forensics

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"
	"golang.org/x/sys/unix"

	"github.com/Virgula0/app-listener/internal/forensics/report"
	"github.com/Virgula0/app-listener/internal/forensics/wire"
	"github.com/Virgula0/app-listener/internal/safeio"
)

func init() { register(newReportCmd) }

func newReportCmd() *cobra.Command {
	c := &cobra.Command{
		Use:   "report",
		Short: "Write a finding, episode or dataset report (html, csv, json, yaml)",
		Args:  cobra.NoArgs,
	}
	finding := &cobra.Command{
		Use:   "finding ID",
		Short: "Report one finding",
		Args: func(_ *cobra.Command, args []string) error {
			if err := cobra.ExactArgs(1)(nil, args); err != nil {
				return err
			}
			_, err := parseFindingID(args[0])
			return err
		},
		RunE: runReportFinding,
	}
	episode := &cobra.Command{
		Use:   "episode ID --dataset DATASET",
		Short: "Report one episode of a dataset",
		Args:  cobra.ExactArgs(1),
		RunE:  runReportEpisode,
	}
	episode.Flags().String(flagDataset, "", "The dataset the episode belongs to (its name or id)")
	_ = episode.MarkFlagRequired(flagDataset)
	dataset := &cobra.Command{
		Use:   "dataset DATASET",
		Short: "Report a dataset (its name or id): its integrity check, segments and findings",
		Args:  oneDataset,
		RunE:  runReportDataset,
	}
	for _, sub := range []*cobra.Command{finding, episode, dataset} {
		sub.Flags().String(flagFormat, "", "Report format: html, csv, json, yaml")
		sub.Flags().StringP(flagOutput, "o", "", "Write the report to FILE (mode 0600; a symlink is refused)")
		_ = sub.MarkFlagRequired(flagFormat)
		_ = sub.MarkFlagRequired(flagOutput)
		c.AddCommand(sub)
	}
	return c
}

func runReportFinding(cmd *cobra.Command, args []string) error {
	id, err := parseFindingID(args[0])
	if err != nil {
		return err
	}
	return runReport(cmd, &wire.Request{Op: wire.OpReport, Finding: id}, exchange)
}

func runReportEpisode(cmd *cobra.Command, args []string) error {
	dataset, _ := cmd.Flags().GetString(flagDataset)
	return runReport(cmd, &wire.Request{Op: wire.OpReport, Episode: args[0], Dataset: dataset}, exchange)
}

// runReportDataset shows progress: the daemon verifies every sealed segment first.
func runReportDataset(cmd *cobra.Command, args []string) error {
	return runReport(cmd, &wire.Request{Op: wire.OpReport, Dataset: args[0]}, exchangeProgress)
}

// runReport has the daemon render req and writes the bytes to -o unchanged.
func runReport(cmd *cobra.Command, req *wire.Request,
	send func(*cobra.Command, *wire.Request) (*wire.Response, error),
) error {
	format, _ := cmd.Flags().GetString(flagFormat)
	f, err := report.ParseFormat(format)
	if err != nil {
		return err
	}
	req.Format = string(f)
	out, _ := cmd.Flags().GetString(flagOutput)
	path, err := reportPath(out)
	if err != nil {
		return err
	}
	resp, err := send(cmd, req)
	if err != nil {
		return err
	}
	if len(resp.Report) == 0 {
		return errors.New("the daemon returned no report")
	}
	if err := writeReport(path, resp.Report); err != nil {
		return err
	}
	fmt.Fprintf(cmd.OutOrStdout(), "wrote %s report to %s (%d bytes)\n", f, path, len(resp.Report))
	return nil
}

// reportPath is -o made absolute, refused up front when it is a symlink so the daemon doesn't
// render for nothing; writeReport checks again on the descriptor.
func reportPath(out string) (string, error) {
	path, err := filepath.Abs(out)
	if err != nil {
		return "", err
	}
	if st, err := os.Lstat(path); err == nil && st.Mode()&os.ModeSymlink != 0 {
		return "", fmt.Errorf("%w: %s", safeio.ErrSymlink, path)
	}
	return path, nil
}

// writeReport writes data to the absolute path as root, 0600 (a report discloses protected
// paths), replacing a regular file atomically. A symlink at any component is refused: the folder
// may be the invoking user's, who could plant one to redirect a root write.
func writeReport(path string, data []byte) error {
	dir, name := filepath.Split(path)
	if name == "" || name == "." || name == ".." {
		return fmt.Errorf("%q names no file", path)
	}
	root, err := unix.Open("/", unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	comps := strings.FieldsFunc(dir, func(r rune) bool { return r == '/' })
	dirFD, err := safeio.DescendNoFollow(root, comps, false, 0)
	defer unix.Close(dirFD)
	if err != nil {
		return err
	}
	var st unix.Stat_t
	switch err := unix.Fstatat(dirFD, name, &st, unix.AT_SYMLINK_NOFOLLOW); {
	case errors.Is(err, unix.ENOENT):
	case err != nil:
		return fmt.Errorf("checking %s: %w", path, err)
	case st.Mode&unix.S_IFMT == unix.S_IFLNK:
		return fmt.Errorf("%w: %s", safeio.ErrSymlink, path)
	case st.Mode&unix.S_IFMT != unix.S_IFREG:
		return fmt.Errorf("%s is not a regular file", path)
	}
	// The rename replaces whatever sits at name by then, never writing through it.
	return safeio.AtomicWriteAt(dirFD, name, "."+name+".tmp", data, 0o600, -1, -1)
}
