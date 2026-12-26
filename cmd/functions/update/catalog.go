package update

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/spf13/cobra"

	"github.com/Virgula0/app-listener/internal/binledger"
	"github.com/Virgula0/app-listener/internal/bintrust"
	"github.com/Virgula0/app-listener/internal/catalog"
	"github.com/Virgula0/app-listener/internal/catalogstore"
	"github.com/Virgula0/app-listener/internal/constants"
	"github.com/Virgula0/app-listener/internal/daemonconfig"
	"github.com/Virgula0/app-listener/internal/guard"
	inst "github.com/Virgula0/app-listener/internal/install"
	"github.com/Virgula0/app-listener/internal/logging"
	"github.com/Virgula0/app-listener/internal/systemd"
	"github.com/Virgula0/app-listener/internal/wizard"
)

var catalogYes bool

var catalogCmd = &cobra.Command{
	Use:     "catalog",
	Aliases: []string{"schema"},
	Short:   "Update the app catalog alone, without a new app-listener",
	Long: `Download the latest signed catalog (the apps, their directories, whitelists and
launch rules), show what would gain access on this host and ask. A running
daemon applies it at once, a stopped one at its next start; if it can't be
applied, the catalog in use stays.`,
	Example: `  sudo app-listener update catalog
  sudo app-listener update catalog status
  sudo app-listener update catalog rollback`,
	Args: cobra.NoArgs,
	RunE: func(cmd *cobra.Command, _ []string) error {
		return withCatalogs(func(l *binledger.Ledger, running *inst.Catalog) error {
			return updateCatalog(cmd.Context(), cmd.OutOrStdout(), l, running)
		})
	},
}

var catalogStatusCmd = &cobra.Command{
	Use:   "status",
	Short: "Show the catalogs on this host and the last check for a new one",
	Args:  cobra.NoArgs,
	RunE: func(cmd *cobra.Command, _ []string) error {
		return withCatalogs(func(l *binledger.Ledger, running *inst.Catalog) error {
			return catalogStatus(cmd.OutOrStdout(), l, running)
		})
	},
}

var catalogRollbackCmd = &cobra.Command{
	Use:   "rollback",
	Short: "Return to the catalog used before the last update",
	Args:  cobra.NoArgs,
	RunE: func(cmd *cobra.Command, _ []string) error {
		return withCatalogs(func(l *binledger.Ledger, running *inst.Catalog) error {
			b, next, err := catalogstore.RollbackTarget(l, running)
			if err != nil {
				return err
			}
			return approveCatalog(cmd.OutOrStdout(), l, running, next, b, true)
		})
	},
}

var catalogVerifyCmd = &cobra.Command{
	Use:   "verify FILE",
	Short: "Check that this version accepts a catalog.json (no root needed)",
	Long: `Check a compiled catalog against every rule this version enforces when it loads
one. With index.json and index.json.sig in the same directory, their signature
and the file's hash are checked too.`,
	Args: cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error { return verifyCatalog(cmd.OutOrStdout(), args[0]) },
}

func init() {
	for _, c := range []*cobra.Command{catalogCmd, catalogRollbackCmd} {
		c.Flags().BoolVarP(&catalogYes, "yes", "y", false, "Don't ask, also when a program gains access")
	}
	catalogCmd.AddCommand(catalogStatusCmd, catalogRollbackCmd, catalogVerifyCmd)
	UpdateCmd.AddCommand(catalogCmd)
}

func withCatalogs(run func(l *binledger.Ledger, running *inst.Catalog) error) error {
	if os.Geteuid() != 0 {
		return errors.New("update catalog must be run as root: sudo app-listener update catalog")
	}
	l, err := bintrust.OpenLedger()
	if err != nil {
		return err
	}
	defer l.Close()
	running, err := catalogstore.Active(l)
	if err != nil {
		fmt.Fprintf(os.Stderr, "The updated catalog can't be used (%v): starting from the built-in %s.\n", err, running.Version())
	}
	inst.Use(running)
	return run(l, running)
}

func updateCatalog(ctx context.Context, out io.Writer, l *binledger.Ledger, running *inst.Catalog) error {
	up, blocked, err := catalogstore.Check(ctx, l, catalog.NewClient(), running)
	if err != nil {
		return fmt.Errorf("checking for a new catalog: %w", err)
	}
	if blocked != "" {
		fmt.Fprintf(out, "Catalog %s needs a newer app-listener: run `app-listener update`.\n", blocked)
	}
	if up == nil {
		fmt.Fprintf(out, "Catalog %s is up to date.\n", running.Version())
		return nil
	}
	stored, err := l.Catalogs()
	if err != nil {
		return err
	}
	for i := range stored {
		if c := &stored[i]; c.State == binledger.CatalogRejected && c.Version == up.Bundle.Version {
			fmt.Fprintf(out, "Catalog %s was dropped on this host before: %s\n", c.Version, logging.SanitizeText(c.Note))
		}
	}
	return approveCatalog(out, l, running, up.Catalog, up.Bundle, false)
}

// approveCatalog shows what next changes, asks, and hands b to the daemon.
func approveCatalog(out io.Writer, l *binledger.Ledger, running, next *inst.Catalog, b *catalog.Bundle, rollback bool) error {
	if err := describeCatalog(out, running, next); err != nil {
		return err
	}
	if !catalogYes {
		ok, err := wizard.ConfirmOnce(fmt.Sprintf("Use catalog %s?", b.Version), "Use it")
		if err != nil {
			return err
		}
		if !ok {
			fmt.Fprintln(out, "Nothing changed.")
			return nil
		}
	}
	if err := l.ApproveCatalog(b, rollback); err != nil {
		return fmt.Errorf("storing catalog %s: %w", b.Version, err)
	}
	if !systemd.IsDaemonActive() {
		fmt.Fprintf(out, "Catalog %s is stored: the daemon uses it from its next start.\n", b.Version)
		return nil
	}
	if err := systemd.ReloadDaemonIfActive(); err != nil {
		return fmt.Errorf("catalog %s is stored, but reloading the daemon failed (%w): run `systemctl reload %s`",
			b.Version, err, systemd.DaemonServiceName)
	}
	fmt.Fprintf(out, "Applying catalog %s ...\n", b.Version)
	return awaitCatalog(out, l, b.Version, catalogApplyWait)
}

func describeCatalog(out io.Writer, running, next *inst.Catalog) error {
	changes, err := next.Diff(running)
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "Catalog %s -> %s: %d change(s).\n", running.Version(), next.Version(), len(changes))
	cfg, err := daemonconfig.Load(systemd.SystemConfigPath)
	if err != nil {
		return fmt.Errorf("reading what this host guards: %w", err)
	}
	users, err := inst.ListUsers()
	if err != nil {
		return fmt.Errorf("listing users: %w", err)
	}
	gains := inst.AccessChanges(running, next, cfg, users)
	if len(gains) == 0 {
		fmt.Fprintln(out, "No program gains access to what this host guards.")
		return nil
	}
	fmt.Fprintln(out, "On this host it allows more:")
	for _, g := range gains {
		fmt.Fprintf(out, "  + %s\n", logging.SanitizeText(g))
	}
	return nil
}

// catalogApplyWait outlasts a refresh and a reload of a large config; an open edit-protected session
// can hold the change back for longer.
const catalogApplyWait = 90 * time.Second

// awaitCatalog reports what the daemon did with the approved version.
func awaitCatalog(out io.Writer, l *binledger.Ledger, version string, wait time.Duration) error {
	for deadline := time.Now().Add(wait); ; time.Sleep(300 * time.Millisecond) {
		all, err := l.Catalogs()
		if err != nil {
			return err
		}
		settled, err := l.SettledCatalog()
		if err != nil {
			return err
		}
		for i := range all {
			c := &all[i]
			if c.Version != version {
				continue
			}
			switch {
			case c.State == binledger.CatalogActive && settled == version:
				fmt.Fprintf(out, "Catalog %s is in use.\n", version)
				return nil
			case c.State == binledger.CatalogRejected:
				return fmt.Errorf("catalog %s was not applied, the previous one stays in use: %s", version, logging.SanitizeText(c.Note))
			case c.State == binledger.CatalogApproved && c.Note != "":
				return fmt.Errorf("catalog %s waits for the next reload or start of the daemon: %s", version, logging.SanitizeText(c.Note))
			}
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("catalog %s is not applied yet (an open edit-protected session holds it back): see "+
				"`app-listener update catalog status`", version)
		}
	}
}

func catalogStatus(out io.Writer, l *binledger.Ledger, running *inst.Catalog) error {
	own := inst.Embedded().Version()
	fmt.Fprintf(out, "In use:     %s\nBuilt in:   %s\n", running.Version(), own)
	all, err := l.Catalogs()
	if err != nil {
		return err
	}
	for i := range all {
		c := &all[i]
		if c.State == binledger.CatalogActive {
			continue
		}
		line := fmt.Sprintf("%-11s %s", string(c.State)+":", c.Version)
		if c.Note != "" {
			line += " (" + logging.SanitizeText(c.Note) + ")"
		}
		fmt.Fprintln(out, line)
	}
	last, err := l.LastCatalogCheck()
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "Last check: %s\n", checkTime(last.CheckedAt))
	if last.Error != "" {
		fmt.Fprintf(out, "  failed: %s\n  last one that worked: %s\n", logging.SanitizeText(last.Error), checkTime(last.Succeeded))
	}
	return nil
}

func checkTime(t time.Time) string {
	if t.IsZero() {
		return "never"
	}
	return t.Format("2006-01-02 15:04")
}

func verifyCatalog(out io.Writer, path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	cat, err := inst.DecodeCatalog(data)
	if err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	for _, name := range cat.RuledNames() {
		if err = guard.CheckLaunchRules(cat.LaunchRules(name)); err != nil {
			return fmt.Errorf("%s: launch rules of %s: %w", path, name, err)
		}
	}
	fmt.Fprintf(out, "%s: catalog %s is valid for app-listener %s\n", path, cat.Version(), constants.Version)
	dir := filepath.Dir(path)
	index, err := os.ReadFile(filepath.Join(dir, catalog.IndexFile))
	if errors.Is(err, os.ErrNotExist) {
		fmt.Fprintf(out, "no %s next to it: the signature was not checked\n", catalog.IndexFile)
		return nil
	}
	if err != nil {
		return err
	}
	sig, err := os.ReadFile(filepath.Join(dir, catalog.SignatureFile))
	if err != nil {
		return err
	}
	b := catalog.Bundle{Version: cat.Version(), Index: index, Signature: sig, Catalog: data}
	if _, _, err := b.Verify(); err != nil {
		return err
	}
	fmt.Fprintln(out, "signed: yes")
	return nil
}
