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
applied, the catalog in use stays. The daemon also looks for one every day and
applies it when no program gains access here ([settings] catalog_updates).`,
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
	up, blocked, err := catalogstore.Check(ctx, l, catalog.NewClient(catalog.Download), running)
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
	return approveCatalog(out, l, running, up.Catalog, up.Bundle, false)
}

// approveCatalog shows what next changes, asks, and hands b to the daemon.
func approveCatalog(out io.Writer, l *binledger.Ledger, running, next *inst.Catalog, b *catalog.Bundle, rollback bool) error {
	offer, err := catalogstore.NewOffer(l, running, next, b, rollback)
	if err != nil {
		return err
	}
	describeOffer(out, offer)
	if !catalogYes {
		ok, confirmErr := wizard.ConfirmOnce(fmt.Sprintf("Use catalog %s?", offer.Version), "Use it")
		if confirmErr != nil {
			return confirmErr
		}
		if !ok {
			fmt.Fprintln(out, "Nothing changed.")
			return nil
		}
	}
	applying, err := offer.Approve(l)
	if err != nil {
		return err
	}
	if !applying {
		fmt.Fprintf(out, "Catalog %s is stored: the daemon uses it from its next start.\n", offer.Version)
		return nil
	}
	fmt.Fprintf(out, "Applying catalog %s ...\n", offer.Version)
	if err := catalogstore.Await(l, offer.Version, catalogstore.ApplyWait); err != nil {
		return err
	}
	fmt.Fprintf(out, "Catalog %s is in use.\n", offer.Version)
	return nil
}

func describeOffer(out io.Writer, o *catalogstore.Offer) {
	if o.Dropped != "" {
		fmt.Fprintf(out, "Catalog %s was dropped on this host before: %s\n", o.Version, logging.SanitizeText(o.Dropped))
	}
	fmt.Fprintf(out, "Catalog %s -> %s: %d change(s).\n", o.From, o.Version, o.Changes)
	if len(o.Gains) == 0 {
		fmt.Fprintln(out, "No program gains access to what this host guards.")
		return
	}
	fmt.Fprintln(out, "On this host it allows more:")
	for _, g := range o.Gains {
		fmt.Fprintf(out, "  + %s\n", logging.SanitizeText(g))
	}
}

func catalogStatus(out io.Writer, l *binledger.Ledger, running *inst.Catalog) error {
	own := inst.Embedded().Version()
	fmt.Fprintf(out, "In use:     %s\nBuilt in:   %s\n", running.Version(), own)
	if cfg, err := daemonconfig.Load(systemd.SystemConfigPath); err == nil {
		fmt.Fprintf(out, "Updates:    %s\n", cfg.CatalogUpdateMode())
	}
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
		if c.State == binledger.CatalogStaged {
			fmt.Fprintln(out, "  waits for your yes: `app-listener update catalog` shows what it changes and asks")
		}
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
