package catalogstore

import (
	"fmt"
	"time"

	"github.com/Virgula0/app-listener/internal/binledger"
	"github.com/Virgula0/app-listener/internal/catalog"
	"github.com/Virgula0/app-listener/internal/daemonconfig"
	"github.com/Virgula0/app-listener/internal/install"
	"github.com/Virgula0/app-listener/internal/logging"
	"github.com/Virgula0/app-listener/internal/systemd"
)

// Offer is a release the operator can move this host to, with what it changes here.
type Offer struct {
	From, Version string
	// Changes counts the entries that differ, whatever they do here.
	Changes int
	// Gains is what it allows on this host that the catalog in use doesn't (install.AccessChanges).
	Gains    []string
	Rollback bool
	// Dropped is why this host gave the release up before, "" when it did not.
	Dropped string

	bundle *catalog.Bundle
}

// NewOffer describes moving from running to next, the catalog of b.
func NewOffer(l *binledger.Ledger, running, next *install.Catalog, b *catalog.Bundle, rollback bool) (*Offer, error) {
	changes, err := next.Diff(running)
	if err != nil {
		return nil, err
	}
	cfg, err := daemonconfig.Load(systemd.SystemConfigPath)
	if err != nil {
		return nil, fmt.Errorf("reading what this host guards: %w", err)
	}
	users, err := install.ListAccounts()
	if err != nil {
		return nil, fmt.Errorf("listing users: %w", err)
	}
	stored, err := l.Catalogs()
	if err != nil {
		return nil, err
	}
	o := &Offer{From: running.Version(), Version: next.Version(), Changes: len(changes),
		Gains: install.AccessChanges(running, next, cfg, users), Rollback: rollback, bundle: b}
	for i := range stored {
		if c := &stored[i]; c.State == binledger.CatalogRejected && c.Version == b.Version {
			o.Dropped = c.Note
		}
	}
	return o, nil
}

// Approve hands o to the daemon. False: none runs, and it uses o from its next start. True: it was
// asked to apply o now, and Await says how that went.
func (o *Offer) Approve(l *binledger.Ledger) (applying bool, err error) {
	if err := l.ApproveCatalog(o.bundle, o.Rollback); err != nil {
		return false, fmt.Errorf("storing catalog %s: %w", o.Version, err)
	}
	if !systemd.IsDaemonActive() {
		return false, nil
	}
	if err := systemd.ReloadDaemonIfActive(); err != nil {
		return false, fmt.Errorf("catalog %s is stored, but reloading the daemon failed (%w): run `systemctl reload %s`",
			o.Version, err, systemd.DaemonServiceName)
	}
	return true, nil
}

// ApplyWait outlasts a refresh and a reload of a large config; an open edit-protected session can hold
// the change back for longer.
const ApplyWait = 90 * time.Second

// Await waits for the daemon to use the approved version: nil once it does, else why it doesn't.
func Await(l *binledger.Ledger, version string, wait time.Duration) error {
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
