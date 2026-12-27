// Package catalogstore decides which catalog a process works with: the one compiled into the binary
// or a newer signed release kept in binaries.db, and moves a release through that database
// (`update catalog`, the daemon). Every load checks the release again: the database is only storage.
package catalogstore

import (
	"errors"
	"fmt"
	"os"

	log "github.com/sirupsen/logrus"

	"github.com/Virgula0/app-listener/internal/binledger"
	"github.com/Virgula0/app-listener/internal/catalog"
	"github.com/Virgula0/app-listener/internal/constants"
	"github.com/Virgula0/app-listener/internal/install"
)

// Load verifies b and decodes its catalog, refusing one this binary is too old for.
func Load(b *catalog.Bundle) (*install.Catalog, error) {
	_, r, err := b.Verify()
	if err != nil {
		return nil, err
	}
	if err = r.RunsOn(constants.Version); err != nil {
		return nil, fmt.Errorf("catalog %s: %w", b.Version, err)
	}
	cat, err := install.DecodeCatalog(b.Catalog)
	if err != nil {
		return nil, err
	}
	if cat.Version() != b.Version || cat.Requires() != r.Requires {
		return nil, fmt.Errorf("catalog %s: the file says %s, needing %+v", b.Version, cat.Version(), cat.Requires())
	}
	return cat, nil
}

// load is Load; a test seam, as tests can't sign.
var load = Load

// active returns the stored catalog in use, nil when the embedded one is: none is stored, or an
// app-listener update brought one at least as new.
func active(l *binledger.Ledger, state binledger.CatalogState) (*install.Catalog, error) {
	c, err := l.CatalogIn(state)
	if err != nil || c == nil || !catalog.Newer(c.Version, install.Embedded().Version()) {
		return nil, err
	}
	return load(&c.Bundle)
}

// Active returns the catalog l says is in use, the embedded one when the stored one can't be: err
// then says why.
func Active(l *binledger.Ledger) (*install.Catalog, error) {
	cat, err := active(l, binledger.CatalogActive)
	if cat == nil {
		cat = install.Embedded()
	}
	return cat, err
}

// UseActive makes a command work with the catalog the daemon uses. Never fatal: a command must work
// before the first install and with a damaged database.
func UseActive() {
	if _, err := os.Stat(binledger.DefaultPath); err != nil {
		return
	}
	l, err := binledger.Open(binledger.DefaultPath)
	if err == nil {
		defer l.Close()
		var cat *install.Catalog
		cat, err = Active(l)
		install.Use(cat)
	}
	if err != nil {
		log.Warnf("reading the updated catalog: %v: using the built-in one (%s)", err, install.Current().Version())
	}
}

// AtStart picks the catalog a daemon starts with. An approved release becomes the active one here:
// its rules are then in force before the refresh after the start writes its grants. One that fits
// refuses is rejected. A rollback stays approved for the running daemon.
//
// The release in use is given up only when it is damaged, for the one before it, at worst the embedded.
// It is never given up for not fitting: daemon.conf holds its grants, and a user can make it unfit (a
// symlink in their home decides which rules a line gets), so its rules would go and the grants stay.
func AtStart(l *binledger.Ledger, fits func(*install.Catalog) error) *install.Catalog {
	dropCovered(l)
	if cat := activateApproved(l, fits); cat != nil {
		return cat
	}
	for _, state := range []binledger.CatalogState{binledger.CatalogActive, binledger.CatalogPrevious} {
		cat, err := active(l, state)
		if err == nil && cat != nil {
			return cat
		}
		if err == nil {
			break // none stored: the embedded one is the one in use
		}
		log.Errorf("daemon: CRITICAL: the %s catalog can't be used (%v): falling back to an older one, whose rules may "+
			"not cover programs the newer one whitelisted. Run `app-listener update catalog`", state, err)
	}
	return install.Embedded()
}

// Withdraw gives up cat, which the daemon failed to start with because of why, and returns the catalog
// used before it. nil when daemon.conf may hold grants of cat, or of any newer than the one before: the
// rules for them would go while they stay.
func Withdraw(l *binledger.Ledger, cat *install.Catalog, why error) *install.Catalog {
	settled, err := l.SettledCatalog()
	if err != nil || cat == install.Embedded() || settled == cat.Version() {
		return nil
	}
	before, err := active(l, binledger.CatalogPrevious)
	if err != nil {
		return nil
	}
	if before == nil {
		before = install.Embedded()
	}
	if settled != "" && catalog.Newer(settled, before.Version()) {
		return nil
	}
	if err := l.RejectCatalog(cat.Version(), before.Version(), why.Error()); err != nil {
		log.Errorf("daemon: marking catalog %s rejected: %v", cat.Version(), err)
		return nil
	}
	return before
}

func activateApproved(l *binledger.Ledger, fits func(*install.Catalog) error) *install.Catalog {
	c, err := l.CatalogIn(binledger.CatalogApproved)
	if err != nil {
		log.Errorf("daemon: reading the approved catalog: %v", err)
		return nil
	}
	if c == nil || c.Rollback {
		return nil // a rollback drops the newer catalog's lines first, which only the running daemon does
	}
	cat, err := load(&c.Bundle)
	if err == nil {
		err = fits(cat)
	}
	if inUse, readErr := l.CatalogIn(binledger.CatalogActive); err == nil {
		if err = readErr; err == nil && inUse != nil && !catalog.Newer(c.Version, inUse.Version) {
			err = fmt.Errorf("it is not newer than %s", inUse.Version)
		}
	}
	if err != nil {
		log.Errorf("daemon: catalog %s was approved but can't be used: %v", c.Version, err)
		if rejectErr := l.RejectCatalog(c.Version, "", err.Error()); rejectErr != nil {
			log.Errorf("daemon: marking catalog %s rejected: %v", c.Version, rejectErr)
		}
		return nil
	}
	if err := l.ActivateCatalog(c.Version); err != nil {
		log.Errorf("daemon: activating catalog %s: %v", c.Version, err)
		return nil
	}
	log.Infof("daemon: catalog %s is in use", c.Version)
	return cat
}

// dropCovered forgets the stored releases the embedded catalog is at least as new as: an app-listener
// update replaced them. An approved rollback to the embedded version stays.
func dropCovered(l *binledger.Ledger) {
	all, err := l.Catalogs()
	if err != nil {
		log.Errorf("daemon: reading the stored catalogs: %v", err)
		return
	}
	for i := range all {
		c := &all[i]
		if catalog.Newer(c.Version, install.Embedded().Version()) ||
			c.State == binledger.CatalogApproved && c.Rollback && c.Version == install.Embedded().Version() {
			continue
		}
		if err := l.DropCatalog(c.Version); err != nil {
			log.Errorf("daemon: forgetting catalog %s: %v", c.Version, err)
		}
	}
}

// RollbackTarget is the release `update catalog rollback` returns to from running: the one used
// before it, else the embedded one.
func RollbackTarget(l *binledger.Ledger, running *install.Catalog) (*catalog.Bundle, *install.Catalog, error) {
	own := install.Embedded()
	if !catalog.Newer(running.Version(), own.Version()) {
		return nil, nil, fmt.Errorf("catalog %s is the one built into this app-listener: it has no older one", own.Version())
	}
	c, err := l.CatalogIn(binledger.CatalogPrevious)
	if err != nil {
		return nil, nil, err
	}
	b := install.EmbeddedBundle()
	if c != nil && catalog.Newer(c.Version, own.Version()) && catalog.Newer(running.Version(), c.Version) {
		b = &c.Bundle
	}
	cat, err := load(b)
	if err != nil {
		if b.Version == own.Version() {
			err = errors.New("this build's own catalog is not a signed release")
		}
		return nil, nil, fmt.Errorf("going back to catalog %s: %w", b.Version, err)
	}
	return b, cat, nil
}
