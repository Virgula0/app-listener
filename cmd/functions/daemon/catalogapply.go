package daemon

import (
	"errors"
	"fmt"
	"os"
	"sync"

	log "github.com/sirupsen/logrus"

	"github.com/Virgula0/app-listener/internal/binledger"
	"github.com/Virgula0/app-listener/internal/catalog"
	"github.com/Virgula0/app-listener/internal/catalogstore"
	"github.com/Virgula0/app-listener/internal/daemonconfig"
	"github.com/Virgula0/app-listener/internal/guard"
	"github.com/Virgula0/app-listener/internal/install"
)

// catalogEngine is the running daemon (reloader) as a refresh or catalog change drives it, its lock
// held.
type catalogEngine interface {
	sync.Locker
	reload(cat *install.Catalog) (*daemonconfig.Config, error)
	tighten(prev, next *install.Catalog, running, planned *daemonconfig.Config) error
	restore(prev *install.Catalog, running *daemonconfig.Config, committed bool)
}

// catalogLedger is the stored catalogs' states (binledger.Ledger).
type catalogLedger interface {
	CatalogIn(state binledger.CatalogState) (*binledger.StoredCatalog, error)
	StageCatalog(b *catalog.Bundle) (bool, error)
	ActivateCatalog(version string) error
	RejectCatalog(version, prev, why string) error
	NoteCatalog(version, note string) error
	SettledCatalog() (string, error)
	SettleCatalog(version string) error
}

// startCatalog picks the catalog to start with (catalogstore.AtStart).
func startCatalog(cfg *daemonconfig.Config) *install.Catalog {
	if _, err := os.Stat(binledger.DefaultPath); err != nil {
		return install.Embedded() // the first start: nothing stored yet
	}
	l, err := binledger.Open(binledger.DefaultPath)
	if err != nil {
		log.Errorf("daemon: CRITICAL: opening the stored catalogs: %v: using the built-in one", err)
		return install.Embedded()
	}
	defer l.Close()
	return catalogstore.AtStart(l, func(cat *install.Catalog) error { return refuseUnfitLaunchRules(cat, cfg) })
}

// withdrawCatalog is catalogstore.Withdraw on the installed ledger.
func withdrawCatalog(cat *install.Catalog, why error) *install.Catalog {
	l, err := binledger.Open(binledger.DefaultPath)
	if err != nil {
		return nil
	}
	defer l.Close()
	return catalogstore.Withdraw(l, cat, why)
}

// catalogSettled reports whether cat's grants reached daemon.conf in an earlier run. An unreadable
// answer is no: applying them again in order is always safe.
func catalogSettled(l catalogLedger, cat *install.Catalog) bool {
	v, err := l.SettledCatalog()
	if err != nil {
		log.Errorf("daemon: reading the last applied catalog: %v", err)
	}
	return err == nil && v == cat.Version()
}

// settle writes the grants of the catalog the daemon started with, new since the last run.
func (r *catalogRefresher) settle(cat *install.Catalog, cfg *daemonconfig.Config, cause string) error {
	p, err := r.expand(cat, nil, cfg)
	if errors.Is(err, errUnloadedEdit) {
		log.Warnf("daemon: catalog refresh skipped: %v", err)
		return nil
	}
	if err != nil {
		return err
	}
	if p.changed() {
		log.Infof("daemon: catalog refresh (%s): applying %d changed section(s) of catalog %s", cause, len(p.changes), cat.Version())
		return r.applyChange(cat, cat, cfg, p)
	}
	log.Infof("daemon: catalog refresh (%s): no change with catalog %s", cause, cat.Version())
	return r.markSettled(cat)
}

func (r *catalogRefresher) markSettled(cat *install.Catalog) error {
	if err := r.ledger.SettleCatalog(cat.Version()); err != nil {
		return fmt.Errorf("recording that catalog %s is applied: %w", cat.Version(), err)
	}
	r.settled = true
	return nil
}

// errPostponed wraps a failure that left everything as it was: the release keeps waiting.
var errPostponed = errors.New("not applied yet")

// applyChange moves the running daemon from prev and running to next and p, so that no program ever
// has access before the rules restricting it are in force:
//
//	tighten  both versions' restrictions, on what is admitted now
//	store    next becomes the active catalog: a crash from here on starts with its rules
//	grant    daemon.conf, then the reload that admits p's programs
//	relax    the reload's own last step: only next's restrictions stay
//
// A rollback writes daemon.conf without the lines only prev admits (p.bare) before it stores next: next has
// no rules for those programs, so it must never be the stored catalog while they are listed.
//
// A failure undoes the steps done, last first. prev == next settles the catalog a start took from the
// database: it is stored already.
func (r *catalogRefresher) applyChange(prev, next *install.Catalog, running *daemonconfig.Config, p *refreshPlan) error {
	if err := r.engine.tighten(prev, next, running, p.cfg); err != nil {
		r.engine.restore(prev, running, false)
		return fmt.Errorf("%w: %w", errPostponed, err)
	}
	if prev != next {
		err := r.put(p, p.bare)
		if err == nil {
			err = r.ledger.ActivateCatalog(next.Version())
		}
		if err != nil {
			_ = r.unwrite(p, p.cur) // logged; prev, still the stored one, has rules for more than bare lists
			r.engine.restore(prev, running, false)
			return fmt.Errorf("%w: %w", errPostponed, err)
		}
	}
	committed := false
	err := r.write(p)
	if err == nil {
		var cfg *daemonconfig.Config
		cfg, err = r.engine.reload(next)
		committed = cfg != nil
	}
	if err != nil {
		if undoErr := r.unwrite(p, p.bare); undoErr != nil {
			// daemon.conf keeps next's grants: so must every later reload and start keep its rules.
			install.Use(next)
			r.settled = false
			return fmt.Errorf("%w; daemon.conf could not be restored either (%w): catalog %s stays the stored one", err, undoErr, next.Version())
		}
		if prev != next {
			if rejectErr := r.ledger.RejectCatalog(next.Version(), prev.Version(), err.Error()); rejectErr != nil {
				log.Errorf("daemon: CRITICAL: catalog %s failed but stays the stored one (%v): the next start uses it", next.Version(), rejectErr)
			} else {
				_ = r.unwrite(p, p.cur) // logged
			}
		}
		r.engine.restore(prev, running, committed)
		return err
	}
	return r.markSettled(next)
}

// applyWaiting applies the release that waits for the daemon: the one `update catalog` approved, else a
// staged one that needs no yes. It never returns an error: the outcome is in the ledger, where the
// command that approved it looks.
func (r *catalogRefresher) applyWaiting() {
	r.exclusive("catalog update", func(cat *install.Catalog, cfg *daemonconfig.Config) {
		c, err := r.ledger.CatalogIn(binledger.CatalogApproved)
		if err == nil && c == nil {
			c, err = r.stagedUnasked(cat, cfg)
		}
		if err != nil {
			log.Errorf("daemon: reading the waiting catalog: %v", err)
			return
		}
		if c == nil {
			return
		}
		switch err := r.applyStored(c, cat, cfg); {
		case err == nil:
			log.Infof("daemon: catalog %s is in use (it was %s)", c.Version, cat.Version())
		case errors.Is(err, errPostponed):
			log.Warnf("daemon: catalog %s: %v: it stays %s, and is tried again at the next reload or start", c.Version, err, c.State)
			if noteErr := r.ledger.NoteCatalog(c.Version, err.Error()); noteErr != nil {
				log.Errorf("daemon: noting why catalog %s waits: %v", c.Version, noteErr)
			}
		default:
			log.Errorf("daemon: catalog %s was not applied: %v — keeping %s", c.Version, err, cat.Version())
		}
	})
}

// stagedUnasked returns the staged release when it may be applied without a yes, nil otherwise. Judged
// where it is applied, under the engine's lock, and never recorded as approved: a section added since the
// check, or before the next start, can turn the same release into one that gives access.
func (r *catalogRefresher) stagedUnasked(cat *install.Catalog, cfg *daemonconfig.Config) (*binledger.StoredCatalog, error) {
	c, err := r.ledger.CatalogIn(binledger.CatalogStaged)
	if err != nil || c == nil || cfg.CatalogUpdateMode() == daemonconfig.CatalogUpdatesOff {
		return nil, err
	}
	why := "catalog_updates is " + cfg.CatalogUpdateMode()
	if cfg.CatalogUpdateMode() == daemonconfig.CatalogUpdatesAuto {
		next, err := loadCatalog(&c.Bundle)
		if err != nil {
			return c, nil //nolint:nilerr // applyStored loads it again and rejects it with this error
		}
		users, err := r.listAccounts()
		if err != nil {
			return nil, fmt.Errorf("listing users: %w", err)
		}
		gains := install.AccessChanges(cat, next, cfg, users)
		if len(gains) == 0 {
			return c, nil
		}
		why = fmt.Sprintf("it allows %d more thing(s) on this host", len(gains))
	}
	if why != c.Note {
		log.Warnf("daemon: catalog %s is available and waits for your yes (%s): `app-listener update catalog` shows what "+
			"it changes and asks", c.Version, why)
		if err := r.ledger.NoteCatalog(c.Version, why); err != nil {
			log.Errorf("daemon: noting why catalog %s waits: %v", c.Version, err)
		}
	}
	return nil, nil
}

// loadCatalog is catalogstore.Load; a test seam, as tests can't sign.
var loadCatalog = catalogstore.Load

func (r *catalogRefresher) applyStored(c *binledger.StoredCatalog, cat *install.Catalog, cfg *daemonconfig.Config) error {
	reject := func(err error) error {
		if rejectErr := r.ledger.RejectCatalog(c.Version, cat.Version(), err.Error()); rejectErr != nil {
			log.Errorf("daemon: marking catalog %s rejected: %v", c.Version, rejectErr)
		}
		return err
	}
	next, err := loadCatalog(&c.Bundle)
	if err != nil {
		return reject(err)
	}
	var leaving *install.Catalog
	if c.Rollback {
		leaving = cat
	} else if err = mayFollow(cat, next); err != nil {
		return reject(err)
	}
	p, err := r.expand(next, leaving, cfg)
	if err != nil {
		return fmt.Errorf("%w: %w", errPostponed, err)
	}
	if err := refuseUnfitLaunchRules(next, p.cfg); err != nil {
		return reject(err)
	}
	if err := fitsTogether(cat, next, cfg, p.cfg); err != nil {
		if c.Rollback {
			return reject(err) // a start doesn't apply one (catalogstore.AtStart)
		}
		return fmt.Errorf("%w: restart the daemon to apply it: %w", errPostponed, err)
	}
	return r.applyChange(cat, next, cfg, p)
}

// mayFollow: only a rollback the operator asked for goes back to an older catalog.
func mayFollow(cat, next *install.Catalog) error {
	if !catalog.Newer(next.Version(), cat.Version()) {
		return fmt.Errorf("catalog %s is not newer than %s", next.Version(), cat.Version())
	}
	return install.CheckSuccessor(cat, next)
}

// fitsTogether: the rules of both versions must fit the kernel's slots at once, for the live change
// only. A start has just the new ones.
func fitsTogether(prev, next *install.Catalog, running, planned *daemonconfig.Config) error {
	both := prev.Tightened(next)
	for _, cfg := range []*daemonconfig.Config{running, planned} {
		for path, rules := range launchRulesByPath(both, cfg) {
			if err := guard.CheckLaunchRules(rules); err != nil {
				return fmt.Errorf("the old and new launch rules of %s together: %w", path, err)
			}
		}
	}
	return nil
}
