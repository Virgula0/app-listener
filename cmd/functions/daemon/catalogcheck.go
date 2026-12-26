package daemon

import (
	"context"
	"fmt"
	"math/rand/v2"
	"time"

	log "github.com/sirupsen/logrus"

	"github.com/Virgula0/app-listener/internal/binledger"
	"github.com/Virgula0/app-listener/internal/catalog"
	"github.com/Virgula0/app-listener/internal/catalogfetch"
	"github.com/Virgula0/app-listener/internal/catalogstore"
	"github.com/Virgula0/app-listener/internal/daemonconfig"
	"github.com/Virgula0/app-listener/internal/install"
	"github.com/Virgula0/app-listener/internal/logging"
)

// checkTimes is when the daemon looks for a new catalog release.
type checkTimes struct {
	// first is the wait after READY=1. Never before it: a guarded VPN's kill switch can hold the
	// network until the daemon has unlocked its vault.
	first, every time.Duration
	// retry doubles at each failure in a row, up to retryMax.
	retry, retryMax time.Duration
	// poll bounds how late a check is: a timer for the whole wait would stand still in a suspend.
	poll time.Duration
}

var defaultCheckTimes = checkTimes{first: 5 * time.Minute, every: 24 * time.Hour, retry: 15 * time.Minute,
	retryMax: 6 * time.Hour, poll: 5 * time.Minute}

// due returns when the next check is, ready being when the daemon was and failures how many of its own
// checks failed in a row.
func (t *checkTimes) due(last binledger.CatalogCheck, failures int, ready, now time.Time) time.Time {
	at := ready.Add(t.first)
	next := time.Time{}
	switch {
	case failures > 0:
		wait := t.retry
		for i := 1; i < failures && wait < t.retryMax; i++ {
			wait *= 2
		}
		next = last.CheckedAt.Add(min(wait, t.retryMax))
	case !last.Succeeded.IsZero():
		next = last.Succeeded.Add(t.every)
	}
	// A check in the future is a clock set back since: it says nothing.
	if last.CheckedAt.After(now) || next.Before(at) {
		return at
	}
	return next
}

// catalogChecker looks for new catalog releases while the daemon runs ([settings] catalog_updates).
type catalogChecker struct {
	r     *catalogRefresher
	times checkTimes
	last  func() (binledger.CatalogCheck, error)
	check func(ctx context.Context, running *install.Catalog) (up *catalogstore.Update, blocked string, err error)
}

func newCatalogChecker(r *catalogRefresher, l *binledger.Ledger) *catalogChecker {
	times := catalogCheckTimes()
	times.every += rand.N(time.Hour) //nolint:gosec // spreads the hosts' checks, no secret
	src := catalog.NewClient(catalogfetch.Get)
	return &catalogChecker{r: r, times: times, last: l.LastCatalogCheck,
		check: func(ctx context.Context, running *install.Catalog) (*catalogstore.Update, string, error) {
			return catalogstore.Check(ctx, l, src, running)
		}}
}

// run checks until the refresher stops.
func (c *catalogChecker) run() {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		select {
		case <-c.r.done:
			cancel()
		case <-ctx.Done():
		}
	}()
	ready, failures := time.Now(), 0
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(c.times.poll):
		}
		if _, cfg := c.r.inUse(); cfg.CatalogUpdateMode() == daemonconfig.CatalogUpdatesOff {
			continue
		}
		last, err := c.last()
		if err != nil {
			log.Errorf("daemon: reading the last catalog check: %v", err)
			continue
		}
		if now := time.Now(); now.Before(c.times.due(last, failures, ready, now)) {
			continue
		}
		if err := c.once(ctx); err != nil && ctx.Err() == nil {
			failures++
			log.Warnf("daemon: checking for a new catalog: %s", logging.SanitizeText(err.Error()))
			continue
		}
		failures = 0
	}
}

// once checks, and stages a new release: applyWaiting then decides whether it needs a yes.
func (c *catalogChecker) once(ctx context.Context) (err error) {
	defer func() {
		if p := recover(); p != nil {
			err = fmt.Errorf("panic: %v", p)
		}
	}()
	running, _ := c.r.inUse()
	up, blocked, err := c.check(ctx, running)
	if err != nil {
		return err
	}
	if blocked != "" {
		log.Infof("daemon: catalog %s needs a newer app-listener: run `app-listener update`", blocked)
	}
	if up == nil {
		return nil
	}
	staged, err := c.r.ledger.StageCatalog(up.Bundle)
	if err != nil {
		return fmt.Errorf("storing catalog %s: %w", up.Bundle.Version, err)
	}
	if staged { // else dropped on this host before, or approved already
		c.r.applyWaiting()
	}
	return nil
}
