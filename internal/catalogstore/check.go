package catalogstore

import (
	"context"
	"fmt"

	"github.com/Virgula0/app-listener/internal/binledger"
	"github.com/Virgula0/app-listener/internal/catalog"
	"github.com/Virgula0/app-listener/internal/constants"
	"github.com/Virgula0/app-listener/internal/install"
)

// Update is a release newer than the running catalog, downloaded and checked.
type Update struct {
	Bundle  *catalog.Bundle
	Catalog *install.Catalog
}

// Source is where releases come from: catalog.Client.
type Source interface {
	Index(ctx context.Context) (ix *catalog.Index, data, sig []byte, err error)
	Catalog(ctx context.Context, r *catalog.Release) ([]byte, error)
}

// Check looks for a release newer than running and records the check in l. No update is not an
// error; blocked then names a newer release this app-listener is too old for, "" when there is none.
func Check(ctx context.Context, l *binledger.Ledger, src Source, running *install.Catalog) (up *Update, blocked string, err error) {
	serial, up, blocked, err := check(ctx, l, src, running)
	if noteErr := l.RecordCatalogCheck(serial, err); noteErr != nil && err == nil {
		// The serial is what refuses a replayed index next time.
		return nil, "", fmt.Errorf("recording the check: %w", noteErr)
	}
	return up, blocked, err
}

func check(ctx context.Context, l *binledger.Ledger, src Source, running *install.Catalog) (
	serial int64, up *Update, blocked string, err error) {
	last, err := l.LastCatalogCheck()
	if err != nil {
		return 0, nil, "", err
	}
	ix, data, sig, err := src.Index(ctx)
	if err != nil {
		return 0, nil, "", err
	}
	if serialErr := ix.CheckSerial(last.Serial); serialErr != nil {
		return 0, nil, "", serialErr
	}
	best, newest := ix.Pick(install.CatalogMajor, constants.Version)
	if newest != nil && catalog.Newer(newest.Version, running.Version()) {
		blocked = newest.Version
	}
	if best == nil || !catalog.Newer(best.Version, running.Version()) {
		return ix.Serial, nil, blocked, nil
	}
	text, err := src.Catalog(ctx, best)
	if err != nil {
		return 0, nil, "", err
	}
	b := &catalog.Bundle{Version: best.Version, Index: data, Signature: sig, Catalog: text}
	next, err := load(b)
	if err != nil {
		return 0, nil, "", err
	}
	if err := install.CheckSuccessor(running, next); err != nil {
		return 0, nil, "", fmt.Errorf("catalog %s may not follow %s: %w", next.Version(), running.Version(), err)
	}
	return ix.Serial, &Update{Bundle: b, Catalog: next}, blocked, nil
}
