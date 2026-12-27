package editprotected

import (
	"context"
	"errors"
	"fmt"

	"github.com/Virgula0/app-listener/internal/binledger"
	"github.com/Virgula0/app-listener/internal/bintrust"
	"github.com/Virgula0/app-listener/internal/catalog"
	"github.com/Virgula0/app-listener/internal/catalogstore"
	"github.com/Virgula0/app-listener/internal/daemonconfig"
	"github.com/Virgula0/app-listener/internal/editbackend"
	inst "github.com/Virgula0/app-listener/internal/install"
	"github.com/Virgula0/app-listener/internal/systemd"
)

// The catalog ops are `update catalog`, which needs only root: they run before AUTH because the
// window names no path, and no catalog but a signed one this process fetched or stored itself.

// withCatalogs runs with the catalog in use, the built-in one when the stored one is damaged: as
// `update catalog`, which replaces a damaged one.
func withCatalogs(run func(l *binledger.Ledger, running *inst.Catalog, damaged error) (*editbackend.Message, error)) (*editbackend.Message, error) {
	l, err := bintrust.OpenLedger()
	if err != nil {
		return nil, err
	}
	defer l.Close()
	running, damaged := catalogstore.Active(l)
	inst.Use(running)
	return run(l, running, damaged)
}

func (b *backend) catalogStatus(*editbackend.Request) (*editbackend.Message, error) {
	return withCatalogs(func(l *binledger.Ledger, running *inst.Catalog, damaged error) (*editbackend.Message, error) {
		all, err := l.Catalogs()
		if err != nil {
			return nil, err
		}
		last, err := l.LastCatalogCheck()
		if err != nil {
			return nil, err
		}
		st := &editbackend.CatalogStatus{InUse: running.Version(), BuiltIn: inst.Embedded().Version(),
			CheckedAt: last.CheckedAt, CheckErr: last.Error}
		if damaged != nil {
			st.Damaged = damaged.Error()
		}
		if cfg, err := daemonconfig.Load(systemd.SystemConfigPath); err == nil {
			st.Updates = cfg.CatalogUpdateMode()
		}
		for i := range all {
			if c := &all[i]; c.State != binledger.CatalogActive {
				st.Stored = append(st.Stored, editbackend.CatalogRelease{Version: c.Version, State: string(c.State), Note: c.Note})
			}
		}
		return &editbackend.Message{Catalog: st}, nil
	})
}

func (b *backend) catalogCheck(*editbackend.Request) (*editbackend.Message, error) {
	return withCatalogs(func(l *binledger.Ledger, running *inst.Catalog, _ error) (*editbackend.Message, error) {
		b.offer = nil
		up, blocked, err := catalogstore.Check(context.Background(), l, catalog.NewClient(catalog.Download), running)
		if err != nil {
			return nil, fmt.Errorf("checking for a new catalog: %w", err)
		}
		if up == nil {
			return &editbackend.Message{CatalogBlocked: blocked}, nil
		}
		m, err := b.offerCatalog(l, running, up.Catalog, up.Bundle, false)
		if err == nil {
			m.CatalogBlocked = blocked
		}
		return m, err
	})
}

func (b *backend) catalogRollback(*editbackend.Request) (*editbackend.Message, error) {
	return withCatalogs(func(l *binledger.Ledger, running *inst.Catalog, _ error) (*editbackend.Message, error) {
		b.offer = nil
		bundle, next, err := catalogstore.RollbackTarget(l, running)
		if err != nil {
			return nil, err
		}
		return b.offerCatalog(l, running, next, bundle, true)
	})
}

func (b *backend) offerCatalog(l *binledger.Ledger, running, next *inst.Catalog, bundle *catalog.Bundle, rollback bool) (*editbackend.Message, error) {
	o, err := catalogstore.NewOffer(l, running, next, bundle, rollback)
	if err != nil {
		return nil, err
	}
	b.offer = o
	return &editbackend.Message{CatalogOffer: &editbackend.CatalogOffer{From: o.From, Version: o.Version, Changes: o.Changes,
		Gains: o.Gains, Rollback: o.Rollback, Dropped: o.Dropped}}, nil
}

// catalogUse hands the offered catalog to the daemon and answers once it is in use, or why it isn't.
func (b *backend) catalogUse(req *editbackend.Request) (*editbackend.Message, error) {
	o := b.offer
	if o == nil || req.Version != o.Version {
		return nil, errors.New("that catalog was not reviewed in this session")
	}
	b.offer = nil
	return withCatalogs(func(l *binledger.Ledger, running *inst.Catalog, _ error) (*editbackend.Message, error) {
		if running.Version() != o.From {
			return nil, fmt.Errorf("the catalog in use changed meanwhile (%s, it was %s): review it again", running.Version(), o.From)
		}
		applying, err := o.Approve(l)
		if err != nil || !applying {
			return nil, err
		}
		if err := catalogstore.Await(l, o.Version, catalogstore.ApplyWait); err != nil {
			return nil, err
		}
		return &editbackend.Message{CatalogApplied: true}, nil
	})
}
