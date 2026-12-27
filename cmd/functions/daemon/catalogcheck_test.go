package daemon

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Virgula0/app-listener/internal/binledger"
	"github.com/Virgula0/app-listener/internal/catalog"
	"github.com/Virgula0/app-listener/internal/catalogstore"
	"github.com/Virgula0/app-listener/internal/daemonconfig"
	"github.com/Virgula0/app-listener/internal/install"
)

const discordLine = `"%HOME%/.config/discord/*/Discord": [`

// stagedFixture is applyFixture with the release staged by the daemon's own check, under mode.
func stagedFixture(t *testing.T, mode string, next *install.Catalog) (*catalogRefresher, *fakeEngine, *fakeCatalogs, string) {
	t.Helper()
	r, e, l, confPath, _ := applyFixture(t)
	setMode(t, r, confPath, mode)
	loadCatalog = func(*catalog.Bundle) (*install.Catalog, error) { return next, nil }
	l.staged, l.approved = l.approved, nil
	l.staged.State = binledger.CatalogStaged
	return r, e, l, confPath
}

func setMode(t *testing.T, r *catalogRefresher, confPath, mode string) {
	t.Helper()
	if mode == "" {
		return
	}
	if err := os.WriteFile(confPath, append(r.cfg.Raw, "\n[settings]\ncatalog_updates: "+mode+"\n"...), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := daemonconfig.Load(confPath)
	if err != nil {
		t.Fatal(err)
	}
	r.cfg = cfg
}

func TestStagedReleaseIsAppliedAloneOnlyWhenNothingGainsAccess(t *testing.T) {
	gains := []string{discordLine, `"/usr/bin/discord-next": ["*"], ` + discordLine}
	elsewhere := []string{`"/usr/bin/aws": [`, `"/usr/bin/aws-next": ["*"], "/usr/bin/aws": [`}
	for name, c := range map[string]struct {
		mode    string
		change  []string
		applied bool
		note    string
	}{
		"no gain":                    {"", nil, true, ""},
		"auto spelled out":           {"auto", nil, true, ""},
		"an app not guarded here":    {"", elsewhere, true, ""},
		"a program not installed":    {"", gains, false, "it allows 1 more"},
		"no gain, but notify":        {"notify", nil, false, "catalog_updates is notify"},
		"off, staged by an old mode": {"off", nil, false, ""},
	} {
		t.Run(name, func(t *testing.T) {
			r, e, l, _ := stagedFixture(t, c.mode, newerCatalog(t, c.change...))
			r.applyWaiting()
			if applied := l.active == "1.99.0"; applied != c.applied || applied != (len(e.steps) > 0) {
				t.Errorf("applied %v, steps %q, rejected for %q", applied, e.steps, l.why)
			}
			if (l.staged != nil) == c.applied || !strings.Contains(l.note, c.note) || (l.note == "") != (c.note == "") {
				t.Errorf("staged %v, note %q", l.staged, l.note)
			}
		})
	}
}

// The verdict is taken where the release is applied: it is another one once the app is guarded.
func TestStagedReleaseIsJudgedAgainAfterAReload(t *testing.T) {
	next := newerCatalog(t, `"/usr/bin/aws": [`, `"/usr/bin/aws-next": ["*"], "/usr/bin/aws": [`)
	r, e, l, confPath := stagedFixture(t, "", next)
	edited := append(r.cfg.Raw, "# operator edit\n"...)
	if err := os.WriteFile(confPath, edited, 0o600); err != nil {
		t.Fatal(err)
	}
	r.applyWaiting()
	if l.staged == nil || l.approved != nil || len(e.steps) != 0 || !strings.Contains(l.note, "changed since") {
		t.Fatalf("postponed: staged %v, approved %v, steps %q, note %q", l.staged, l.approved, e.steps, l.note)
	}
	users, _ := r.listUsers()
	aws := users[0].Home + "/.aws"
	mkdirs(t, aws)
	if err := os.WriteFile(confPath, append(edited, "\n[watch "+aws+"]\nneed_encryption: false\n/usr/bin/aws\n"...), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := daemonconfig.Load(confPath)
	if err != nil {
		t.Fatal(err)
	}
	r.cfg = cfg
	r.applyWaiting()
	if l.active == "1.99.0" || l.staged == nil || !strings.Contains(l.note, "it allows 1 more") {
		t.Errorf("active %s, staged %v, note %q", l.active, l.staged, l.note)
	}
}

// A section missing at load is guarded once its folder is back: an app removed for now, a home not
// mounted yet.
func TestStagedReleaseCountsAbsentSections(t *testing.T) {
	next := newerCatalog(t, `"/usr/bin/aws": [`, `"/usr/bin/aws-next": ["*"], "/usr/bin/aws": [`)
	for _, user := range []int{0, 1} { // the second one's home is missing
		r, e, l, confPath := stagedFixture(t, "", next)
		users, _ := r.listAccounts()
		conf := append(r.cfg.Raw, "\n[watch "+users[user].Home+"/.aws]\nneed_encryption: false\n/usr/bin/aws\n"...)
		if err := os.WriteFile(confPath, conf, 0o600); err != nil {
			t.Fatal(err)
		}
		cfg, err := daemonconfig.Load(confPath)
		if err != nil {
			t.Fatal(err)
		}
		r.cfg = cfg
		r.applyWaiting()
		if l.active == "1.99.0" || l.staged == nil || len(e.steps) != 0 || !strings.Contains(l.note, "it allows 1 more") {
			t.Errorf("%s: active %s, staged %v, steps %q, note %q", users[user].Name, l.active, l.staged, e.steps, l.note)
		}
	}
}

func TestStagedReleaseThatFailsIsNotTriedAgain(t *testing.T) {
	r, e, l, _ := stagedFixture(t, "", newerCatalog(t))
	e.failReload = 1
	r.applyWaiting()
	if l.rejected != "1.99.0" || l.staged != nil {
		t.Fatalf("rejected %q, staged %v", l.rejected, l.staged)
	}
	steps := len(e.steps)
	c := &catalogChecker{r: r, check: found("1.99.0")}
	if err := c.once(t.Context()); err != nil || l.staged != nil || len(e.steps) != steps {
		t.Errorf("%v, staged %v, steps %q", err, l.staged, e.steps)
	}
}

func found(version string) func(context.Context, *install.Catalog) (*catalogstore.Update, string, error) {
	return func(context.Context, *install.Catalog) (*catalogstore.Update, string, error) {
		return &catalogstore.Update{Bundle: &catalog.Bundle{Version: version}}, "", nil
	}
}

func TestCheckerStagesAndApplies(t *testing.T) {
	r, _, l, _, _ := applyFixture(t)
	l.approved = nil
	c := &catalogChecker{r: r, times: checkTimes{every: time.Hour, retry: time.Hour, retryMax: time.Hour, poll: time.Millisecond},
		last:  func() (binledger.CatalogCheck, error) { return binledger.CatalogCheck{CheckedAt: time.Now()}, nil },
		check: found("1.99.0")}
	calls := make(chan struct{}, 1)
	check := c.check
	c.check = func(ctx context.Context, cat *install.Catalog) (*catalogstore.Update, string, error) {
		defer func() { calls <- struct{}{} }()
		return check(ctx, cat)
	}
	stopped := make(chan struct{})
	go func() { c.run(); close(stopped) }()
	<-calls
	<-calls // the first one's outcome is in
	close(r.done)
	select {
	case <-stopped:
	case <-calls:
		<-stopped
	}
	if l.active != "1.99.0" {
		t.Errorf("active %s, staged %v, why %q", l.active, l.staged, l.why)
	}
}

func TestCheckerIsSilentWhenOff(t *testing.T) {
	r, _, _, confPath, _ := applyFixture(t)
	setMode(t, r, confPath, "off")
	c := &catalogChecker{r: r, times: checkTimes{poll: time.Millisecond},
		last: func() (binledger.CatalogCheck, error) { return binledger.CatalogCheck{}, nil },
		check: func(context.Context, *install.Catalog) (*catalogstore.Update, string, error) {
			t.Error("looked for a release")
			return nil, "", nil
		}}
	time.AfterFunc(50*time.Millisecond, func() { close(r.done) })
	c.run()
}

func TestCheckerSurvivesAPanic(t *testing.T) {
	r, _, _, _, _ := applyFixture(t)
	c := &catalogChecker{r: r, check: func(context.Context, *install.Catalog) (*catalogstore.Update, string, error) {
		panic("bad file")
	}}
	if err := c.once(t.Context()); err == nil || !strings.Contains(err.Error(), "bad file") {
		t.Errorf("err = %v", err)
	}
}

func TestCheckDue(t *testing.T) {
	ready := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	now := ready.Add(time.Hour)
	ago := func(d time.Duration) time.Time { return now.Add(-d) }
	failed := func(at time.Time) binledger.CatalogCheck {
		return binledger.CatalogCheck{CheckedAt: at, Succeeded: ago(300 * time.Hour), Error: "offline"}
	}
	ok := func(at time.Time) binledger.CatalogCheck { return binledger.CatalogCheck{CheckedAt: at, Succeeded: at} }
	first := ready.Add(5 * time.Minute)
	for name, c := range map[string]struct {
		last     binledger.CatalogCheck
		failures int
		want     time.Time
	}{
		"never":                  {binledger.CatalogCheck{}, 0, first},
		"checked before a start": {ok(ago(3 * time.Hour)), 0, ago(3 * time.Hour).Add(24 * time.Hour)},
		"long ago":               {ok(ago(90 * time.Hour)), 0, first},
		"failed once":            {failed(ago(time.Minute)), 1, ago(time.Minute).Add(15 * time.Minute)},
		"failed three times":     {failed(ago(time.Minute)), 3, ago(time.Minute).Add(time.Hour)},
		"failed for a day":       {failed(ago(time.Minute)), 90, ago(time.Minute).Add(6 * time.Hour)},
		"clock set back":         {ok(now.Add(1000 * time.Hour)), 0, first},
	} {
		if got := defaultCheckTimes.due(c.last, c.failures, ready, now); !got.Equal(c.want) {
			t.Errorf("%s: %s, want %s", name, got, c.want)
		}
	}
}
