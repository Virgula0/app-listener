package forensics

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/stretchr/testify/require"

	"github.com/Virgula0/app-listener/cmd/common"
	"github.com/Virgula0/app-listener/internal/forensics"
	"github.com/Virgula0/app-listener/internal/forensics/doc"
	"github.com/Virgula0/app-listener/internal/forensics/view"
	"github.com/Virgula0/app-listener/internal/forensics/wire"
	"github.com/Virgula0/app-listener/internal/tui"
)

func TestAnalyze_CmdShape(t *testing.T) {
	c := find(t, newTree(), "analyze")
	require.NoError(t, c.Args(c, nil))
	require.Error(t, c.Args(c, []string{"7"}))
	for _, n := range []string{"dataset", "finding", "serve", "user", "password", "tls-cert", "tls-key"} {
		require.NotNil(t, c.Flags().Lookup(n), "--%s", n)
	}
	require.Equal(t, "127.0.0.1:9999", c.Flags().Lookup("serve").NoOptDefVal)
}

// stubUI swaps the TUI runners; run executes the model's Init so its first request is sent.
func stubUI(t *testing.T) *[]tea.Model {
	t.Helper()
	old := ui
	t.Cleanup(func() { ui = old })
	var ran []tea.Model
	ui.run = func(m tea.Model, _ <-chan struct{}) error {
		ran = append(ran, m)
		for cmd := m.Init(); cmd != nil; {
			msg := cmd()
			if b, ok := msg.(tea.BatchMsg); ok {
				for _, c := range b {
					if c != nil {
						m.Update(c())
					}
				}
				break
			}
			_, cmd = m.Update(msg)
		}
		return nil
	}
	ui.serve = func(<-chan struct{}, tea.Model, tea.Model, tui.ServeOptions) error {
		t.Fatal("served without --serve")
		return nil
	}
	return &ran
}

func TestAnalyze_RunsOverOneSession(t *testing.T) {
	d := stubSystem(t, func(*wire.Request) (*wire.Response, string) {
		return &wire.Response{Findings: []*doc.Finding{{ID: 4}}}, ""
	})
	ran := stubUI(t)
	_, _, err := runCmd("analyze", "--dataset", "ds1")
	require.NoError(t, err)
	require.Len(t, *ran, 1)
	reqs := d.wait()
	require.Equal(t, 1, d.prompts)
	require.Equal(t, 1, d.dials)
	require.NotEmpty(t, reqs)
	require.Equal(t, wire.OpFindingsLs, reqs[0].Op)
	require.Equal(t, "ds1", reqs[0].Dataset)
	require.True(t, d.ended, "the session ends with END")
}

func TestAnalyze_TrainsOnASecondConnection(t *testing.T) {
	d := stubSystem(t, func(req *wire.Request) (*wire.Response, string) {
		return &wire.Response{Notes: []string{req.Op}}, ""
	})
	resp, err := jobRunner("pw")(context.Background(), &wire.Request{Op: wire.OpModelTrain, Snapshot: "feedc0de"},
		func(forensics.Progress) {})
	require.NoError(t, err)
	require.Equal(t, []string{wire.OpModelTrain}, resp.Notes)
	require.Equal(t, []*wire.Request{{Op: wire.OpModelTrain, Snapshot: "feedc0de", Progress: true}}, d.wait())
	require.Equal(t, 1, d.dials)
	require.Zero(t, d.prompts, "the password was asked again")
	require.True(t, d.ended)
}

func TestAnalyze_BadFlagsRefusedBeforePassword(t *testing.T) {
	cert, key := writeTestCert(t)
	for _, args := range [][]string{
		{"analyze", "--finding", "0"},
		{"analyze", "--finding", "-2"},
		{"analyze", "--tls-cert", cert, "--tls-key", key},
		{"analyze", "--serve", "--user", "u", "--password", "p", "--tls-cert", cert},
		{"analyze", "--serve", "--user", "u", "--password", "p", "--tls-key", key},
		{"analyze", "--user", "u", "--password", "p"},
	} {
		d := stubSystem(t, func(*wire.Request) (*wire.Response, string) { return &wire.Response{}, "" })
		stubUI(t)
		_, _, err := runCmd(args...)
		require.Error(t, err, "%q", args)
		require.Zero(t, d.prompts, "%q asked for the password", args)
		require.Zero(t, d.dials)
	}
}

func TestAnalyze_RefusedWhenDaemonDown(t *testing.T) {
	d := stubSystem(t, func(*wire.Request) (*wire.Response, string) { return &wire.Response{}, "" })
	stubUI(t)
	sys.daemonRunning = func() bool { return false }
	sys.socketPresent = func() bool { return false }
	_, _, err := runCmd("analyze")
	require.ErrorContains(t, err, "the daemon is not running")
	require.Zero(t, d.prompts)
}

func TestAnalyze_ServePlan(t *testing.T) {
	cert, key := writeTestCert(t)
	serve := common.ServeConfig{Enabled: true, Address: "127.0.0.1:9999", Username: "u", Password: "browser"}

	o := analyzeOptions{serve: serve}
	_, err := o.servePlan("browser")
	require.ErrorContains(t, err, "must differ", "the daemon password reused for --serve")

	plan, err := o.servePlan("daemon-pw")
	require.NoError(t, err)
	require.Nil(t, plan.TLS, "loopback without a certificate stays plain HTTP")

	o.serve.Address = "192.168.1.10:9999"
	plan, err = o.servePlan("daemon-pw")
	require.NoError(t, err)
	require.NotNil(t, plan.TLS, "a non-loopback bind gets a self-signed certificate")
	require.Contains(t, plan.notice, "SHA-256")
	require.Contains(t, plan.notice, "https://192.168.1.10:9999")

	o.tlsCert, o.tlsKey = cert, key
	plan, err = o.servePlan("daemon-pw")
	require.NoError(t, err)
	require.NotNil(t, plan.TLS)
	require.Contains(t, plan.notice, "SHA-256")

	o.tlsKey = filepath.Join(t.TempDir(), "missing.pem")
	_, err = o.servePlan("daemon-pw")
	require.Error(t, err)
}

func TestAnalyze_MirrorSessionReadOnly(t *testing.T) {
	c := &countingSession{}
	local, mirror := analyzeSessions(c, nil)
	require.False(t, local.ReadOnly())
	require.True(t, mirror.ReadOnly())
	_, err := mirror.SetVerdict(1, doc.VerdictBenign)
	require.ErrorIs(t, err, view.ErrReadOnly)
	_, err = mirror.Export(1, "html")
	require.ErrorIs(t, err, view.ErrReadOnly)
	require.Zero(t, c.count(wire.OpVerdict)+c.count(wire.OpReport))
}

type countingSession struct {
	mu   sync.Mutex
	ops  []string
	fail error
}

func (c *countingSession) Do(req *wire.Request) (*wire.Response, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.ops = append(c.ops, req.Op)
	return &wire.Response{}, c.fail
}

func (c *countingSession) count(op string) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	n := 0
	for _, o := range c.ops {
		if o == op {
			n++
		}
	}
	return n
}

type testClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *testClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *testClock) advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
}

func TestAnalyze_KeepalivePings(t *testing.T) {
	s := &countingSession{}
	clock := &testClock{now: testNow}
	a := newActivityClient(s, clock.Now)
	tick, stop, done := make(chan time.Time), make(chan struct{}), make(chan struct{})
	idle := view.NewIdle(clock.Now)
	never := func() bool { return false }
	go func() {
		a.keepAlive(stop, tick, idle, never)
		close(done)
	}()
	// A second tick at the same instant returns only once the first was handled.
	step := func(d time.Duration) int {
		clock.advance(d)
		tick <- clock.Now()
		tick <- clock.Now()
		return s.count(wire.OpPing)
	}

	_, _ = a.Do(&wire.Request{Op: wire.OpFindingsLs})
	require.Equal(t, 0, step(30*time.Second), "pinged a session used 30s ago")
	require.Equal(t, 1, step(31*time.Second), "no ping after 61s idle")
	require.Equal(t, 1, step(10*time.Second), "the ping itself counts as activity")
	_, _ = a.Do(&wire.Request{Op: wire.OpFinding})
	require.Equal(t, 1, step(59*time.Second), "pinged a session used 59s ago")
	require.Equal(t, 2, step(time.Second), "no ping at 60s idle")
	require.Less(t, pingIdle, 5*time.Minute, "the ping must come well inside the daemon's frame deadline")
	close(stop)
	<-done

	// A failed ping is the last one: the session is gone, the next request reports it.
	s = &countingSession{fail: errors.New("broken pipe")}
	a = newActivityClient(s, clock.Now)
	idle = view.NewIdle(clock.Now)
	stop, done = make(chan struct{}), make(chan struct{})
	go func() {
		a.keepAlive(stop, tick, idle, never)
		close(done)
	}()
	require.Equal(t, 1, step(2*pingIdle))
	require.Equal(t, 1, step(2*pingIdle), "pinged a session that is gone")
	close(stop)
	<-done
}

func TestAnalyze_ExpiresWithoutInput(t *testing.T) {
	clock := &testClock{now: testNow}
	idle, busy := view.NewIdle(clock.Now), atomic.Bool{}
	tick, expired := make(chan time.Time), make(chan bool, 1)
	a := newActivityClient(&countingSession{}, clock.Now)
	go func() { expired <- a.keepAlive(make(chan struct{}), tick, idle, busy.Load) }()
	// As above, the second tick waits for the first to be handled.
	step := func(d time.Duration) {
		clock.advance(d)
		tick <- clock.Now()
		tick <- clock.Now()
	}
	for range 9 {
		step(time.Minute) // each one pings: a ping is not use
	}
	idle.Touch() // a key
	step(9 * time.Minute)
	busy.Store(true)
	step(5 * time.Minute) // past the limit, with a training running
	busy.Store(false)
	step(9 * time.Minute)
	require.Empty(t, expired, "expired while used")
	clock.advance(time.Minute)
	for range 3 { // the last step's second tick may already see the new time
		select {
		case tick <- clock.Now():
		case got := <-expired:
			require.True(t, got)
			return
		case <-time.After(2 * time.Second):
		}
	}
	t.Fatal("still open after 10 minutes without input")
}

func TestIdleResult(t *testing.T) {
	expired := make(chan struct{})
	other := errors.New("other")
	require.ErrorIs(t, idleResult(other, expired), other)
	require.NoError(t, idleResult(nil, expired))
	close(expired)
	require.ErrorIs(t, idleResult(nil, expired), errIdle)
	require.ErrorContains(t, errIdle, "10 minutes")
}

// writeTestCert writes a throwaway self-signed certificate and key (test fixtures, not secrets).
func writeTestCert(t *testing.T) (certPath, keyPath string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	kder, err := x509.MarshalECPrivateKey(key)
	require.NoError(t, err)
	dir := t.TempDir()
	certPath, keyPath = filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	require.NoError(t, os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600))
	require.NoError(t, os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kder}), 0o600))
	return certPath, keyPath
}
