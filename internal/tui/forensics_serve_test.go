package tui

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/gorilla/websocket"

	"github.com/Virgula0/app-listener/internal/forensics/view"
	"github.com/Virgula0/app-listener/internal/forensics/wire"
)

// startServed runs browser as the served program behind serveHandler(options) and dials its
// WebSocket.
func startServed(t *testing.T, browser tea.Model, options ServeOptions) *websocket.Conn {
	t.Helper()
	hub := &snapshotHub{}
	program := tea.NewProgram(&servedModel{model: browser, hub: hub},
		tea.WithInput(nil), tea.WithOutput(io.Discard), tea.WithoutRenderer())
	done := make(chan struct{})
	go func() {
		_, _ = program.Run()
		close(done)
	}()
	t.Cleanup(func() {
		program.Quit()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Error("served program did not stop")
		}
	})
	server := httptest.NewUnstartedServer(nil)
	options.Address = server.Listener.Addr().String()
	server.Config.Handler = serveHandler(options, program, hub)
	server.Start()
	t.Cleanup(server.Close)
	conn, resp, err := websocket.DefaultDialer.Dial("ws://"+options.Address+"/ws",
		http.Header{"Origin": []string{"http://" + options.Address}})
	if err != nil {
		t.Fatalf("dialing: %v", err)
	}
	_ = resp.Body.Close()
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

// awaitSnapshot reads snapshots until one contains want.
func awaitSnapshot(t *testing.T, conn *websocket.Conn, want string) string {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	var last string
	for time.Now().Before(deadline) {
		_ = conn.SetReadDeadline(deadline)
		_, data, err := conn.ReadMessage()
		if err != nil {
			t.Fatalf("waiting for %q: %v (last snapshot:\n%s)", want, err, last)
		}
		if last = string(data); strings.Contains(last, want) {
			return last
		}
	}
	t.Fatalf("no snapshot contains %q; last:\n%s", want, last)
	return ""
}

func sendKeys(t *testing.T, conn *websocket.Conn, keys ...string) {
	t.Helper()
	for _, k := range keys {
		msg, err := jsonKey(k)
		if err != nil {
			t.Fatal(err)
		}
		if err := conn.WriteMessage(websocket.TextMessage, msg); err != nil {
			t.Fatalf("sending %q: %v", k, err)
		}
	}
}

func jsonKey(data string) ([]byte, error) {
	var b bytes.Buffer
	b.WriteString(`{"type":"key","data":"`)
	for _, r := range data {
		switch {
		case r < 0x20 || r == '"' || r == '\\':
			b.WriteString(`\u00` + hex.EncodeToString([]byte{byte(r)}))
		default:
			b.WriteRune(r)
		}
	}
	b.WriteString(`"}`)
	return b.Bytes(), nil
}

func TestServe_ForensicsReadOnly(t *testing.T) {
	c := modelsDaemon()
	browser := NewForensicsModel(view.NewSession(view.ReadOnlyClient(c), true), ForensicsOptions{Mirror: true})
	conn := startServed(t, browser, ServeOptions{Input: true})
	if err := conn.WriteMessage(websocket.TextMessage, []byte(`{"type":"resize","cols":160,"rows":50}`)); err != nil {
		t.Fatal(err)
	}
	awaitSnapshot(t, conn, "node: read 411 B")
	// Select the stealer finding (newest first: the cursor starts on it) and open it.
	sendKeys(t, conn, "\r")
	awaitSnapshot(t, conn, "mirror): finding 4821") // the title: the loading line names the finding too
	sendKeys(t, conn, "v", "m", "e")
	sendKeys(t, conn, strings.Split("html /root/x.html", "")...)
	sendKeys(t, conn, "\r", "q", "\x03")
	awaitSnapshot(t, conn, "read-only view")
	sendKeys(t, conn, "\t")
	awaitSnapshot(t, conn, "SEND")
	// The models are listed, and nothing more.
	sendKeys(t, conn, "\x7f", "m")
	awaitSnapshot(t, conn, "mirror): models")
	sendKeys(t, conn, "l", "u", "d", "y", "t", "\r")
	awaitSnapshot(t, conn, "threshold 0.99123")
	sendKeys(t, conn, "l", "t", "c", "\x7f")
	awaitSnapshot(t, conn, "mirror): models")
	for _, op := range c.ops() {
		if !slices.Contains([]string{wire.OpFindingsLs, wire.OpFinding, wire.OpPivot, wire.OpRecords, wire.OpModelLs, wire.OpPing}, op) {
			t.Fatalf("the served mirror sent a mutating op: %v", c.ops())
		}
	}
}

func TestServe_KeyEndsMirrorWithoutInput(t *testing.T) {
	conn := startServed(t, &serveTestModel{}, ServeOptions{})
	awaitSnapshot(t, conn, "0x0")
	sendKeys(t, conn, "q")
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	for {
		if _, _, err := conn.ReadMessage(); err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				t.Fatal("a key message on a mirror without input kept the socket open")
			}
			return
		}
	}
}

func TestServe_PasswordNotDaemonPassword(t *testing.T) {
	if err := CheckServePassword("hunter2", "hunter2"); err == nil {
		t.Fatal("the daemon password was accepted as the --serve password")
	} else if strings.Contains(err.Error(), "hunter2") {
		t.Fatalf("the refusal discloses the password: %v", err)
	}
	if err := CheckServePassword("browser-only", "hunter2"); err != nil {
		t.Fatalf("distinct passwords refused: %v", err)
	}
	if err := CheckServePassword("", "hunter2"); err == nil {
		t.Fatal("an empty --serve password was accepted")
	}
}

func TestServe_NonLoopbackRequiresTLS(t *testing.T) {
	for _, tc := range []struct {
		addr string
		tls  bool
		ok   bool
	}{
		{"127.0.0.1:9999", false, true},
		{"127.3.4.5:9999", false, true},
		{"[::1]:9999", false, true},
		{"localhost:9999", false, true},
		{"0.0.0.0:9999", false, false},
		{"[::]:9999", false, false},
		{"192.168.1.10:9999", false, false},
		{"example.com:9999", false, false},
		{"192.168.1.10:9999", true, true},
		{"0.0.0.0:9999", true, true},
		{"127.0.0.1:9999", true, true},
		{"nonsense", true, false},
	} {
		err := CheckForensicsServe(tc.addr, tc.tls)
		if (err == nil) != tc.ok {
			t.Errorf("CheckForensicsServe(%q, tls=%t) = %v, want ok=%t", tc.addr, tc.tls, err, tc.ok)
		}
	}

	cfg, fingerprint, err := SelfSignedServeTLS("192.168.1.10")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.MinVersion < tls.VersionTLS12 || len(cfg.Certificates) != 1 {
		t.Fatalf("tls config %+v", cfg)
	}
	leaf, err := x509.ParseCertificate(cfg.Certificates[0].Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(leaf.Raw)
	if want := strings.ToUpper(hex.EncodeToString(sum[:])); strings.ReplaceAll(fingerprint, ":", "") != want {
		t.Fatalf("fingerprint %s, want sha256 %s", fingerprint, want)
	}
	if !slices.ContainsFunc(leaf.IPAddresses, func(ip net.IP) bool { return ip.Equal(net.ParseIP("192.168.1.10")) }) {
		t.Fatalf("certificate SANs %v lack the bind address", leaf.IPAddresses)
	}

	// A TLS listener serves https only: a plain request gets no page.
	l, err := newServeListener("127.0.0.1:0", cfg)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "page") }),
		ReadHeaderTimeout: time.Second}
	go func() { _ = srv.Serve(l) }()
	t.Cleanup(func() { _ = srv.Close() })
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	tlsClient := &http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{
		RootCAs: pool, ServerName: "192.168.1.10", MinVersion: tls.VersionTLS12}}}
	resp, err := tlsClient.Get("https://" + l.Addr().String() + "/")
	if err != nil {
		t.Fatalf("https: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if string(body) != "page" {
		t.Fatalf("https body %q", body)
	}
	plain := &http.Client{Timeout: 2 * time.Second}
	if resp, err := plain.Get("http://" + l.Addr().String() + "/"); err == nil {
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if string(body) == "page" {
			t.Fatal("the TLS listener answered plain HTTP")
		}
	}
}
