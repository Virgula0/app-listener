package catalog

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestPick(t *testing.T) {
	at := func(version, app, pre string) Release {
		return Release{Version: version, Requires: Requires{MinApp: app, MinPrerelease: pre}}
	}
	ix := &Index{Versions: []Release{at("1.0.0", "", ""), at("1.9.4", "0.5.0", "20270101-000000"),
		at("1.9.10", "0.6.0", "20270301-120000"), at("2.0.1", "0.7.0", "20270401-000000")}}
	for _, c := range []struct{ major, app, best, blocked string }{
		{"1", "0.4.0", "1.0.0", "2.0.1"},
		{"1", "0.5.0", "1.9.4", "2.0.1"},
		{"1", "v0.10.0", "1.9.10", "2.0.1"},
		{"2", "0.7.0", "2.0.1", ""},
		{"3", "9.0.0", "", "2.0.1"},
		{"1", "pre-20270301-120000-abcdef0", "1.9.10", "2.0.1"},
		{"1", "pre-20270301-115959-abcdef0", "1.9.4", "2.0.1"},
		{"1", "pre-20261231-abcdef0", "1.0.0", "2.0.1"},
		{"1", "dev", "1.9.10", "2.0.1"},
	} {
		best, blocked := ix.Pick(c.major, c.app)
		name := func(r *Release) string {
			if r == nil {
				return ""
			}
			return r.Version
		}
		if name(best) != c.best || name(blocked) != c.blocked {
			t.Errorf("major %s, app %s: %q, blocked %q", c.major, c.app, name(best), name(blocked))
		}
	}
}

func TestNewerAndSerial(t *testing.T) {
	if !Newer("1.0.10", "1.0.9") || Newer("1.0.9", "1.0.10") || Newer("1.0.0", "1.0.0") {
		t.Error("versions compare as text")
	}
	ix := &Index{Serial: 5}
	if err := ix.CheckSerial(5); err != nil {
		t.Error(err)
	}
	if err := ix.CheckSerial(6); !errors.Is(err, ErrOldIndex) {
		t.Errorf("a replayed index: %v", err)
	}
}

func from(base string) Getter {
	return func(ctx context.Context, path string, limit int64) ([]byte, error) {
		return download(ctx, base, path, limit)
	}
}

func TestClientLimitsWhatItReads(t *testing.T) {
	good := &Release{Version: "1.2.3", Size: 3, SHA256: "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"}
	for name, c := range map[string]struct {
		body string
		code int
		ok   bool
	}{
		"good":       {"abc", 200, true},
		"wrong hash": {"abd", 200, false},
		"too long":   {"abcd", 200, false},
		"missing":    {"abc", 404, false},
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/download/v1.2.3/catalog.json" {
				t.Errorf("asked for %s", r.URL.Path)
			}
			w.WriteHeader(c.code)
			_, _ = w.Write([]byte(c.body))
		}))
		cl := NewClient(from(srv.URL))
		if data, err := cl.Catalog(t.Context(), good); (err == nil) != c.ok {
			t.Errorf("%s: %q, %v", name, data, err)
		}
		srv.Close()
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(strings.Repeat("x", 64)))
	}))
	defer srv.Close()
	cl := NewClient(from(srv.URL))
	if _, _, _, err := cl.Index(t.Context()); err == nil {
		t.Error("accepted an unsigned index")
	}
}

func TestKeepHTTPS(t *testing.T) {
	req := func(u string) *http.Request {
		p, err := url.Parse(u)
		if err != nil {
			t.Fatal(err)
		}
		return &http.Request{URL: p}
	}
	secure := []*http.Request{req("https://a/")}
	if err := keepHTTPS(req("http://a/"), secure); err == nil {
		t.Error("followed a redirect off https")
	}
	if err := keepHTTPS(req("https://b/"), secure); err != nil {
		t.Error(err)
	}
}
