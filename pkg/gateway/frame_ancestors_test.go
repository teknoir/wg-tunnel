package gateway

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/teknoir/wg-tunnel/pkg/api"
	"github.com/teknoir/wg-tunnel/pkg/wgclient"
)

func newRigWithAncestors(t *testing.T, upstream http.Handler, ancestors []string) *rig {
	t.Helper()
	r := &rig{
		t:        t,
		sessions: map[string][]*fakeSession{},
		logs:     &syncBuf{},
		clock:    &fakeClock{t: time.Date(2026, 10, 14, 12, 0, 0, 0, time.UTC)},
	}
	r.upstream = httptest.NewServer(upstream)
	t.Cleanup(r.upstream.Close)
	gw, err := New(Config{
		NewSession: func(_ context.Context, service string) (Session, error) {
			r.create.Add(1)
			if e := r.takeFail(); e != nil {
				return nil, e
			}
			fs := &fakeSession{svc: service, addr: r.upstream.Listener.Addr().String(), done: make(chan struct{})}
			r.mu.Lock()
			r.sessions[service] = append(r.sessions[service], fs)
			r.mu.Unlock()
			return fs, nil
		},
		Logger:         slog.New(slog.NewJSONHandler(r.logs, &slog.HandlerOptions{Level: slog.LevelDebug})),
		Now:            r.clock.Now,
		IdleTimeout:    time.Hour,
		SweepInterval:  time.Hour,
		FrameAncestors: ancestors,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(gw.Close)
	r.gw = gw
	r.srv = httptest.NewServer(gw)
	t.Cleanup(r.srv.Close)
	return r
}

func TestParseAndValidateFrameAncestors(t *testing.T) {
	t.Run("empty or whitespace is unset", func(t *testing.T) {
		for _, in := range []string{"", "   ", "\t\n"} {
			got, err := ParseFrameAncestorsList(in)
			if err != nil || len(got) != 0 {
				t.Errorf("ParseFrameAncestorsList(%q) = (%v, %v), want (nil, nil)", in, got, err)
			}
		}
	})

	t.Run("valid origins normalized and deduplicated", func(t *testing.T) {
		got, err := ParseFrameAncestorsList("https://Teknoir.Cloud, https://next.teknoir.cloud:8443, https://teknoir.cloud, https://127.0.0.1:9443")
		if err != nil {
			t.Fatalf("unexpected err: %v", err)
		}
		want := []string{
			"https://teknoir.cloud",
			"https://next.teknoir.cloud:8443",
			"https://127.0.0.1:9443",
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("got %v, want %v", got, want)
		}
	})

	bad := []string{
		"http://teknoir.cloud",
		"javascript:alert(1)",
		"*",
		"'self'",
		"'none'",
		"https://*.teknoir.cloud",
		"https://teknoir.cloud/",
		"https://teknoir.cloud/bots",
		"https://teknoir.cloud?x=1",
		"https://teknoir.cloud#frag",
		"https://user@teknoir.cloud",
		"https://user:pass@teknoir.cloud",
		"https://teknoir.cloud:",
		"https://teknoir.cloud:0",
		"https://teknoir.cloud:0443",
		"https://teknoir.cloud:65536",
		"https://teknoir.cloud:abc",
		"https://teknoir.cloud; script-src *",
		"https://teknoir.cloud 'unsafe-inline'",
		"https://teknoir.cloud\r\nX-Test: 1",
		"https://-bad.teknoir.cloud",
		"https://bad-.teknoir.cloud",
		"https://.teknoir.cloud",
		"https://teknoir.cloud.",
		"https://12345",
		"https://127.1",
		"https://1.2.3.0x4",
		"https://1.2.3.0X4",
		"https://[2001:db8::1]:8443",
		"https://[::1%25eth0]",
		"https://teknoir.cloud, ",
		",https://teknoir.cloud",
		"https://a.test,,https://b.test",
	}
	for _, tc := range bad {
		if got, err := ParseFrameAncestorsList(tc); err == nil {
			t.Errorf("ParseFrameAncestorsList(%q) = %v, want error", tc, got)
		}
	}

	if _, err := New(Config{
		NewSession:     func(context.Context, string) (Session, error) { return nil, nil },
		FrameAncestors: []string{"http://evil.test"},
	}); err == nil {
		t.Error("New accepted invalid FrameAncestors, want error")
	}
}

func TestFrameAncestorsProxiedResponses(t *testing.T) {
	t.Run("unset allows self only", func(t *testing.T) {
		r := newRigWithAncestors(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = io.WriteString(w, "ok")
		}), nil)
		resp := r.do("GET", "/", alice, "web", nil, nil)
		defer resp.Body.Close()
		got := resp.Header.Values("Content-Security-Policy")
		want := []string{"frame-ancestors 'self'"}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("CSP = %q, want %q", got, want)
		}
	})

	t.Run("configured origins added alongside upstream CSP without replacing it", func(t *testing.T) {
		r := newRigWithAncestors(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Add("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'")
			_, _ = io.WriteString(w, "ok")
		}), []string{"https://teknoir.cloud", "https://next.teknoir.cloud"})
		resp := r.do("GET", "/", alice, "web", nil, nil)
		defer resp.Body.Close()
		got := resp.Header.Values("Content-Security-Policy")
		want := []string{
			"default-src 'self'; frame-ancestors 'none'",
			"frame-ancestors 'self' https://teknoir.cloud https://next.teknoir.cloud",
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("CSP = %q, want %q", got, want)
		}
	})

	xfoCases := []struct {
		name string
		xfo  []string
		want string
	}{
		{"no XFO uses configured origins", nil, "frame-ancestors 'self' https://teknoir.cloud"},
		{"DENY emits none", []string{"DENY"}, "frame-ancestors 'none'"},
		{"lowercase deny emits none", []string{" deny "}, "frame-ancestors 'none'"},
		{"SAMEORIGIN emits self", []string{"SAMEORIGIN"}, "frame-ancestors 'self'"},
		{"mixed SAMEORIGIN and DENY picks strictest none", []string{"SAMEORIGIN", "DENY"}, "frame-ancestors 'none'"},
		{"comma-joined SAMEORIGIN, DENY picks none", []string{"SAMEORIGIN, DENY"}, "frame-ancestors 'none'"},
		{"ALLOW-FROM narrows to self", []string{"ALLOW-FROM https://evil.test"}, "frame-ancestors 'self'"},
		{"unknown value narrows to self", []string{"BOGUS"}, "frame-ancestors 'self'"},
		{"empty XFO value narrows to self", []string{""}, "frame-ancestors 'self'"},
	}

	for _, tc := range xfoCases {
		t.Run(tc.name, func(t *testing.T) {
			r := newRigWithAncestors(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				for _, v := range tc.xfo {
					w.Header().Add("X-Frame-Options", v)
				}
				_, _ = io.WriteString(w, "ok")
			}), []string{"https://teknoir.cloud"})
			resp := r.do("GET", "/", alice, "web", nil, nil)
			defer resp.Body.Close()
			got := resp.Header.Values("Content-Security-Policy")
			want := []string{tc.want}
			if !reflect.DeepEqual(got, want) {
				t.Errorf("CSP = %q, want %q", got, want)
			}
		})
	}
}

func TestFrameAncestorsOnDenyAndFailPages(t *testing.T) {
	r := newRigWithAncestors(t, http.HandlerFunc(echoHeaders), []string{"https://teknoir.cloud"})

	t.Run("HTML deny keeps base CSP and adds frame-ancestors", func(t *testing.T) {
		resp := r.do("GET", "/", "", "web", map[string]string{"Accept": "text/html"}, nil)
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("status = %d, want 403", resp.StatusCode)
		}
		got := resp.Header.Values("Content-Security-Policy")
		want := []string{
			"default-src 'none'; style-src 'unsafe-inline'",
			"frame-ancestors 'self' https://teknoir.cloud",
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("CSP = %q, want %q", got, want)
		}
	})

	t.Run("plain text deny carries frame-ancestors", func(t *testing.T) {
		resp := r.do("GET", "/", "", "web", map[string]string{"Accept": "application/json"}, nil)
		defer resp.Body.Close()
		got := resp.Header.Values("Content-Security-Policy")
		want := []string{"frame-ancestors 'self' https://teknoir.cloud"}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("CSP = %q, want %q", got, want)
		}
	})

	t.Run("HTML fail page carries frame-ancestors", func(t *testing.T) {
		r.failNext(&wgclient.Error{Reason: api.ReasonDeviceOffline})
		resp := r.do("GET", "/", alice, "web", map[string]string{"Accept": "text/html"}, nil)
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusServiceUnavailable {
			t.Fatalf("status = %d, want 503", resp.StatusCode)
		}
		got := strings.Join(resp.Header.Values("Content-Security-Policy"), " | ")
		if !strings.Contains(got, "frame-ancestors 'self' https://teknoir.cloud") {
			t.Errorf("fail CSP missing frame-ancestors: %q", got)
		}
		if !strings.Contains(got, "default-src 'none'; style-src 'unsafe-inline'") {
			t.Errorf("fail CSP missing base policy: %q", got)
		}
	})
}
