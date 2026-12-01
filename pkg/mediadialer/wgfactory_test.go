package mediadialer

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/teknoir/wg-tunnel/pkg/api"
	"github.com/teknoir/wg-tunnel/pkg/wgclient"
)

// TestWGSessionFactoryRereadsToken checks that every session creation reads
// the token file again (projected tokens rotate), that the create uses a
// fresh copy of the request, and that the request is a direct media session
// of the configured service.
func TestWGSessionFactoryRereadsToken(t *testing.T) {
	var (
		mu    sync.Mutex
		auths []string
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		auths = append(auths, r.Header.Get("Authorization"))
		mu.Unlock()
		http.Error(w, "no session for you", http.StatusUnauthorized)
	}))
	defer srv.Close()

	dir := t.TempDir()
	tokenPath := filepath.Join(dir, "token")
	write := func(s string) {
		t.Helper()
		if err := os.WriteFile(tokenPath, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	var opts []wgclient.Options
	f, err := WGSessionFactory(FactoryConfig{
		HubURL: srv.URL, Namespace: "ns", Device: "dev",
		Service: api.ServiceNVRLiveID, TokenFile: tokenPath, Version: "test",
		WGOptions: func(o *wgclient.Options) { opts = append(opts, *o) },
	})
	if err != nil {
		t.Fatal(err)
	}
	opts = nil // WGOptions also runs once on the startup validation copy

	write("token-one\n")
	if sess, err := f(context.Background()); err == nil || sess != nil {
		t.Fatalf("the fake hub must fail the create: sess=%v err=%v", sess, err)
	}
	write("token-two\n")
	if sess, err := f(context.Background()); err == nil || sess != nil {
		t.Fatalf("the fake hub must fail the create: sess=%v err=%v", sess, err)
	}

	mu.Lock()
	got := append([]string(nil), auths...)
	mu.Unlock()
	if len(got) != 2 || got[0] != "Bearer token-one" || got[1] != "Bearer token-two" {
		t.Fatalf("credentials = %q; want the token file re-read on every create", got)
	}
	if len(opts) != 2 {
		t.Fatalf("WGOptions ran %d times for 2 creates; want 2", len(opts))
	}
	if opts[0].ClientRequest == opts[1].ClientRequest {
		t.Fatal("creates shared one ClientRequest; want a fresh copy per create")
	}
	o := opts[0]
	if !o.Direct || o.Kind != api.KindClient || o.ClientRequest.Service != api.ServiceNVRLiveID ||
		o.ClientRequest.Namespace != "ns" || o.ClientRequest.Device != "dev" ||
		o.ClientRequest.Posture.Software != api.PostureSoftwareMedia || o.ClientRequest.Direct {
		t.Fatalf("unexpected session options: direct=%v kind=%q request=%+v", o.Direct, o.Kind, *o.ClientRequest)
	}
}

func TestWGSessionFactoryEmptyOrMissingTokenFails(t *testing.T) {
	dir := t.TempDir()
	for name, path := range map[string]string{
		"empty":      filepath.Join(dir, "empty"),
		"missing":    filepath.Join(dir, "missing"),
		"whitespace": filepath.Join(dir, "space"),
	} {
		switch name {
		case "empty":
			if err := os.WriteFile(path, nil, 0o600); err != nil {
				t.Fatal(err)
			}
		case "whitespace":
			if err := os.WriteFile(path, []byte("  \n"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		f, err := WGSessionFactory(FactoryConfig{
			HubURL: "http://wg-hub.teknoir-ztna.svc.cluster.local:8081", Namespace: "ns", Device: "dev",
			Service: api.ServiceNVRLiveID, TokenFile: path,
		})
		if err != nil {
			t.Fatalf("%s token: factory: %v", name, err)
		}
		sess, err := f(context.Background())
		if err == nil || sess != nil {
			t.Fatalf("%s token: sess=%v err=%v; want an error and a nil session", name, sess, err)
		}
	}
}

// TestWGSessionFactoryInvalidConfig checks that an invalid configuration fails
// at startup, not on the first connection.
func TestWGSessionFactoryInvalidConfig(t *testing.T) {
	good := FactoryConfig{
		HubURL: "http://wg-hub.teknoir-ztna.svc.cluster.local:8081", Namespace: "ns", Device: "dev",
		Service: api.ServiceNVRLiveID, TokenFile: "/nonexistent",
	}
	if _, err := WGSessionFactory(good); err != nil {
		t.Fatalf("valid config: %v", err)
	}
	// Plain http is accepted only for in-cluster *.svc names, localhost and
	// loopback: this one would send the bearer in the clear.
	badURL := good
	badURL.HubURL = "http://wg-hub.teknoir-ztna:8081"
	if _, err := WGSessionFactory(badURL); err == nil {
		t.Fatal("plain-http HubURL to a non-cluster host must fail at startup")
	}
	noService := good
	noService.Service = ""
	if _, err := WGSessionFactory(noService); err == nil {
		t.Fatal("an empty Service must fail at startup")
	}
}
