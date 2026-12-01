package mediadialer_test

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/teknoir/wg-tunnel/internal/e2erig"
	"github.com/teknoir/wg-tunnel/pkg/agent"
	"github.com/teknoir/wg-tunnel/pkg/api"
	"github.com/teknoir/wg-tunnel/pkg/mediadialer"
	"github.com/teknoir/wg-tunnel/pkg/wgclient"
)

// fakeResolver answers the agent's internal-service lookup.
type fakeResolver map[string]string

func (f fakeResolver) LookupIP(_ context.Context, _, host string) ([]net.IP, error) {
	if ip, ok := f[host]; ok {
		return []net.IP{net.ParseIP(ip).To4()}, nil
	}
	return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
}

func (f fakeResolver) LookupCNAME(_ context.Context, host string) (string, error) { return host, nil }

func mustCIDRs(t *testing.T, s string) []netip.Prefix {
	t.Helper()
	p, err := agent.ParseServiceCIDRs(s)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// TestMediaDialerEndToEnd runs the whole path in one process: a TCP client ->
// the media dialer -> one shared media hub session -> hub splice -> device
// agent -> the device's nvr-live service (a loopback echo server).
func TestMediaDialerEndToEnd(t *testing.T) {
	t.Parallel()
	r := e2erig.New(t, e2erig.Options{Agent: func(c *agent.Config) {
		// The rig stands in for the cluster: nvr-live.default resolves into the
		// "service network" 127.0.0.0/8, at the web echo server.
		c.Resolver = fakeResolver{"nvr-live.default.svc.cluster.local.": "127.0.0.1"}
		c.ServiceCIDRs = mustCIDRs(t, "127.0.0.0/8")
	}})
	r.SetServices(api.ServiceSpec{
		ID: api.ServiceNVRLiveID, Kind: api.ServiceKindInternal, Target: "nvr-live.default",
		Port: r.Web.Port, Protocol: api.ProtocolTCP, Media: true,
	})
	r.StartAgent()
	r.WaitDeviceUp(1)

	const mediaToken = "e2e-media-sa-token-DO-NOT-LOG"
	r.AddSecret(mediaToken)
	r.SA.AddMedia(mediaToken, "wgm-e2e", e2erig.NS, e2erig.DeviceName)
	tokenPath := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tokenPath, []byte(mediaToken+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// The shipped factory, with the rig's transport options, counting creates.
	var creates atomic.Int32
	newSession, err := mediadialer.WGSessionFactory(mediadialer.FactoryConfig{
		HubURL: r.InternalURL, Namespace: e2erig.NS, Device: e2erig.DeviceName,
		Service: api.ServiceNVRLiveID, TokenFile: tokenPath, Version: "e2e",
		WGOptions: func(o *wgclient.Options) {
			o.Logger = slog.New(slog.NewJSONHandler(r.ClientLogs, &slog.HandlerOptions{Level: slog.LevelDebug}))
			o.HandshakeTimeout = 20 * time.Second
			o.RenewRetry = 500 * time.Millisecond
			o.RenewTimeout = 3 * time.Second
			o.DeadAfter = r.Opts.DeadAfter
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	d, err := mediadialer.New(mediadialer.Config{
		Create: func(ctx context.Context) (mediadialer.Session, error) {
			creates.Add(1)
			return newSession(ctx)
		},
		IdleClose: time.Minute, DialTimeout: 20 * time.Second,
		Log: slog.New(slog.NewJSONHandler(r.ClientLogs, &slog.HandlerOptions{Level: slog.LevelDebug})),
	})
	t.Cleanup(func() {
		t.Logf("hub logs:\n%s", r.HubLogs.String())
		t.Logf("client logs:\n%s", r.ClientLogs.String())
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = d.Close() }()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- d.Serve(ctx, ln) }()
	t.Cleanup(func() {
		cancel()
		select {
		case <-done:
		case <-time.After(20 * time.Second):
			t.Error("Serve did not stop")
		}
	})

	e2erig.Eventually(t, 40*time.Second, "media bytes through the dialer", func() bool {
		c, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			return false
		}
		defer func() { _ = c.Close() }()
		_ = c.SetDeadline(time.Now().Add(10 * time.Second))
		msg := fmt.Sprintf("RTSP/1.0 %d\r\n\r\n", time.Now().UnixNano())
		if _, err := c.Write([]byte(msg)); err != nil {
			return false
		}
		buf := make([]byte, len(msg))
		if _, err := io.ReadFull(c, buf); err != nil {
			return false
		}
		return string(buf) == msg
	})
	// A second connection goes through the same shared session. Counted from
	// here: a retry of the first Eventually may have created more than one.
	afterFirst := creates.Load()
	e2erig.Eventually(t, 20*time.Second, "a second media connection", func() bool {
		c, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			return false
		}
		defer func() { _ = c.Close() }()
		_ = c.SetDeadline(time.Now().Add(10 * time.Second))
		if _, err := c.Write([]byte("PLAY")); err != nil {
			return false
		}
		buf := make([]byte, 4)
		if _, err := io.ReadFull(c, buf); err != nil {
			return false
		}
		return string(buf) == "PLAY"
	})
	// Both connections shared one hub session.
	if got := creates.Load(); got != afterFirst || got < 1 {
		t.Fatalf("the hub session was created %d times (%d after the first connection); want the second connection to reuse it", got, afterFirst)
	}
	r.AssertLogHygiene()
}
