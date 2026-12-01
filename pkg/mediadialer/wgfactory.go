package mediadialer

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"runtime"
	"strings"
	"time"

	"github.com/teknoir/wg-tunnel/pkg/api"
	"github.com/teknoir/wg-tunnel/pkg/wgclient"
)

const (
	// maxTokenFile bounds the projected service account token read.
	maxTokenFile = 16 << 10
	// createTimeout bounds one hub session creation including the WireGuard
	// handshake, whatever the dialer's request context is.
	createTimeout = 30 * time.Second
)

// FactoryConfig configures WGSessionFactory.
type FactoryConfig struct {
	// HubURL is the hub internal session API (required).
	HubURL string
	// Namespace and Device name the device the session is for (required).
	Namespace, Device string
	// Service is the media service id on the device (required).
	Service string
	// TokenFile is the projected service account token; it is re-read on
	// every create, because projected tokens rotate.
	TokenFile string
	// Version is the client version sent in the session posture.
	Version string
	// WGOptions, when set, adjusts the wgclient options of every create
	// (Logger, timeouts, DeadAfter, ...). It must only set fields.
	WGOptions func(*wgclient.Options)
}

// WGSessionFactory returns the factory of a media client session (Direct,
// internal API): a session whose bearer is re-read from the token file on
// every creation. The options are validated once here, so an invalid
// configuration fails at startup, not on the first connection.
func WGSessionFactory(cfg FactoryConfig) (SessionFactory, error) {
	if cfg.Service == "" {
		return nil, errors.New("mediadialer: Service is required")
	}
	tmpl := wgclient.Options{
		HubURL: cfg.HubURL,
		Kind:   api.KindClient,
		Direct: true,
		Credential: func(context.Context, string) (string, error) {
			return readTokenFile(cfg.TokenFile)
		},
		ClientRequest: &api.ClientSessionRequest{
			Namespace: cfg.Namespace,
			Device:    cfg.Device,
			Service:   cfg.Service,
			Posture: api.Posture{
				Software: api.PostureSoftwareMedia, Version: cfg.Version,
				OS: runtime.GOOS, Arch: runtime.GOARCH, Hostname: hostname(),
			},
		},
	}
	// Validate what a create would use, without keeping the hook's effect in
	// the template: every create applies WGOptions to its own copy.
	v := tmpl
	req := *tmpl.ClientRequest
	v.ClientRequest = &req
	if cfg.WGOptions != nil {
		cfg.WGOptions(&v)
	}
	if err := v.Validate(); err != nil {
		return nil, err
	}
	return func(ctx context.Context) (Session, error) {
		cctx, cancel := context.WithTimeout(ctx, createTimeout)
		defer cancel()
		o := tmpl
		// Deep copy the template: wgclient fills the request in per session.
		req := *tmpl.ClientRequest
		o.ClientRequest = &req
		if cfg.WGOptions != nil {
			cfg.WGOptions(&o)
		}
		return createSession(cctx, o)
	}, nil
}

// createSession is a typed-nil-safe wgclient.Create: on failure it returns a
// nil interface, never an interface around a nil *wgclient.Session (a non-nil
// interface would make the dialer watch a session that does not exist).
func createSession(ctx context.Context, o wgclient.Options) (Session, error) {
	s, err := wgclient.Create(ctx, o)
	if err != nil {
		return nil, err
	}
	return s, nil
}

// readTokenFile reads a bearer from a file; it is called on every create
// because projected tokens rotate. Errors never contain the file's contents.
func readTokenFile(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", fmt.Errorf("cannot read token file: %s", osReason(err))
	}
	defer func() { _ = f.Close() }()
	b, err := io.ReadAll(io.LimitReader(f, maxTokenFile+1))
	if err != nil {
		return "", errors.New("cannot read token file")
	}
	if len(b) > maxTokenFile {
		return "", errors.New("token file is too large")
	}
	tok := strings.TrimSpace(string(b))
	if tok == "" {
		return "", errors.New("token file is empty")
	}
	return tok, nil
}

// osReason is the OS error without the file name.
func osReason(err error) string {
	var pe *fs.PathError
	if errors.As(err, &pe) {
		return pe.Err.Error()
	}
	return "unreadable"
}

func hostname() string {
	h, _ := os.Hostname()
	return h
}
