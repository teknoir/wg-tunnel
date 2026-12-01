// Package mediadialer is the cloud half of a device's media plane: it listens
// on TCP for RTSP connections (a mediamtx relay) and splices every accepted
// connection through ONE shared hub session to the device's nvr-live service.
//
// The dialer runs as one pod per live device (namespace teknoir-ztna,
// ServiceAccount wgm-<hash>). Its session is a wgclient client session of the
// media kind (api.PostureSoftwareMedia, Direct, internal API), created lazily
// on the first connection that needs it and reused by every connection after:
// the hub authorizes the session once and each spliced stream is independent.
//
// The session state machine, all under one mutex:
//
//	none -> creating (the first accept that needs it) -> ready
//	ready -> none when the session's Done fires (the session ended: revoked,
//	          expired, transport failure); live splices end on their own,
//	          because the session closes every connection made through it, and
//	          the next accept creates a new session.
//	ready -> none when the janitor sees 0 connections for IdleClose.
//	ready -> none when a Dial through it fails while the dialer runs: the
//	          session is closed, which also ends its live splices. That is
//	          right: the hub accepts a splice in its own netstack before it
//	          dials the device, so a Dial error means the WireGuard path itself
//	          is broken and the live splices are dead too. A session that fails
//	          its dial within 2*DialTimeout of its creation also counts as a
//	          failed create (FailCache), so a hub that hands out sessions that
//	          cannot dial is not asked again on every accept.
//
// Concurrent accepts during a create wait for the same result (single-flight);
// a failed create is remembered for FailCache and accepts in that window fail
// at once without calling Create again.
package mediadialer

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"sync"
	"syscall"
	"time"

	"github.com/teknoir/wg-tunnel/pkg/wgclient"
)

// Session is what the dialer needs from a hub session: a *wgclient.Session
// of a media client session satisfies it.
type Session interface {
	// Dial opens one connection to the device through the session.
	Dial(ctx context.Context) (net.Conn, error)
	// Done is closed when the session has ended.
	Done() <-chan struct{}
	// Close ends the session and every connection made through it.
	Close() error
}

// SessionFactory creates the device's session. It is called from the dialer's
// own goroutine, never from a connection handler, and its ctx is cancelled
// when the dialer is closed.
type SessionFactory func(ctx context.Context) (Session, error)

// Config configures a Dialer.
type Config struct {
	// Create creates the shared hub session (required).
	Create SessionFactory
	// IdleClose closes the session after this long with no connections
	// (default 60 s).
	IdleClose time.Duration
	// DialTimeout bounds one connection's wait for a session and its Dial
	// (default 10 s).
	DialTimeout time.Duration
	// FailCache remembers a failed session creation this long, so a burst of
	// connections does not hammer the hub (default 2 s).
	FailCache time.Duration
	// Now overrides the clock (tests).
	Now func() time.Time
	// Log receives one debug line per connection end (default: discard).
	Log *slog.Logger
	// Metrics is optional.
	Metrics *Metrics
}

// Dialer accepts TCP connections and splices them through one shared session.
type Dialer struct {
	cfg Config
	log *slog.Logger
	met *Metrics

	// ctx is cancelled by Close: it bounds session creation.
	ctx    context.Context
	cancel context.CancelFunc

	mu       sync.Mutex
	sess     Session
	creating chan struct{} // non-nil while Create runs; closed when it is done
	lastErr  error         // the last failed creation (nil after a success)
	failedAt time.Time     // when lastErr was recorded
	sessAt   time.Time     // when sess was created
	conns    int           // accepted connections not yet finished
	lastZero time.Time     // when conns last became 0
	live     map[io.Closer]struct{}
	closed   bool
	closedCh chan struct{}
}

// New creates a Dialer; call Serve to accept connections and Close to stop.
func New(cfg Config) (*Dialer, error) {
	if cfg.Create == nil {
		return nil, errors.New("mediadialer: Create is required")
	}
	if cfg.IdleClose <= 0 {
		cfg.IdleClose = 60 * time.Second
	}
	if cfg.DialTimeout <= 0 {
		cfg.DialTimeout = 10 * time.Second
	}
	if cfg.FailCache <= 0 {
		cfg.FailCache = 2 * time.Second
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Log == nil {
		cfg.Log = slog.New(slog.DiscardHandler)
	}
	ctx, cancel := context.WithCancel(context.Background())
	return &Dialer{
		cfg: cfg, log: cfg.Log, met: cfg.Metrics,
		ctx: ctx, cancel: cancel,
		lastZero: cfg.Now(),
		live:     map[io.Closer]struct{}{},
		closedCh: make(chan struct{}),
	}, nil
}

// Conns is the number of connections the dialer currently serves.
func (d *Dialer) Conns() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.conns
}

// Serve accepts connections on ln until ctx is done or the dialer is closed.
// It closes ln on return, closes the live connections and waits for their
// handlers, and returns nil on a clean stop.
func (d *Dialer) Serve(ctx context.Context, ln net.Listener) error {
	if ln == nil {
		return errors.New("mediadialer: nil listener")
	}
	// Close (or ctx) must interrupt a blocked Accept.
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		select {
		case <-ctx.Done():
		case <-d.closedCh:
		case <-stop:
		}
		_ = ln.Close()
	}()
	janStop := make(chan struct{})
	defer close(janStop)
	go d.janitor(janStop)

	// Handlers run on a Serve-scoped context, cancelled before the drain, so a
	// fatal accept error does not leave handlers waiting out their timeouts
	// (or dropping the session as if its dial had failed).
	sctx, scancel := context.WithCancel(ctx)
	defer scancel()
	var wg sync.WaitGroup
	var err error
	var backoff time.Duration
	for {
		c, aerr := ln.Accept()
		if aerr != nil {
			if ctx.Err() != nil || d.isClosed() || errors.Is(aerr, net.ErrClosed) {
				break
			}
			if temporaryAcceptError(aerr) {
				// Out of descriptors or a deadline: back off and retry, like
				// net/http, instead of giving up on the listener.
				backoff = nextAcceptBackoff(backoff)
				t := time.NewTimer(backoff)
				select {
				case <-t.C:
				case <-ctx.Done():
				case <-d.closedCh:
				}
				t.Stop()
				continue
			}
			err = aerr
			break
		}
		backoff = 0
		// Register before the handler runs, so closeLive and the idle clock
		// see every accepted connection exactly once.
		if !d.beginConn(c) {
			_ = c.Close()
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			d.handleRegistered(sctx, c)
		}()
	}
	// Shutdown: a handler must not outlive Serve (main closes the dialer
	// right after, but tests and fatal accept errors need this too).
	_ = ln.Close()
	scancel()
	d.closeLive()
	wg.Wait()
	return err
}

const (
	acceptBackoffMin = 5 * time.Millisecond
	acceptBackoffMax = time.Second
)

// nextAcceptBackoff doubles the delay after a temporary accept error, from
// 5 ms up to 1 s.
func nextAcceptBackoff(prev time.Duration) time.Duration {
	switch {
	case prev == 0:
		return acceptBackoffMin
	case prev >= acceptBackoffMax:
		return acceptBackoffMax
	default:
		if prev *= 2; prev > acceptBackoffMax {
			return acceptBackoffMax
		}
		return prev
	}
}

// temporaryAcceptError reports whether an Accept error is worth retrying after
// a backoff: out of file descriptors or a deadline timeout.
func temporaryAcceptError(err error) bool {
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return true
	}
	return errors.Is(err, syscall.EMFILE) || errors.Is(err, syscall.ENFILE)
}

// Close ends the shared session and closes every live connection. It is
// idempotent.
func (d *Dialer) Close() error {
	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		return nil
	}
	d.closed = true
	close(d.closedCh)
	s := d.sess
	d.sess = nil
	live := make([]io.Closer, 0, len(d.live))
	for c := range d.live {
		live = append(live, c)
	}
	d.mu.Unlock()
	d.cancel()
	if s != nil {
		_ = s.Close()
	}
	for _, c := range live {
		_ = c.Close()
	}
	return nil
}

func (d *Dialer) isClosed() bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.closed
}

// acquire returns the shared session, creating it if need be. Concurrent
// callers wait for the same creation; a creation that failed is remembered for
// FailCache.
func (d *Dialer) acquire(ctx context.Context) (Session, error) {
	for {
		d.mu.Lock()
		if d.closed {
			d.mu.Unlock()
			return nil, errClosed
		}
		if d.sess != nil {
			s := d.sess
			d.mu.Unlock()
			return s, nil
		}
		if ch := d.creating; ch != nil {
			d.mu.Unlock()
			select {
			case <-ch:
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-d.closedCh:
				return nil, errClosed
			}
			// Re-read what the creation left behind.
			d.mu.Lock()
			s, err := d.sess, d.lastErr
			closed := d.closed
			d.mu.Unlock()
			if closed {
				return nil, errClosed
			}
			if s != nil {
				return s, nil
			}
			if err != nil {
				return nil, err
			}
			continue // the session ended between the creation and now
		}
		if d.lastErr != nil && d.cfg.Now().Sub(d.failedAt) < d.cfg.FailCache {
			err := d.lastErr
			d.mu.Unlock()
			d.met.sessionResult(resultCachedFailure)
			return nil, err
		}
		ch := make(chan struct{})
		d.creating = ch
		d.mu.Unlock()
		go d.build(ch)
	}
}

// build creates the session once; every acquire that waited on ch reads the
// result. It runs detached from the connection that started it.
func (d *Dialer) build(ch chan struct{}) {
	sess, err := d.cfg.Create(d.ctx)
	if err != nil {
		// A factory may return a typed-nil session with its error. That must
		// not become a non-nil interface: watch would call Done on nil.
		sess = nil
	}
	d.mu.Lock()
	d.creating = nil
	if d.closed {
		d.mu.Unlock()
		close(ch)
		if sess != nil {
			_ = sess.Close()
		}
		return
	}
	if err != nil {
		d.sess, d.lastErr, d.failedAt = nil, err, d.cfg.Now()
		d.met.sessionResult(resultError)
	} else {
		d.sess, d.lastErr = sess, nil
		d.sessAt = d.cfg.Now()
		d.lastZero = d.sessAt
		d.met.sessionResult(resultOK)
	}
	d.mu.Unlock()
	close(ch)
	if err != nil {
		// At most once per FailCache window: the failure is cached until it
		// expires, so a burst of connections does not repeat this line.
		d.log.Warn("hub session creation failed", "err", err.Error(), "reason", wgclient.ReasonOf(err))
	}
	if sess != nil {
		go d.watch(sess)
	}
}

// watch drops the session once it ends, so the next accept creates a new one.
func (d *Dialer) watch(sess Session) {
	select {
	case <-sess.Done():
	case <-d.closedCh:
	}
	d.dropSession(sess)
}

// dropSession forgets sess if it is still the shared session and reports
// whether it did.
func (d *Dialer) dropSession(sess Session) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.sess != sess {
		return false
	}
	d.sess = nil
	d.lastZero = d.cfg.Now()
	return true
}

// janitor periodically looks for an idle session.
func (d *Dialer) janitor(stop <-chan struct{}) {
	every := d.cfg.IdleClose / 4
	if every < time.Second {
		every = time.Second
	}
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-stop:
			return
		case <-d.closedCh:
			return
		case <-t.C:
			d.sweep()
		}
	}
}

// sweep closes the session when no connection has been served for IdleClose.
func (d *Dialer) sweep() {
	d.mu.Lock()
	if d.closed || d.sess == nil || d.creating != nil || d.conns > 0 ||
		d.cfg.Now().Sub(d.lastZero) < d.cfg.IdleClose {
		d.mu.Unlock()
		return
	}
	s := d.sess
	d.sess = nil
	d.lastZero = d.cfg.Now()
	d.mu.Unlock()
	d.log.Debug("closing the idle session")
	_ = s.Close() // watch sees Done and finds the session already dropped
}

// handleRegistered serves one accepted connection that beginConn has already
// registered.
func (d *Dialer) handleRegistered(ctx context.Context, c net.Conn) {
	var dc net.Conn
	defer func() {
		if dc != nil {
			_ = dc.Close()
			d.untrack(dc)
		}
		_ = c.Close()
		d.endConn(c)
	}()

	cctx, cancel := context.WithTimeout(ctx, d.cfg.DialTimeout)
	sess, err := d.acquire(cctx)
	cancel()
	if err != nil {
		d.log.Debug("media connection refused", "err", err.Error())
		return
	}
	// The Dial gets its own budget: waiting for the session must not eat it.
	dctx, dcancel := context.WithTimeout(ctx, d.cfg.DialTimeout)
	dc, err = sess.Dial(dctx)
	dcancel()
	if err != nil {
		dc = nil
		d.dialFailed(ctx, sess, err)
		return
	}
	d.track(dc)

	up, down := splice(c, dc)
	d.log.Debug("media connection ended", "client_to_device", up, "device_to_client", down)
}

// dialFailed handles a Dial error. A session that failed to dial while the
// dialer itself is still running is dropped and closed, so the next accept
// creates a fresh one at once (no lastErr: the failure is the session's, not
// the hub's). A session that has already ended is just forgotten.
//
// Only the caller that actually drops the session closes it and logs at Warn:
// when the tunnel dies with several dials in flight, the others find it
// already gone and log at Debug.
func (d *Dialer) dialFailed(ctx context.Context, sess Session, err error) {
	if ctx.Err() != nil || d.isClosed() {
		d.log.Debug("media connection refused", "err", err.Error())
		return
	}
	select {
	case <-sess.Done():
		d.dropSession(sess)
		d.log.Debug("media connection refused", "err", err.Error())
		return
	default:
	}
	d.mu.Lock()
	if d.sess != sess {
		d.mu.Unlock()
		d.log.Debug("media connection refused", "err", err.Error())
		return
	}
	now := d.cfg.Now()
	d.sess = nil
	d.lastZero = now
	young := now.Sub(d.sessAt) < 2*d.cfg.DialTimeout
	if young {
		// A session that cannot dial from the start: treat it like a failed
		// create, so the next accepts wait FailCache instead of each paying a
		// full hub create.
		d.lastErr, d.failedAt = fmt.Errorf("the new hub session could not reach the device: %w", err), now
	}
	d.mu.Unlock()
	go func() { _ = sess.Close() }()
	d.log.Warn("media connection failed, dropping the hub session", "err", err.Error(), "new_session", young)
}

// beginConn registers an accepted connection; false when the dialer is closed.
func (d *Dialer) beginConn(c net.Conn) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		return false
	}
	d.conns++
	d.live[c] = struct{}{}
	d.met.connInc()
	return true
}

// endConn forgets a finished connection and restarts the idle clock.
func (d *Dialer) endConn(c net.Conn) {
	d.mu.Lock()
	delete(d.live, c)
	d.conns--
	if d.conns == 0 {
		d.lastZero = d.cfg.Now()
	}
	d.mu.Unlock()
	d.met.connDec()
}

func (d *Dialer) track(c io.Closer) {
	d.mu.Lock()
	d.live[c] = struct{}{}
	d.mu.Unlock()
}

func (d *Dialer) untrack(c io.Closer) {
	d.mu.Lock()
	delete(d.live, c)
	d.mu.Unlock()
}

// closeLive closes every tracked connection (Serve's shutdown path).
func (d *Dialer) closeLive() {
	d.mu.Lock()
	live := make([]io.Closer, 0, len(d.live))
	for c := range d.live {
		live = append(live, c)
	}
	d.mu.Unlock()
	for _, c := range live {
		_ = c.Close()
	}
}

var errClosed = errors.New("mediadialer: closed")

type closeWriter interface{ CloseWrite() error }

// splice copies in both directions with half-close and returns once both
// directions are finished. A direction that cannot be half-closed ends both.
func splice(a, b net.Conn) (aToB, bToA int64) {
	var wg sync.WaitGroup
	cp := func(dst, src net.Conn, n *int64) {
		defer wg.Done()
		copied, err := io.Copy(dst, src)
		*n = copied
		if err != nil {
			_ = dst.Close()
			_ = src.Close()
			return
		}
		if cw, ok := dst.(closeWriter); !ok || cw.CloseWrite() != nil {
			_ = dst.Close()
			_ = src.Close()
		}
	}
	wg.Add(2)
	go cp(b, a, &aToB)
	go cp(a, b, &bToA)
	wg.Wait()
	return aToB, bToA
}
