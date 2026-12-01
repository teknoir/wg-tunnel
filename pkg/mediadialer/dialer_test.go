package mediadialer

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
)

// startEcho starts a TCP echo server and returns its address.
func startEcho(t *testing.T) string {
	t.Helper()
	return startServer(t, func(c net.Conn) {
		defer func() { _ = c.Close() }()
		_, _ = io.Copy(c, c)
	})
}

// startServer starts a TCP server whose handler serves each connection, and
// returns its address.
func startServer(t *testing.T, handle func(net.Conn)) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go handle(c)
		}
	}()
	return ln.Addr().String()
}

// fakeSession is a Session that dials the echo server (or a custom dial).
type fakeSession struct {
	dial    func(context.Context) (net.Conn, error)
	done    chan struct{}
	endOnce sync.Once
	closes  atomic.Int32
}

func newFakeSession(dial func(context.Context) (net.Conn, error)) *fakeSession {
	return &fakeSession{dial: dial, done: make(chan struct{})}
}

func (s *fakeSession) Dial(ctx context.Context) (net.Conn, error) { return s.dial(ctx) }
func (s *fakeSession) Done() <-chan struct{}                      { return s.done }
func (s *fakeSession) Close() error {
	s.closes.Add(1)
	s.end() // the real session's Done follows Close
	return nil
}

// end ends the session as the hub would (Done without a local Close).
func (s *fakeSession) end() { s.endOnce.Do(func() { close(s.done) }) }

// factory counts creations and returns fake sessions.
type factory struct {
	mu    sync.Mutex
	calls int
	made  []*fakeSession
	err   error
	gate  <-chan struct{}
	dial  func(context.Context) (net.Conn, error)
}

func (f *factory) create(ctx context.Context) (Session, error) {
	f.mu.Lock()
	f.calls++
	gate, err, dial := f.gate, f.err, f.dial
	f.mu.Unlock()
	if gate != nil {
		select {
		case <-gate:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	if err != nil {
		return nil, err
	}
	s := newFakeSession(dial)
	f.mu.Lock()
	f.made = append(f.made, s)
	f.mu.Unlock()
	return s, nil
}

func (f *factory) setErr(err error) {
	f.mu.Lock()
	f.err = err
	f.mu.Unlock()
}

func (f *factory) numCalls() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls
}

func (f *factory) session(i int) *fakeSession {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.made[i]
}

func echoDial(addr string) func(context.Context) (net.Conn, error) {
	return func(context.Context) (net.Conn, error) { return net.Dial("tcp", addr) }
}

// clock is a controllable clock.Config.Now.
type clock struct {
	mu sync.Mutex
	t  time.Time
}

func newClock() *clock { return &clock{t: time.Now()} }

func (c *clock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *clock) advance(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

// hasSession reports whether the dialer holds a shared session.
func hasSession(d *Dialer) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.sess != nil
}

func eventually(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

// startDialer runs a Dialer on a loopback listener and returns it with the
// listener's address; the test's cleanup stops it.
func startDialer(t *testing.T, cfg Config) (*Dialer, string) {
	t.Helper()
	if cfg.Log == nil {
		cfg.Log = slog.New(slog.DiscardHandler)
	}
	d, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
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
		case err := <-done:
			if err != nil {
				t.Errorf("Serve: %v", err)
			}
		case <-time.After(10 * time.Second):
			t.Error("Serve did not stop")
		}
		_ = d.Close()
	})
	return d, ln.Addr().String()
}

func connect(t *testing.T, addr string) net.Conn {
	t.Helper()
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

// roundTrip writes msg to c and reads the echo.
func roundTrip(c net.Conn, msg string) error {
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	defer func() { _ = c.SetDeadline(time.Time{}) }()
	if _, err := c.Write([]byte(msg)); err != nil {
		return err
	}
	buf := make([]byte, len(msg))
	if _, err := io.ReadFull(c, buf); err != nil {
		return err
	}
	if string(buf) != msg {
		return errors.New("echo mismatch")
	}
	return nil
}

// expectClosed asserts that c is closed without data.
func expectClosed(t *testing.T, c net.Conn) {
	t.Helper()
	_ = c.SetReadDeadline(time.Now().Add(10 * time.Second))
	n, err := c.Read(make([]byte, 16))
	if err == nil || n != 0 {
		t.Fatalf("got %d bytes, err %v; want the connection closed", n, err)
	}
}

func TestLazySingleFlightAndReuse(t *testing.T) {
	t.Parallel()
	echo := startEcho(t)
	gate := make(chan struct{})
	f := &factory{gate: gate, dial: echoDial(echo)}
	d, addr := startDialer(t, Config{Create: f.create, DialTimeout: 10 * time.Second})

	if n := f.numCalls(); n != 0 {
		t.Fatalf("Create ran %d times before the first accept", n)
	}

	const n = 5
	var wg sync.WaitGroup
	errs := make(chan error, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c, err := net.Dial("tcp", addr)
			if err != nil {
				errs <- err
				return
			}
			defer func() { _ = c.Close() }()
			errs <- roundTrip(c, "rtsp")
		}()
	}
	eventually(t, "all connections accepted", func() bool { return d.Conns() == n })
	close(gate) // the single Create completes
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("concurrent connection: %v", err)
		}
	}
	if got := f.numCalls(); got != 1 {
		t.Fatalf("Create ran %d times for %d concurrent accepts; want 1", got, n)
	}
	// Later connections reuse the session.
	c := connect(t, addr)
	if err := roundTrip(c, "again"); err != nil {
		t.Fatal(err)
	}
	if got := f.numCalls(); got != 1 {
		t.Fatalf("Create ran again: %d", got)
	}
}

func TestRecreateAfterDone(t *testing.T) {
	t.Parallel()
	echo := startEcho(t)
	f := &factory{dial: echoDial(echo)}
	d, addr := startDialer(t, Config{Create: f.create, DialTimeout: 10 * time.Second})

	c := connect(t, addr)
	if err := roundTrip(c, "one"); err != nil {
		t.Fatal(err)
	}
	f.session(0).end() // the hub ends the session
	eventually(t, "the ended session to be dropped", func() bool { return !hasSession(d) })

	c2 := connect(t, addr)
	if err := roundTrip(c2, "two"); err != nil {
		t.Fatal(err)
	}
	if got := f.numCalls(); got != 2 {
		t.Fatalf("Create ran %d times; want 2", got)
	}
}

func TestFailedCreateCached(t *testing.T) {
	t.Parallel()
	clk := newClock()
	f := &factory{dial: echoDial(startEcho(t))}
	f.setErr(errors.New("hub unavailable"))
	_, addr := startDialer(t, Config{Create: f.create, DialTimeout: 5 * time.Second, FailCache: 2 * time.Second, Now: clk.now})

	c := connect(t, addr)
	expectClosed(t, c)
	if got := f.numCalls(); got != 1 {
		t.Fatalf("Create ran %d times; want 1", got)
	}

	// Inside the failure window: refused without calling Create.
	clk.advance(time.Second)
	c = connect(t, addr)
	expectClosed(t, c)
	if got := f.numCalls(); got != 1 {
		t.Fatalf("Create ran %d times inside FailCache; want 1", got)
	}

	// After the window it is tried again.
	clk.advance(2 * time.Second)
	f.setErr(nil)
	c = connect(t, addr)
	if err := roundTrip(c, "back"); err != nil {
		t.Fatal(err)
	}
	if got := f.numCalls(); got != 2 {
		t.Fatalf("Create ran %d times after FailCache; want 2", got)
	}
}

func TestIdleClose(t *testing.T) {
	t.Parallel()
	clk := newClock()
	f := &factory{dial: echoDial(startEcho(t))}
	d, addr := startDialer(t, Config{Create: f.create, IdleClose: 30 * time.Second, DialTimeout: 5 * time.Second, Now: clk.now})

	c := connect(t, addr)
	if err := roundTrip(c, "one"); err != nil {
		t.Fatal(err)
	}
	_ = c.Close()
	eventually(t, "no connections", func() bool { return d.Conns() == 0 })
	sess := f.session(0)

	clk.advance(29 * time.Second)
	d.sweep()
	if sess.closes.Load() != 0 {
		t.Fatal("the session was closed before IdleClose")
	}

	// One open connection keeps the session alive however long it sits.
	c = connect(t, addr)
	if err := roundTrip(c, "two"); err != nil {
		t.Fatal(err)
	}
	clk.advance(time.Hour)
	d.sweep()
	if sess.closes.Load() != 0 {
		t.Fatal("the session was closed with a live connection")
	}
	_ = c.Close()
	eventually(t, "no connections", func() bool { return d.Conns() == 0 })

	clk.advance(31 * time.Second)
	d.sweep()
	if sess.closes.Load() == 0 {
		t.Fatal("the idle session was not closed")
	}
	if hasSession(d) {
		t.Fatal("the closed session is still shared")
	}
}

// TestHalfClose checks that the dialer forwards the client's half-close to the
// device: the backend replies only after it has read EOF, so the reply can
// only arrive if the client's CloseWrite reached it.
func TestHalfClose(t *testing.T) {
	t.Parallel()
	backend := startServer(t, func(c net.Conn) {
		b, err := io.ReadAll(c) // returns only after EOF
		if err == nil {
			_, _ = c.Write(b)
		}
		_ = c.Close()
	})
	f := &factory{dial: echoDial(backend)}
	_, addr := startDialer(t, Config{Create: f.create, DialTimeout: 10 * time.Second})

	c := connect(t, addr)
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := c.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	cw, ok := c.(interface{ CloseWrite() error })
	if !ok {
		t.Fatal("the client connection cannot half-close")
	}
	if err := cw.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(c)
	if err != nil {
		t.Fatalf("read after half-close: %v", err)
	}
	if string(got) != "hello" {
		t.Fatalf("got %q; want the reply after the half-close was forwarded", got)
	}
}

func TestDialTimeout(t *testing.T) {
	t.Parallel()
	f := &factory{dial: func(ctx context.Context) (net.Conn, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	}}
	d, addr := startDialer(t, Config{Create: f.create, DialTimeout: 100 * time.Millisecond})

	start := time.Now()
	c := connect(t, addr)
	expectClosed(t, c)
	if took := time.Since(start); took < 80*time.Millisecond || took > 5*time.Second {
		t.Fatalf("the dial timed out after %v; want about 100ms", took)
	}
	eventually(t, "no connections", func() bool { return d.Conns() == 0 })
	// A Dial that failed while the dialer runs drops the session, so the next
	// accept creates a fresh one.
	eventually(t, "the timed-out session to be dropped", func() bool { return !hasSession(d) })
}

// typedNilSession panics if the dialer treats a typed-nil pointer as a real
// session: Done dereferences the receiver.
type typedNilSession struct{ done chan struct{} }

func (s *typedNilSession) Dial(context.Context) (net.Conn, error) {
	return nil, errors.New("no dial")
}
func (s *typedNilSession) Done() <-chan struct{} { return s.done }
func (s *typedNilSession) Close() error          { return nil }

// TestCreateErrorTypedNilSession checks that a factory returning a typed-nil
// session with its error does not make the dialer watch a nil pointer: the
// connection is closed, nothing panics, and the error is cached.
func TestCreateErrorTypedNilSession(t *testing.T) {
	t.Parallel()
	clk := newClock()
	var calls atomic.Int32
	create := func(context.Context) (Session, error) {
		calls.Add(1)
		var s *typedNilSession // typed nil: a NON-nil Session interface
		return s, errors.New("hub unavailable")
	}
	_, addr := startDialer(t, Config{
		Create: create, DialTimeout: 5 * time.Second, FailCache: 2 * time.Second, Now: clk.now,
	})

	expectClosed(t, connect(t, addr))
	if got := calls.Load(); got != 1 {
		t.Fatalf("Create ran %d times; want 1", got)
	}
	// The failure is cached: a second connection inside the window does not
	// create again and still fails cleanly.
	clk.advance(time.Second)
	expectClosed(t, connect(t, addr))
	if got := calls.Load(); got != 1 {
		t.Fatalf("Create ran %d times inside FailCache; want 1", got)
	}
}

// TestDialFailureDropsSession checks that a session whose Dial fails (and that
// has not ended) is dropped and closed, so the next connection creates a fresh
// session at once (the failure is not cached).
func TestDialFailureDropsSession(t *testing.T) {
	t.Parallel()
	echo := startEcho(t)
	clk := newClock()
	f := &factory{dial: func(context.Context) (net.Conn, error) {
		return nil, errors.New("splice refused")
	}}
	d, addr := startDialer(t, Config{Create: f.create, DialTimeout: 5 * time.Second, Now: clk.now})

	expectClosed(t, connect(t, addr))
	if got := f.numCalls(); got != 1 {
		t.Fatalf("Create ran %d times; want 1", got)
	}
	sess := f.session(0)
	eventually(t, "the failed session to be dropped", func() bool { return !hasSession(d) })
	eventually(t, "the failed session to be closed", func() bool { return sess.closes.Load() > 0 })
	eventually(t, "no connections", func() bool { return d.Conns() == 0 })

	f.mu.Lock()
	f.dial = echoDial(echo)
	f.mu.Unlock()
	// The session failed its first dial: like a failed create, the next accept
	// inside FailCache is refused without asking the hub again.
	expectClosed(t, connect(t, addr))
	if got := f.numCalls(); got != 1 {
		t.Fatalf("Create ran %d times inside FailCache after a new session failed its dial; want 1", got)
	}
	clk.advance(3 * time.Second)
	c := connect(t, addr)
	if err := roundTrip(c, "again"); err != nil {
		t.Fatal(err)
	}
	if got := f.numCalls(); got != 2 {
		t.Fatalf("Create ran %d times; want a fresh session after FailCache", got)
	}
}

func TestDialFailureOfAnOldSessionRecreatesAtOnce(t *testing.T) {
	t.Parallel()
	echo := startEcho(t)
	clk := newClock()
	var broken atomic.Bool
	ok := echoDial(echo)
	f := &factory{dial: func(ctx context.Context) (net.Conn, error) {
		if broken.Load() {
			return nil, errors.New("tunnel gone")
		}
		return ok(ctx)
	}}
	d, addr := startDialer(t, Config{Create: f.create, DialTimeout: 5 * time.Second, Now: clk.now})

	c := connect(t, addr)
	if err := roundTrip(c, "first"); err != nil {
		t.Fatal(err)
	}
	_ = c.Close()
	eventually(t, "no connections", func() bool { return d.Conns() == 0 })
	// The session has served for a while, then its tunnel breaks.
	clk.advance(time.Minute)
	broken.Store(true)
	expectClosed(t, connect(t, addr))
	eventually(t, "the broken session to be dropped", func() bool { return !hasSession(d) })

	broken.Store(false)
	c = connect(t, addr)
	if err := roundTrip(c, "again"); err != nil {
		t.Fatal(err)
	}
	if got := f.numCalls(); got != 2 {
		t.Fatalf("Create ran %d times; an old session's dial failure must not wait FailCache", got)
	}
}

func TestConcurrentDialFailuresCloseTheSessionOnce(t *testing.T) {
	t.Parallel()
	release := make(chan struct{})
	f := &factory{dial: func(ctx context.Context) (net.Conn, error) {
		select {
		case <-release:
		case <-ctx.Done():
		}
		return nil, errors.New("tunnel gone")
	}}
	d, addr := startDialer(t, Config{Create: f.create, DialTimeout: 5 * time.Second})

	conns := make([]net.Conn, 4)
	for i := range conns {
		conns[i] = connect(t, addr)
	}
	eventually(t, "four connections waiting in Dial", func() bool { return d.Conns() == 4 })
	close(release)
	for _, c := range conns {
		expectClosed(t, c)
	}
	eventually(t, "no connections", func() bool { return d.Conns() == 0 })
	sess := f.session(0)
	eventually(t, "the session to be closed", func() bool { return sess.closes.Load() > 0 })
	time.Sleep(50 * time.Millisecond)
	if got := sess.closes.Load(); got != 1 {
		t.Fatalf("the session was closed %d times by concurrent dial failures; want 1", got)
	}
}

func TestCloseClosesConnsAndSession(t *testing.T) {
	t.Parallel()
	f := &factory{dial: echoDial(startEcho(t))}
	d, addr := startDialer(t, Config{Create: f.create, DialTimeout: 10 * time.Second})

	c := connect(t, addr)
	if err := roundTrip(c, "live"); err != nil {
		t.Fatal(err)
	}
	if err := d.Close(); err != nil {
		t.Fatal(err)
	}
	if got := f.session(0).closes.Load(); got == 0 {
		t.Fatal("Close did not close the session")
	}
	_ = c.SetReadDeadline(time.Now().Add(10 * time.Second))
	if _, err := io.ReadAll(c); err != nil {
		t.Fatalf("the live connection was not closed: %v", err)
	}
	eventually(t, "the handler to finish", func() bool { return d.Conns() == 0 })
}

func metricValue(t *testing.T, reg *prometheus.Registry, name string, labels map[string]string) float64 {
	t.Helper()
	mfs, err := reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	for _, mf := range mfs {
		if mf.GetName() != name {
			continue
		}
		for _, m := range mf.GetMetric() {
			match := true
			for k, v := range labels {
				found := false
				for _, l := range m.GetLabel() {
					if l.GetName() == k && l.GetValue() == v {
						found = true
					}
				}
				if !found {
					match = false
				}
			}
			if !match {
				continue
			}
			if m.GetGauge() != nil {
				return m.GetGauge().GetValue()
			}
			return m.GetCounter().GetValue()
		}
	}
	t.Fatalf("metric %s%v not found", name, labels)
	return 0
}

func TestMetrics(t *testing.T) {
	t.Parallel()
	clk := newClock()
	reg := prometheus.NewRegistry()
	met := NewMetrics(reg)
	f := &factory{dial: echoDial(startEcho(t))}
	d, addr := startDialer(t, Config{Create: f.create, DialTimeout: 5 * time.Second, Metrics: met, Now: clk.now})

	c := connect(t, addr)
	if err := roundTrip(c, "one"); err != nil {
		t.Fatal(err)
	}
	if got := metricValue(t, reg, "wg_media_dialer_conns", nil); got != 1 {
		t.Fatalf("conns gauge = %v; want 1", got)
	}
	_ = c.Close()
	eventually(t, "no connections", func() bool { return d.Conns() == 0 })
	if got := metricValue(t, reg, "wg_media_dialer_conns", nil); got != 0 {
		t.Fatalf("conns gauge = %v; want 0", got)
	}

	// The first session ends; the next creation fails, and the one after it is
	// refused from the failure cache.
	f.session(0).end()
	eventually(t, "the ended session to be dropped", func() bool { return !hasSession(d) })
	f.setErr(errors.New("hub down"))
	expectClosed(t, connect(t, addr))
	expectClosed(t, connect(t, addr))

	if got := metricValue(t, reg, "wg_media_dialer_sessions_total", map[string]string{"result": "ok"}); got != 1 {
		t.Fatalf("ok creations = %v; want 1", got)
	}
	if got := metricValue(t, reg, "wg_media_dialer_sessions_total", map[string]string{"result": "error"}); got != 1 {
		t.Fatalf("failed creations = %v; want 1", got)
	}
	if got := metricValue(t, reg, "wg_media_dialer_sessions_total", map[string]string{"result": "cached_failure"}); got != 1 {
		t.Fatalf("cached failures = %v; want 1", got)
	}
}

func TestServeStopsOnContext(t *testing.T) {
	t.Parallel()
	echo := startEcho(t)
	f := &factory{dial: echoDial(echo)}
	d, err := New(Config{Create: f.create, DialTimeout: 5 * time.Second})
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

	c := connect(t, ln.Addr().String())
	if err := roundTrip(c, "x"); err != nil {
		t.Fatal(err)
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Serve: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Serve did not return after the context was cancelled")
	}
	if _, err := ln.Accept(); err == nil {
		t.Fatal("the listener was not closed")
	}
}
