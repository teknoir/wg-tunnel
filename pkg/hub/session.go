package hub

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/teknoir/wg-tunnel/pkg/api"
	"github.com/teknoir/wg-tunnel/pkg/wgkey"
)

// Credential kinds that created a session (renewals need the same kind).
const (
	authDevice   = "device"
	authKeycloak = "keycloak"
	authSA       = "sa"
	// authMedia: a media dialer (api.PostureSoftwareMedia) with a token for
	// api.MediaTokenAudience of its own api.MediaSAPrefix service account. It
	// has no user: it reaches only services the policy currently marks Media
	// (serviceDenial), Direct and without plane B, and the hub runs no
	// SubjectAccessReview and no org gate for it (Backstage is the viewer gate).
	authMedia = "media"
	// authBot: a TeknoirBot acting as its creator (access "creator"). It
	// redeemed a single-use bot ticket minted by the Backstage backend on the
	// status listener, and every renewal redeems a fresh one; the session's
	// subject is the creator, so the ordinary checks apply to the creator's
	// live rights, under the bot's own limit key.
	authBot = "bot"
)

// devKey identifies a device.
type devKey struct{ ns, device string }

func (k devKey) String() string { return k.ns + "/" + k.device }

// session is one WireGuard peer of the hub.
type session struct {
	id       string
	kind     string // api.KindDevice or api.KindClient
	authKind string
	ns       string
	device   string
	// subject is the device sub "<ns>/<device>" or the user's email (for a bot
	// session: the creator's email).
	subject string
	// saName is the delegating (authSA) or media (authMedia) service account.
	saName string
	// botNS and botName identify the TeknoirBot an authBot session acts for
	// (botName without the "tb-" prefix); botSvcKey is the normalised service
	// its ticket was minted for (see botServiceKey); botGen is the bot's end
	// generation when the ticket was redeemed, so a later end route (which
	// bumps the generation) is visible at renew and connect.
	botNS, botName, botSvcKey string
	botGen                    uint64
	wgKey                     wgkey.PublicKey
	wgKeyB64                  string
	ip                        netip.Addr
	createdAt                 time.Time
	targetPort                int
	hostKeys                  []string
	// generation, epoch and fingerprint identify the device identity (pin)
	// that created a device session; ports is the allowed-port set the agent
	// was told to expose. A change of any of them ends the session.
	generation  int64
	epoch       string
	fingerprint string
	// attestedKey is the SSH host key (SHA256 fingerprint) that attested the
	// identity this device session was created from; the activation rule
	// (identityUsable) is re-evaluated against it on every policy change.
	attestedKey string
	ports       []int
	direct      bool
	remote      string
	// caps are the sanitized capabilities a device agent advertised (CapServices ...).
	caps []string
	// service is the service id a client session is bound to: "" for a legacy
	// raw port, "ssh", or a policy service (svcSpec is its definition at
	// session creation).
	service string
	svcSpec api.ServiceSpec
	// p2pKey (device sessions) is the agent's plane-B public key (base64) from
	// the session request; "" when the agent has no plane B.
	p2pKey string
	// agentSvc: the device agent spoke services-v1 when this client session
	// was created (used when the device is offline).
	agentSvc bool
	// perConn marks a delegated session whose end user is asserted per
	// connection (the web gateway): subject is empty and every spliced
	// connection names its user in a preamble line (ConnectRequest.As), which
	// the hub authorizes with a SubjectAccessReview before dialling the device.
	perConn bool
	// posture is the self-reported posture of the session creator (status only).
	posture api.Posture
	// bytesIn / bytesOut count the bytes spliced for a client session: In goes
	// client -> device, Out device -> client (live status).
	bytesIn, bytesOut atomic.Int64

	// ended is protected by Hub.mu.
	ended bool
	final sync.Once

	mu          sync.Mutex
	expiresAt   time.Time
	tokenExpiry time.Time
	turnExpiry  time.Time
	conns       map[*spliceConn]struct{}
	connsClosed bool
	// reserved counts splice connections that passed the cap and are still
	// dialling the device.
	reserved int
	// services is what a services-v1 device agent was last told (session
	// response or control push); pushing/pushDirty serialize the pushes.
	services  []api.ServiceSpec
	pushing   bool
	pushDirty bool
	// p2p is the client's plane-B pair (nil: none); path is the data path the
	// client reported at its last renewal (informational).
	p2p  *clientP2P
	path string
	// wgKeyB is the client's plane-B public key from its offer.
	wgKeyB wgkey.PublicKey
	// gmu serializes the grant-set numbering of a device session: the sequence
	// number is taken in the same critical section as the membership snapshot,
	// so higher sequence numbers always describe newer states.
	gmu  sync.Mutex
	gseq uint64
	// lastTokenID/lastTokenIAT identify the Keycloak token accepted last
	// (create or renew); the next renewal must present a newer one.
	lastTokenID  string
	lastTokenIAT time.Time
}

func (s *session) key() devKey { return devKey{s.ns, s.device} }

// limitKey is the subject the per-user quotas and rate limits count against.
// Delegated sessions are keyed by the service account AND the asserted email,
// so one terminal token cannot multiply its budget by naming other members.
// A bot session has a key of its own, so it never spends its creator's budget.
func (s *session) limitKey() string {
	if s.authKind == authBot {
		return "bot:" + s.botLabel()
	}
	if s.authKind == authMedia {
		return "sa-media:" + s.saName
	}
	if s.perConn {
		return "sa-gateway:" + s.saName
	}
	if s.authKind == authSA {
		return "sa:" + s.saName + "|" + s.subject
	}
	return s.subject
}

// botLabel is the "<ns>/<bot>" form of the bot a session acts for.
func (s *session) botLabel() string { return s.botNS + "/" + s.botName }

// subjectLabel is the log form of the subject.
func (s *session) subjectLabel() string {
	if s.authKind == authBot {
		return s.subject + " via bot:" + s.botLabel()
	}
	if s.authKind == authMedia {
		return "media:" + s.saName
	}
	if s.perConn {
		return "sa:" + s.saName
	}
	if s.authKind == authSA {
		return s.subject + " via sa:" + s.saName
	}
	return s.subject
}

// authLabel is the auth label of a client session in metrics and the console:
// keycloak, sa (delegated user), gateway, media or bot.
func (s *session) authLabel() string {
	if s.perConn {
		return "gateway"
	}
	return s.authKind
}

func (s *session) expiry() time.Time {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.expiresAt
}

var errConnsClosed = errors.New("session closed")

// acceptToken records the Keycloak token of a renewal and reports whether it is
// fresh: issued later than the previously accepted one, or in the same second
// with a different id. Replaying the accepted token (or an older one) fails.
func (s *session) acceptToken(id string, iat time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	fresh := iat.After(s.lastTokenIAT) || (iat.Equal(s.lastTokenIAT) && id != "" && id != s.lastTokenID)
	if fresh {
		s.lastTokenID, s.lastTokenIAT = id, iat
	}
	return fresh
}

// reserveConn takes one of the max connection slots before the (slow) dial to
// the device, so a flood of connection attempts cannot exceed the cap while
// they are in flight. Release it with commitConn or unreserveConn.
func (s *session) reserveConn(max int) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.connsClosed {
		return errConnsClosed
	}
	if max > 0 && len(s.conns)+s.reserved >= max {
		return fmt.Errorf("session has %d connections", len(s.conns)+s.reserved)
	}
	s.reserved++
	return nil
}

func (s *session) unreserveConn() {
	s.mu.Lock()
	if s.reserved > 0 {
		s.reserved--
	}
	s.mu.Unlock()
}

// commitConn turns a reservation into a registered connection.
func (s *session) commitConn(sc *spliceConn) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.reserved > 0 {
		s.reserved--
	}
	if s.connsClosed {
		return errConnsClosed
	}
	if s.conns == nil {
		s.conns = map[*spliceConn]struct{}{}
	}
	s.conns[sc] = struct{}{}
	return nil
}

// addConn registers a spliced connection without a reservation (device side).
func (s *session) addConn(sc *spliceConn) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.connsClosed {
		return errConnsClosed
	}
	if s.conns == nil {
		s.conns = map[*spliceConn]struct{}{}
	}
	s.conns[sc] = struct{}{}
	return nil
}

func (s *session) removeConn(sc *spliceConn) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.conns, sc)
}

func (s *session) connCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.conns)
}

// closeConns closes every spliced connection of the session and refuses new
// ones. It returns how many it closed.
func (s *session) closeConns() int {
	s.mu.Lock()
	s.connsClosed = true
	cs := make([]*spliceConn, 0, len(s.conns))
	for c := range s.conns {
		cs = append(cs, c)
	}
	s.mu.Unlock()
	for _, c := range cs {
		c.close()
	}
	return len(cs)
}

// connUsers returns the distinct end users of the open connections of a
// perConn session.
func (s *session) connUsers() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	seen := map[string]struct{}{}
	var out []string
	for c := range s.conns {
		if c.as == "" {
			continue
		}
		if _, ok := seen[c.as]; !ok {
			seen[c.as] = struct{}{}
			out = append(out, c.as)
		}
	}
	return out
}

// closeConnsOf closes the open connections of one end user of a perConn
// session and returns how many.
func (s *session) closeConnsOf(user string) int {
	s.mu.Lock()
	var cs []*spliceConn
	for c := range s.conns {
		if c.as == user {
			cs = append(cs, c)
		}
	}
	s.mu.Unlock()
	for _, c := range cs {
		c.close()
	}
	return len(cs)
}

// spliceConn is one client connection spliced to one device connection.
type spliceConn struct {
	client, dev net.Conn
	cs, ds      *session
	// as is the end user of a connection of a perConn session ("" otherwise).
	as   string
	once sync.Once
}

func (c *spliceConn) close() {
	c.once.Do(func() {
		abort(c.client)
		abort(c.dev)
	})
}

// abort closes c abortively (RST) where the connection supports it (a
// SetLinger(0) on kernel sockets) and with a plain Close otherwise: the
// gVisor netstack connections only offer Close, which sends a FIN (or an RST
// if unread data is pending). Either way the peer's read fails or returns EOF.
func abort(c net.Conn) {
	if l, ok := c.(interface{ SetLinger(int) error }); ok {
		_ = l.SetLinger(0)
	}
	_ = c.Close()
}

func newID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("hub: session id: %w", err)
	}
	return hex.EncodeToString(b[:]), nil
}
