package hub

import (
	"context"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"strings"
)

// dctx collects the log fields of one request. It never holds credentials.
type dctx struct {
	op      string
	kind    string
	ns      string
	device  string
	subject string
	session string
	remote  string
	// service is the service id of a client request or connection (phase 2).
	service string
	// tokenAudience is audienceZTNA or audienceLegacy for decisions that
	// verified a Keycloak token, empty otherwise.
	tokenAudience string
	// internal is true for requests served on api.HubInternalPort.
	internal bool
	// auth is the auth label of a client session (session.authLabel) once
	// known; denials with it count in wghub_client_denials_total.
	auth string
	// bot and creator identify a bot request: the TeknoirBot ("<ns>/<bot>")
	// and the creator email its ticket was minted for. Never a ticket.
	bot, creator string
}

const (
	audienceZTNA   = "ztna"
	audienceLegacy = "legacy"
)

// noteUserToken records whether a Keycloak token carried the hub audience, in
// the decision log and the wghub_user_tokens_total metric.
func (h *Hub) noteUserToken(d *dctx, op string, legacy bool) {
	d.tokenAudience = audienceZTNA
	if legacy {
		d.tokenAudience = audienceLegacy
	}
	h.met.userTokens.WithLabelValues(op, d.tokenAudience).Inc()
}

// log writes the single decision line of a request and counts it.
func (h *Hub) logDecision(d *dctx, decision, reason, detail string) {
	h.met.decisions.WithLabelValues(d.op, decision, reason).Inc()
	if decision == "deny" && d.auth != "" {
		h.met.clientDenials.WithLabelValues(d.auth, d.op, reason).Inc()
	}
	if decision == "deny" && d.auth == authBot {
		h.met.botSessions.WithLabelValues("denied").Inc()
	}
	lvl := slog.LevelInfo
	if decision == "deny" {
		lvl = slog.LevelWarn
	}
	attrs := []slog.Attr{
		slog.String("op", d.op),
		slog.String("decision", decision),
		slog.String("reason", reason),
		slog.String("kind", d.kind),
		slog.String("ns", d.ns),
		slog.String("device", d.device),
		slog.String("subject", d.subject),
		slog.String("session", d.session),
		slog.String("remote", d.remote),
	}
	if d.service != "" {
		attrs = append(attrs, slog.String("service", d.service))
	}
	if d.auth != "" {
		attrs = append(attrs, slog.String("auth", d.auth))
	}
	if d.bot != "" {
		attrs = append(attrs, slog.String("bot", d.bot))
	}
	if d.creator != "" {
		attrs = append(attrs, slog.String("creator", d.creator))
	}
	if d.tokenAudience != "" {
		attrs = append(attrs, slog.String("token_audience", d.tokenAudience))
	}
	if detail != "" {
		attrs = append(attrs, slog.String("detail", detail))
	}
	h.log.LogAttrs(context.Background(), lvl, "decision", attrs...)
}

// clientIP returns the address used for logs and per-source rate limits.
// trusted is true only when the configured ClientIPHeader carried a parseable
// address; otherwise the peer address is returned (for logs only), because
// behind a mesh sidecar or a load balancer it is the same for every caller.
func (h *Hub) clientIP(r *http.Request) (ip string, trusted bool) {
	if hdr := h.cfg.ClientIPHeader; hdr != "" {
		first, _, _ := strings.Cut(r.Header.Get(hdr), ",")
		if a, err := netip.ParseAddr(strings.TrimSpace(first)); err == nil && publicClientAddr(a.Unmap()) {
			return a.Unmap().String(), true
		}
	}
	return remoteIP(r.RemoteAddr), false
}

// cgnat is the shared address space of RFC 6598 (100.64.0.0/10).
var cgnat = netip.MustParsePrefix("100.64.0.0/10")

// publicClientAddr reports whether a can plausibly be a real client address.
// Loopback, private (RFC 1918 and ULA), CGNAT, link-local, multicast and
// unspecified addresses are what a proxy or a NAT hop (k3s servicelb, a mesh
// sidecar, the node itself) shows instead of the caller. Keying a limiter on
// one of them would let a single caller exhaust the budget of everybody, so
// such a value is treated like no trusted address at all: only the global
// backstop applies.
func publicClientAddr(a netip.Addr) bool {
	switch {
	case !a.IsValid(), a.IsUnspecified(), a.IsLoopback(), a.IsPrivate(),
		a.IsLinkLocalUnicast(), a.IsLinkLocalMulticast(), a.IsInterfaceLocalMulticast(), a.IsMulticast():
		return false
	case a.Is4() && cgnat.Contains(a):
		return false
	}
	return true
}

func remoteIP(remote string) string {
	if ap, err := netip.ParseAddrPort(remote); err == nil {
		return ap.Addr().Unmap().String()
	}
	host, _, err := net.SplitHostPort(remote)
	if err != nil {
		return remote
	}
	return host
}
