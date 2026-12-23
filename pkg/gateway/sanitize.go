package gateway

import (
	"fmt"
	"net"
	"net/http"
	"net/mail"
	"net/url"
	"strconv"
	"strings"
)

// Header names the gateway reads or strips.
const (
	// HeaderService is set by the per-service VirtualService (and overrides
	// anything the client sent): the id of the device service the host maps to.
	HeaderService = "X-Ztna-Service"
	// HeaderEmail is set by oauth2-proxy (through Istio ext_authz) on requests
	// that passed the login.
	HeaderEmail = "X-Auth-Request-Email"
)

// platformCookie reports whether name is a cookie the platform's login owns
// and that therefore must never reach (or be set by) a device: anything with
// "oauth2" in its name (oauth2-proxy: _oauth2_proxy, _teknoir_oauth2_proxy,
// ..._csrf and the _0/_1 split variants), the platform's own "_teknoir"
// prefix, Keycloak's KEYCLOAK_* and AUTH_SESSION_ID cookies, and every name
// in extra (STRIP_COOKIES, compared case-insensitively). The match is on the
// name only and deliberately broad: an application cookie that happens to
// look like a platform cookie is lost, a platform session is never leaked.
func platformCookie(name string, extra []string) bool {
	n := strings.ToLower(strings.TrimSpace(name))
	switch {
	case n == "":
		return false
	case strings.Contains(n, "oauth2"),
		strings.HasPrefix(n, "_teknoir"),
		strings.HasPrefix(n, "keycloak_"),
		strings.HasPrefix(n, "auth_session_id"):
		return true
	}
	for _, e := range extra {
		if e = strings.ToLower(strings.TrimSpace(e)); e != "" && e == n {
			return true
		}
	}
	return false
}

// stripRequestHeaders removes everything that identifies the user to the
// platform before a request is handed to the device's web service: the device
// must never see the session cookies or tokens that are valid for the other
// teamspace services behind the same login.
func stripRequestHeaders(h http.Header, extra []string) {
	h.Del("Authorization")
	h.Del("Proxy-Authorization")
	h.Del("Verified-Jwt")
	h.Del("X-Forwarded-Access-Token")
	// oauth2-proxy identity headers in their other spellings.
	h.Del("X-Forwarded-User")
	h.Del("X-Forwarded-Email")
	h.Del("X-Forwarded-Preferred-Username")
	h.Del("X-Forwarded-Groups")
	h.Del(HeaderService)
	for k := range h {
		if strings.HasPrefix(http.CanonicalHeaderKey(k), "X-Auth-Request-") {
			delete(h, k)
		}
	}
	filterCookies(h, extra)
}

// filterCookies drops the oauth2 cookies from the Cookie header(s) and keeps
// the others byte for byte (an application's own cookies pass through).
func filterCookies(h http.Header, extra []string) {
	lines := h.Values("Cookie")
	if len(lines) == 0 {
		return
	}
	var kept []string
	for _, line := range lines {
		for _, part := range strings.Split(line, ";") {
			p := strings.TrimSpace(part)
			if p == "" {
				continue
			}
			name, _, _ := strings.Cut(p, "=")
			if platformCookie(name, extra) {
				continue
			}
			kept = append(kept, p)
		}
	}
	if len(kept) == 0 {
		h.Del("Cookie")
		return
	}
	h.Set("Cookie", strings.Join(kept, "; "))
}

// sanitizeSetCookies makes the cookies of a response host-only and keeps the
// device from touching the login cookies: a Set-Cookie with a platform
// login cookie name (see platformCookie) is dropped, and the Domain attribute is removed from every other one, so a
// cookie set by the device's app is never sent to sibling hosts.
func sanitizeSetCookies(h http.Header, extra []string) {
	lines := h.Values("Set-Cookie")
	if len(lines) == 0 {
		return
	}
	h.Del("Set-Cookie")
	for _, line := range lines {
		if c := stripCookieDomain(line, extra); c != "" {
			h.Add("Set-Cookie", c)
		}
	}
}

// stripCookieDomain returns line without its Domain attribute, or "" if the
// cookie must be dropped.
func stripCookieDomain(line string, extra []string) string {
	parts := strings.Split(line, ";")
	name, _, _ := strings.Cut(strings.TrimSpace(parts[0]), "=")
	if platformCookie(name, extra) {
		return ""
	}
	out := parts[:1]
	for _, attr := range parts[1:] {
		key, _, _ := strings.Cut(strings.TrimSpace(attr), "=")
		if strings.EqualFold(strings.TrimSpace(key), "domain") {
			continue
		}
		out = append(out, attr)
	}
	return strings.Join(out, ";")
}

// validEmail is a conservative copy of the hub's rule (the hub is the
// authority; this only keeps garbage from being sent to it): a lowercase plain
// address without quoting, spaces or control characters.
func validEmail(s string) bool {
	if s == "" || len(s) > 254 || s != strings.ToLower(s) {
		return false
	}
	if strings.ContainsAny(s, " \t\r\n\x00\"'<>(),;:\\[]") {
		return false
	}
	a, err := mail.ParseAddress(s)
	return err == nil && a.Address == s && a.Name == ""
}

// isUpgrade reports whether the request asks to switch protocols (WebSocket).
func isUpgrade(h http.Header) bool { return h.Get("Upgrade") != "" }

// unsafeMethod: everything but the read-only methods needs a matching Origin.
func unsafeMethod(m string) bool {
	switch m {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return false
	}
	return true
}

// originOK implements the CSRF rule: the Origin must be exactly this host over https.
func originOK(origin, host string) bool {
	return host != "" && origin != "" && strings.EqualFold(origin, "https://"+host)
}

// ParseFrameAncestorsList parses a comma-separated list of exact https://host[:port]
// origins (from --frame-ancestors / FRAME_ANCESTORS). An empty or whitespace-only
// string yields nil (allowing 'self' only); an empty item between commas is rejected.
func ParseFrameAncestorsList(raw string) ([]string, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	parts := strings.Split(raw, ",")
	origins := make([]string, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" {
			return nil, fmt.Errorf("frame-ancestors: empty origin entry")
		}
		origins = append(origins, p)
	}
	return ValidateFrameAncestors(origins)
}

// ValidateFrameAncestors checks that every entry is an exact https://host[:port]
// origin with no wildcards, userinfo, path, query, fragment or control characters,
// returning normalized lowercase deduplicated origins.
func ValidateFrameAncestors(origins []string) ([]string, error) {
	if len(origins) == 0 {
		return nil, nil
	}
	seen := make(map[string]struct{}, len(origins))
	out := make([]string, 0, len(origins))
	for _, raw := range origins {
		canon, err := validateHTTPSOrigin(raw)
		if err != nil {
			return nil, err
		}
		if _, dup := seen[canon]; dup {
			continue
		}
		seen[canon] = struct{}{}
		out = append(out, canon)
	}
	return out, nil
}

func validateHTTPSOrigin(raw string) (string, error) {
	if raw == "" {
		return "", fmt.Errorf("frame-ancestors: empty origin")
	}
	for i := 0; i < len(raw); i++ {
		b := raw[i]
		if b <= 0x20 || b >= 0x7f {
			return "", fmt.Errorf("frame-ancestors: invalid character in %q", raw)
		}
	}
	if strings.ContainsAny(raw, ";,'\"*\\") {
		return "", fmt.Errorf("frame-ancestors: disallowed character in %q", raw)
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", fmt.Errorf("frame-ancestors: invalid origin %q: %w", raw, err)
	}
	if u.Scheme != "https" || u.Opaque != "" || u.User != nil ||
		u.Path != "" || u.RawPath != "" || u.RawQuery != "" || u.ForceQuery ||
		u.Fragment != "" || u.RawFragment != "" || u.Host == "" {
		return "", fmt.Errorf("frame-ancestors: %q must be an exact https://host[:port] origin", raw)
	}
	if !strings.EqualFold(raw, "https://"+u.Host) {
		return "", fmt.Errorf("frame-ancestors: %q must be an exact https://host[:port] origin", raw)
	}
	if strings.HasSuffix(u.Host, ":") {
		return "", fmt.Errorf("frame-ancestors: empty port in %q", raw)
	}

	host := u.Hostname()
	port := u.Port()
	if host == "" {
		return "", fmt.Errorf("frame-ancestors: empty host in %q", raw)
	}
	if port != "" {
		if port[0] == '0' {
			return "", fmt.Errorf("frame-ancestors: invalid port in %q", raw)
		}
		for i := 0; i < len(port); i++ {
			if port[i] < '0' || port[i] > '9' {
				return "", fmt.Errorf("frame-ancestors: invalid port in %q", raw)
			}
		}
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 {
			return "", fmt.Errorf("frame-ancestors: port out of range in %q", raw)
		}
	}

	var hostPart string
	if strings.HasPrefix(u.Host, "[") {
		// CSP3 host-source expressions cannot represent IPv6 literals, so browsers ignore them.
		return "", fmt.Errorf("frame-ancestors: IPv6 literal not supported in %q", raw)
	} else if ip := net.ParseIP(host); ip != nil {
		if ip.To4() == nil || ip.String() != host {
			return "", fmt.Errorf("frame-ancestors: invalid IPv4 host in %q", raw)
		}
		hostPart = host
	} else {
		if !validOriginHostname(host) {
			return "", fmt.Errorf("frame-ancestors: invalid hostname in %q", raw)
		}
		hostPart = strings.ToLower(host)
	}

	if port != "" {
		return "https://" + hostPart + ":" + port, nil
	}
	return "https://" + hostPart, nil
}

func validOriginHostname(host string) bool {
	if len(host) == 0 || len(host) > 253 {
		return false
	}
	if host[0] == '.' || host[len(host)-1] == '.' {
		return false
	}
	labels := strings.Split(host, ".")
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 {
			return false
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-'
			if !ok {
				return false
			}
		}
	}
	// Reject an all-numeric or hex-numeric final label (WHATWG IPv4 parsing accepts forms like 1.2.3.0x4).
	last := labels[len(labels)-1]
	return !isNumericLabel(last)
}

func isNumericLabel(label string) bool {
	if len(label) == 0 {
		return true
	}
	if len(label) > 2 && label[0] == '0' && (label[1] == 'x' || label[1] == 'X') {
		for i := 2; i < len(label); i++ {
			c := label[i]
			if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
				return false
			}
		}
		return true
	}
	for i := 0; i < len(label); i++ {
		if label[i] < '0' || label[i] > '9' {
			return false
		}
	}
	return true
}

// buildFrameAncestorsPolicy builds the baseline CSP frame-ancestors directive from
// already-validated https origins.
func buildFrameAncestorsPolicy(origins []string) string {
	if len(origins) == 0 {
		return "frame-ancestors 'self'"
	}
	return "frame-ancestors 'self' " + strings.Join(origins, " ")
}

// frameAncestorsHeader chooses the additive CSP frame-ancestors policy for a
// proxied response without ever loosening an upstream X-Frame-Options header:
// modern browsers ignore X-Frame-Options when any CSP frame-ancestors is present,
// so DENY narrows to 'none' and SAMEORIGIN or any unknown value narrows to 'self'.
func frameAncestorsHeader(basePolicy string, xfoValues []string) string {
	if len(xfoValues) == 0 {
		return basePolicy
	}
	for _, line := range xfoValues {
		for _, part := range strings.Split(line, ",") {
			if strings.EqualFold(strings.TrimSpace(part), "DENY") {
				return "frame-ancestors 'none'"
			}
		}
	}
	return "frame-ancestors 'self'"
}
