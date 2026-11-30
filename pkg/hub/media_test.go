package hub

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	authnv1 "k8s.io/api/authentication/v1"
	"k8s.io/apimachinery/pkg/runtime"
	k8sfake "k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"

	"github.com/teknoir/wg-tunnel/pkg/api"
	"github.com/teknoir/wg-tunnel/pkg/turncred"
	"github.com/teknoir/wg-tunnel/pkg/wgkey"
)

const (
	mediaToken    = "media-sa-token-SECRET"
	botMediaToken = "media-sa-token-of-a-bot"
	mediaSA       = "wgm-4cad8e555f53ce9e6104"
	otherMedia    = "other-media-sa-token-SECRET"
	termToken     = "terminal-sa-token-SECRET"
	browserSecr   = "browser-turn-secret-SECRET"
)

var (
	// liveSvc is the device's NVR live relay, marked media.
	liveSvc = api.ServiceSpec{ID: api.ServiceNVRLiveID, Kind: api.ServiceKindInternal, Target: "nvr-live.default", Port: 8554, Protocol: api.ProtocolTCP, Media: true}
	// dbSvc is an internal tcp service that is NOT media.
	dbSvc = api.ServiceSpec{ID: "db", Kind: api.ServiceKindInternal, Target: "postgres.default", Port: 5432, Protocol: api.ProtocolTCP}
)

// mediaReq is the request wg-media-dialer sends.
func mediaReq(r *rig) api.ClientSessionRequest {
	req, _ := r.clientReq(0)
	req.Service, req.Direct = api.ServiceNVRLiveID, true
	req.Posture = api.Posture{Software: api.PostureSoftwareMedia, Version: "test"}
	return req
}

// newMediaRig is a fake-tunnel hub whose device (services-v1 and control-v1)
// is online with liveSvc and dbSvc, a media SA wgm-... and a web terminal SA.
func newMediaRig(t *testing.T, opts ...rigOpt) *rig {
	t.Helper()
	r := newRig(t, opts...)
	withServices(r, liveSvc, dbSvc)
	r.devCaps = capsFull
	r.deviceSessionOK()
	r.sa.addMedia(mediaToken, mediaSA, testNS, testDevice)
	r.sa.add(termToken, "wgt-4cad8e555f53ce9e6104", testNS, testDevice)
	return r
}

func mediaSessionOK(t *testing.T, r *rig) api.SessionResponse {
	t.Helper()
	st, body := r.clientSessionInternal(mediaToken, mediaReq(r))
	if st != http.StatusCreated {
		t.Fatalf("media session: %d %s", st, body)
	}
	var resp api.SessionResponse
	if err := json.Unmarshal(body, &resp); err != nil {
		t.Fatal(err)
	}
	return resp
}

func (a *fakeAuthz) execCalls() int { a.mu.Lock(); defer a.mu.Unlock(); return a.calls }
func (o *fakeOrg) docCalls() int    { o.mu.Lock(); defer o.mu.Unlock(); return o.calls }

func TestMediaSessionCreate(t *testing.T) {
	r := newMediaRig(t)
	execBefore, orgBefore := r.authz.execCalls(), r.org.docCalls()

	resp := mediaSessionOK(t, r)
	if resp.Service != api.ServiceNVRLiveID || resp.TURN != nil || resp.P2P != nil {
		t.Fatalf("response %+v", resp)
	}
	// An allowed media create runs no SubjectAccessReview and no org gate.
	if n := r.authz.execCalls() - execBefore; n != 0 {
		t.Errorf("%d CanExec calls", n)
	}
	if n := r.org.docCalls() - orgBefore; n != 0 {
		t.Errorf("%d orgEval calls", n)
	}
	s := r.h.sessionByAddr(mustAddr(t, resp.Address))
	if s == nil || s.authKind != authMedia || s.saName != mediaSA || s.subject != "" {
		t.Fatalf("session %+v", s)
	}
	if got := s.limitKey(); got != "sa-media:"+mediaSA {
		t.Errorf("limitKey %q", got)
	}
	r.h.mu.Lock()
	perNS, perAll := r.h.perNS[testNS], r.h.perSubjAll["sa-media:"+mediaSA]
	r.h.mu.Unlock()
	if perNS != 1 || perAll != 1 {
		t.Errorf("perNS %d perSubjAll %d", perNS, perAll)
	}
	info := s.info()
	if info.Kind != "media" || info.Subject != "media:"+mediaSA || info.Software != api.PostureSoftwareMedia {
		t.Errorf("console row %+v", info)
	}
	logs := r.logs.String()
	if !strings.Contains(logs, `"subject":"media:`+mediaSA+`"`) || !strings.Contains(logs, `"auth":"media"`) {
		t.Errorf("the create decision does not name the media SA:\n%s", logs)
	}
	if strings.Contains(logs, mediaToken) {
		t.Error("the media token reached the logs")
	}
	// The ordinary user path still runs both checks.
	execBefore, orgBefore = r.authz.execCalls(), r.org.docCalls()
	r.clientSessionOK()
	if r.authz.execCalls() == execBefore || r.org.docCalls() == orgBefore {
		t.Error("a user session skipped CanExec or the org gate")
	}
}

func mustAddr(t *testing.T, s string) netip.Addr {
	t.Helper()
	a, err := netip.ParseAddr(s)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func TestMediaSessionRefusals(t *testing.T) {
	r := newMediaRig(t)
	r.sa.add("wgm-delegate-aud", "wgm-lookalike", testNS, testDevice) // a wgm- SA with a delegation-audience token
	r.sa.addMedia("media-other-device", "wgm-other", testNS, "cam-2")
	offerKey := func() string {
		_, pub, err := wgkey.Generate()
		if err != nil {
			t.Fatal(err)
		}
		return pub.Base64()
	}()
	type tc struct {
		name    string
		token   string
		outside bool
		mut     func(*api.ClientSessionRequest)
		status  int
		reason  string
	}
	r.sa.addMedia(botMediaToken, "wgm-bot", testNS, api.BotDevicePrefix+"scout")
	for _, c := range []tc{
		{"outside listener", mediaToken, true, nil, http.StatusForbidden, api.ReasonForbidden},
		{"outside listener without direct", mediaToken, true, func(q *api.ClientSessionRequest) { q.Direct = false }, http.StatusForbidden, api.ReasonForbidden},
		{"not direct", mediaToken, false, func(q *api.ClientSessionRequest) { q.Direct = false }, http.StatusForbidden, api.ReasonForbidden},
		{"p2p", mediaToken, false, func(q *api.ClientSessionRequest) {
			q.P2P = &api.P2POffer{WGPublicKey: offerKey, Candidates: []string{"192.0.2.1:51820"}}
		}, http.StatusForbidden, api.ReasonForbidden},
		{"onBehalfOf", mediaToken, false, func(q *api.ClientSessionRequest) { q.OnBehalfOf = aliceEmail }, http.StatusForbidden, api.ReasonForbidden},
		{"ssh", mediaToken, false, func(q *api.ClientSessionRequest) { q.Service = api.ServiceSSHID }, http.StatusForbidden, api.ReasonForbidden},
		{"raw port", mediaToken, false, func(q *api.ClientSessionRequest) { q.Service, q.Port = "", 554 }, http.StatusForbidden, api.ReasonForbidden},
		{"raw port 22", mediaToken, false, func(q *api.ClientSessionRequest) { q.Service, q.Port = "", 22 }, http.StatusForbidden, api.ReasonForbidden},
		{"empty service", mediaToken, false, func(q *api.ClientSessionRequest) { q.Service = "" }, http.StatusForbidden, api.ReasonForbidden},
		{"service with a port", mediaToken, false, func(q *api.ClientSessionRequest) { q.Port = 8554 }, http.StatusForbidden, api.ReasonForbidden},
		{"not a media service", mediaToken, false, func(q *api.ClientSessionRequest) { q.Service = dbSvc.ID }, http.StatusForbidden, api.ReasonForbidden},
		{"unknown service", mediaToken, false, func(q *api.ClientSessionRequest) { q.Service = "nope" }, http.StatusNotFound, api.ReasonServiceUnknown},
		// The token is bound to tb-scout, so only the tb- name check can refuse it.
		{"bot device by name", botMediaToken, false, func(q *api.ClientSessionRequest) { q.Device = api.BotDevicePrefix + "scout" }, http.StatusForbidden, api.ReasonForbidden},
		{"another device's media SA", "media-other-device", false, nil, http.StatusForbidden, api.ReasonForbidden},
		// A web terminal or gateway token (delegation audience) with media posture.
		{"wgt- token with media posture", termToken, false, nil, http.StatusUnauthorized, api.ReasonUnauthenticated},
		{"wgm- name with the delegation audience", "wgm-delegate-aud", false, nil, http.StatusUnauthorized, api.ReasonUnauthenticated},
		{"keycloak token with media posture", aliceToken, false, nil, http.StatusUnauthorized, api.ReasonUnauthenticated},
		// A media token with another posture.
		{"media token as gateway", mediaToken, false, func(q *api.ClientSessionRequest) { q.Posture.Software = softwareGateway }, http.StatusUnauthorized, api.ReasonUnauthenticated},
		{"media token as web terminal", mediaToken, false, func(q *api.ClientSessionRequest) {
			q.Posture.Software, q.OnBehalfOf = "web-terminal", aliceEmail
		}, http.StatusUnauthorized, api.ReasonUnauthenticated},
		{"media token as tnctl", mediaToken, false, func(q *api.ClientSessionRequest) { q.Posture.Software, q.Direct = "tnctl", false }, http.StatusUnauthorized, api.ReasonUnauthenticated},
		{"wgm- name as gateway", "wgm-delegate-aud", false, func(q *api.ClientSessionRequest) { q.Posture.Software = softwareGateway }, http.StatusForbidden, api.ReasonForbidden},
	} {
		t.Run(c.name, func(t *testing.T) {
			req := mediaReq(r)
			if c.mut != nil {
				c.mut(&req)
			}
			var st int
			var body []byte
			if c.outside {
				st, body = r.post(api.ClientSessionPath, c.token, req)
			} else {
				st, body = r.clientSessionInternal(c.token, req)
			}
			wantReason(t, st, body, c.status, c.reason)
		})
	}
	if _, c := r.h.sessionCounts(); c != 0 {
		t.Fatalf("%d client sessions after refusals", c)
	}

	// A flags entry that names a bot refuses media even without the tb- name.
	e, _ := r.flags.Flags(testNS, testDevice)
	e.BotKnown, e.Bot = true, "scout"
	r.flags.SetEntry(e)
	st, body := r.clientSessionInternal(mediaToken, mediaReq(r))
	wantReason(t, st, body, http.StatusForbidden, api.ReasonForbidden)

	// Without a valid token the bot flag is not revealed: 401, not 403.
	st, body = r.clientSessionInternal("not-a-token", mediaReq(r))
	wantReason(t, st, body, http.StatusUnauthorized, api.ReasonUnauthenticated)
	st, body = r.clientSessionInternal("not-a-token", func() api.ClientSessionRequest {
		q := mediaReq(r)
		q.Device = api.BotDevicePrefix + "scout"
		return q
	}())
	wantReason(t, st, body, http.StatusUnauthorized, api.ReasonUnauthenticated)
}

func TestMediaSessionWithoutMediaVerifierIsRefused(t *testing.T) {
	r := newMediaRig(t)
	r.h.deps.SA = noMediaSA{r.sa}
	st, body := r.clientSessionInternal(mediaToken, mediaReq(r))
	wantReason(t, st, body, http.StatusForbidden, api.ReasonForbidden)
}

// noMediaSA hides the fake's VerifyMedia.
type noMediaSA struct{ f *fakeSA }

func (n noMediaSA) Verify(ctx context.Context, token, ns, device, onBehalfOf string) (SAIdentity, error) {
	return n.f.Verify(ctx, token, ns, device, onBehalfOf)
}

func TestMediaSessionIgnoresTheOrgGate(t *testing.T) {
	r := newMediaRig(t)
	resp := mediaSessionOK(t, r)
	user := r.clientSessionOK()
	// The org document becomes unavailable: orgEnforce ends the user session,
	// never the media session (orgEval("") would deny it).
	r.org.mu.Lock()
	r.org.missing[testNS] = true
	r.org.mu.Unlock()
	before := r.org.docCalls()
	r.h.orgEnforce(devKey{testNS, ""})
	if r.org.docCalls()-before != 1 {
		t.Errorf("orgEnforce evaluated %d sessions, want only the user's", r.org.docCalls()-before)
	}
	if r.h.sessionByAddr(mustAddr(t, user.Address)) != nil {
		t.Error("the user session survived a missing org document")
	}
	if r.h.sessionByAddr(mustAddr(t, resp.Address)) == nil {
		t.Fatal("the media session was ended by the org gate")
	}
	// A new media session is admitted as well.
	if st, body := r.clientSessionInternal(otherMediaToken(r), mediaReq(r)); st != http.StatusCreated {
		t.Fatalf("second media session with a missing org doc: %d %s", st, body)
	}
}

// otherMediaToken registers a second media SA of the rig device.
func otherMediaToken(r *rig) string {
	r.sa.addMedia(otherMedia, "wgm-second", testNS, testDevice)
	return otherMedia
}

func TestMediaRenewal(t *testing.T) {
	r := newMediaRig(t)
	renew := func(resp api.SessionResponse, tok string) (int, []byte) {
		r.renewLimitReset(resp.SessionID)
		return r.tunnelPost(api.RenewPath, resp.Address, tok, api.RenewRequest{})
	}
	resp := mediaSessionOK(t, r)
	calls := r.sa.mediaCalls
	execBefore, orgBefore := r.authz.execCalls(), r.org.docCalls()
	if st, body := renew(resp, mediaToken); st != http.StatusOK {
		t.Fatalf("renew: %d %s", st, body)
	}
	if r.sa.mediaCalls == calls {
		t.Error("renewal did not use VerifyMedia")
	}
	if r.authz.execCalls() != execBefore || r.org.docCalls() != orgBefore {
		t.Error("a media renewal ran a SubjectAccessReview or the org gate")
	}
	ended := func(resp api.SessionResponse) {
		t.Helper()
		waitFor(t, "media session to end", func() bool { return r.h.sessionByAddr(mustAddr(t, resp.Address)) == nil })
	}

	// A token of another media SA of the same device does not renew it.
	st, body := renew(resp, otherMediaToken(r))
	wantReason(t, st, body, http.StatusUnauthorized, api.ReasonUnauthenticated)
	ended(resp)

	// A delegation (web terminal) token of the same device never renews it.
	resp = mediaSessionOK(t, r)
	st, body = renew(resp, termToken)
	wantReason(t, st, body, http.StatusUnauthorized, api.ReasonUnauthenticated)
	ended(resp)

	// The SA is deleted: denied, and the session ends.
	resp = mediaSessionOK(t, r)
	r.sa.remove(mediaSA)
	st, body = renew(resp, mediaToken)
	wantReason(t, st, body, http.StatusUnauthorized, api.ReasonUnauthenticated)
	ended(resp)
}

// TestMediaRenewalRechecks: a renewal refuses a media session whose service
// lost media:true or whose device became a TeknoirBot, even when the enforcer
// was never notified (the changes are made without notifying subscribers).
func TestMediaRenewalRechecks(t *testing.T) {
	renew := func(r *rig, resp api.SessionResponse) (int, []byte) {
		r.renewLimitReset(resp.SessionID)
		return r.tunnelPost(api.RenewPath, resp.Address, mediaToken, api.RenewRequest{})
	}
	ended := func(t *testing.T, r *rig, resp api.SessionResponse) {
		t.Helper()
		waitFor(t, "media session to end", func() bool { return r.h.sessionByAddr(mustAddr(t, resp.Address)) == nil })
	}

	t.Run("media flag cleared", func(t *testing.T) {
		r := newMediaRig(t)
		resp := mediaSessionOK(t, r)
		plain := liveSvc
		plain.Media = false
		p := r.policy
		p.Services = []api.ServiceSpec{plain, dbSvc}
		r.pol.mu.Lock()
		r.pol.m[devKey{p.Namespace, p.Device}] = p
		r.pol.mu.Unlock()
		if r.h.sessionByAddr(mustAddr(t, resp.Address)) == nil {
			t.Fatal("the session ended without a notify")
		}
		st, body := renew(r, resp)
		wantReason(t, st, body, http.StatusForbidden, api.ReasonForbidden)
		if !strings.Contains(string(body), "not a media service") {
			t.Errorf("body %s", body)
		}
		ended(t, r, resp)
	})

	t.Run("device became a bot", func(t *testing.T) {
		r := newMediaRig(t)
		resp := mediaSessionOK(t, r)
		e, _ := r.flags.Flags(testNS, testDevice)
		e.BotKnown, e.Bot = true, "scout"
		r.flags.mu.Lock()
		r.flags.m[devKey{testNS, testDevice}] = e
		r.flags.mu.Unlock()
		st, body := renew(r, resp)
		wantReason(t, st, body, http.StatusForbidden, api.ReasonForbidden)
		ended(t, r, resp)
	})
}

func TestMediaEnforce(t *testing.T) {
	t.Run("media flag cleared", func(t *testing.T) {
		r := newMediaRig(t)
		resp := mediaSessionOK(t, r)
		user := r.clientSessionOK()
		plain := liveSvc
		plain.Media = false
		withServices(r, plain, dbSvc)
		waitFor(t, "media session to end", func() bool { return r.h.sessionByAddr(mustAddr(t, resp.Address)) == nil })
		if r.h.sessionByAddr(mustAddr(t, user.Address)) == nil {
			t.Error("the user's ssh session ended with the media flag")
		}
		st, body := r.clientSessionInternal(mediaToken, mediaReq(r))
		wantReason(t, st, body, http.StatusForbidden, api.ReasonForbidden)
		// Set again: a new media session is admitted.
		withServices(r, liveSvc, dbSvc)
		mediaSessionOK(t, r)
	})
	t.Run("device disabled", func(t *testing.T) {
		r := newMediaRig(t)
		resp := mediaSessionOK(t, r)
		r.flags.Set(testNS, testDevice, map[string]string{api.AnnotationWireGuard: "disabled"})
		waitFor(t, "media session to end", func() bool { return r.h.sessionByAddr(mustAddr(t, resp.Address)) == nil })
	})
	t.Run("device offline", func(t *testing.T) {
		r := newMediaRig(t)
		resp := mediaSessionOK(t, r)
		dev := r.h.deviceSession(testNS, testDevice)
		r.h.endSession(dev, "test")
		// As for every client session, the device session's end closes the
		// spliced streams (TestMediaSplice) and new sessions are refused; the
		// session itself stays until the dialer's idle close or its max age.
		_ = resp
		st, body := r.clientSessionInternal(otherMediaToken(r), mediaReq(r))
		wantReason(t, st, body, http.StatusConflict, api.ReasonDeviceOffline)
	})
}

// ---- splice (real WireGuard) ----

func TestMediaSplice(t *testing.T) {
	agent := &svcAgent{}
	w := newSvcRig(t, capsFull, []api.ServiceSpec{liveSvc}, agent)
	w.sa.addMedia(mediaToken, mediaSA, testNS, testDevice)
	execBefore := w.authz.execCalls()
	cli, resp := w.serviceClient(mediaToken, api.ServiceNVRLiveID, func(q *api.ClientSessionRequest) {
		q.Direct = true
		q.Posture = api.Posture{Software: api.PostureSoftwareMedia, Version: "test"}
	})
	if resp.Service != api.ServiceNVRLiveID {
		t.Fatalf("service %q", resp.Service)
	}
	// A raw dial: no preamble from the dialer, bytes flow at once.
	var conns []net.Conn
	for i := range w.h.cfg.MaxConnsPerSession {
		c, err := dialSplice(cli)
		if err != nil {
			t.Fatal(err)
		}
		conns = append(conns, c)
		echo(t, c, "rtsp "+string(rune('a'+i)))
	}
	got := agent.connects()
	if len(got) != w.h.cfg.MaxConnsPerSession {
		t.Fatalf("agent saw %d connects", len(got))
	}
	for _, req := range got {
		if req != (api.ConnectRequest{Service: api.ServiceNVRLiveID, As: "media:" + mediaSA}) {
			t.Fatalf("agent saw %+v", req)
		}
	}
	if n := w.authz.execCalls() - execBefore; n != 0 {
		t.Errorf("%d CanExec calls for a media session", n)
	}
	// The 17th connection is refused.
	c, err := dialSplice(cli)
	if err != nil {
		t.Fatal(err)
	}
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	_, _ = c.Write([]byte("x"))
	if _, err := c.Read(make([]byte, 1)); err == nil {
		t.Fatal("the 17th connection was spliced")
	}
	_ = c.Close()
	waitFor(t, "session_limit decision", func() bool {
		return strings.Contains(w.logs.String(), `"reason":"session_limit"`)
	})
	for _, c := range conns {
		_ = c.Close()
	}
	waitFor(t, "connections to drain", func() bool {
		s := w.h.sessionByAddr(cli.addr)
		return s != nil && s.connCount() == 0
	})

	// The media flag is cleared: the open stream ends within one enforce cycle.
	c, err = dialSplice(cli)
	if err != nil {
		t.Fatal(err)
	}
	echo(t, c, "live")
	end := make(chan error, 1)
	go func() { _, err := c.Read(make([]byte, 1)); end <- err }()
	plain := liveSvc
	plain.Media = false
	p := w.policy
	p.Services = []api.ServiceSpec{plain}
	w.setPolicy(p)
	select {
	case err := <-end:
		if err == nil {
			t.Fatal("data after the media flag was cleared")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("stream still open 2s after the media flag was cleared")
	}
	waitFor(t, "media session to end", func() bool { return w.h.sessionByAddr(cli.addr) == nil })
	if !strings.Contains(w.logs.String(), `"subject":"media:`+mediaSA+`"`) {
		t.Error("splice decisions do not name the media SA")
	}
}

// ---- K8sSADelegation ----

// audienceReactor answers TokenReviews like the API server: a token is
// authenticated only for the audiences it was issued for, and the review
// reports the intersection with the requested audiences.
func audienceReactor(cs *k8sfake.Clientset, tokens map[string]struct {
	user string
	aud  []string
}, requested *[]string) {
	cs.PrependReactor("create", "tokenreviews", func(a k8stesting.Action) (bool, runtime.Object, error) {
		tr := a.(k8stesting.CreateAction).GetObject().(*authnv1.TokenReview).DeepCopy()
		*requested = append(*requested, tr.Spec.Audiences...)
		tok, ok := tokens[tr.Spec.Token]
		if !ok {
			return true, tr, nil
		}
		var both []string
		for _, a := range tr.Spec.Audiences {
			if slices.Contains(tok.aud, a) {
				both = append(both, a)
			}
		}
		if len(both) == 0 {
			return true, tr, nil
		}
		tr.Status = authnv1.TokenReviewStatus{Authenticated: true, Audiences: both, User: authnv1.UserInfo{Username: tok.user}}
		return true, tr, nil
	})
}

func TestK8sVerifyMedia(t *testing.T) {
	bound := map[string]string{api.SAAnnotationNamespace: "acme", api.SAAnnotationDevice: "cam-1"}
	cs := k8sfake.NewSimpleClientset(
		saFixture(mediaSA, bound),
		saFixture("wgt-cam-1", bound),
		saFixture("wgm-cam-2", map[string]string{api.SAAnnotationNamespace: "acme", api.SAAnnotationDevice: "cam-2"}),
		saUnmanaged("wgm-unmanaged", bound),
	)
	sa := func(name string) string { return "system:serviceaccount:" + api.HubNamespace + ":" + name }
	media, ztna := []string{api.MediaTokenAudience}, []string{api.SATokenAudience}
	var requested []string
	audienceReactor(cs, map[string]struct {
		user string
		aud  []string
	}{
		"media":           {sa(mediaSA), media},
		"media-as-ztna":   {sa(mediaSA), ztna},
		"wgt-media":       {sa("wgt-cam-1"), media},
		"wgt":             {sa("wgt-cam-1"), ztna},
		"cam-2":           {sa("wgm-cam-2"), media},
		"unmanaged":       {sa("wgm-unmanaged"), media},
		"other-namespace": {"system:serviceaccount:teknoir-media:" + mediaSA, media},
		"both":            {sa(mediaSA), []string{api.MediaTokenAudience, api.SATokenAudience}},
		"api-server":      {sa(mediaSA), []string{"https://kubernetes.default.svc"}},
	}, &requested)
	d := NewK8sSADelegation(cs, api.HubNamespace)
	ctx := context.Background()

	if id, err := d.VerifyMedia(ctx, "media", "acme", "cam-1"); err != nil || id.Name != mediaSA {
		t.Fatalf("VerifyMedia: %+v %v", id, err)
	}
	if !slices.Equal(requested, []string{api.MediaTokenAudience}) {
		t.Errorf("TokenReview audiences %v", requested)
	}
	for name, tc := range map[string]struct {
		tok, ns, dev string
		want         error
	}{
		"ztna audience":      {"media-as-ztna", "acme", "cam-1", ErrUnauthenticated},
		"api-server token":   {"api-server", "acme", "cam-1", ErrUnauthenticated},
		"wgt- name":          {"wgt-media", "acme", "cam-1", ErrForbidden},
		"wrong device":       {"media", "acme", "cam-2", ErrForbidden},
		"wrong namespace":    {"media", "other", "cam-1", ErrForbidden},
		"another SA's token": {"cam-2", "acme", "cam-1", ErrForbidden},
		"unmanaged":          {"unmanaged", "acme", "cam-1", ErrForbidden},
		"other namespace SA": {"other-namespace", "acme", "cam-1", ErrForbidden},
		"empty token":        {"", "acme", "cam-1", ErrUnauthenticated},
		"oversized token":    {strings.Repeat("x", maxBearerTokenSize+1), "acme", "cam-1", ErrUnauthenticated},
	} {
		if _, err := d.VerifyMedia(ctx, tc.tok, tc.ns, tc.dev); !errors.Is(err, tc.want) {
			t.Errorf("VerifyMedia %s: %v, want %v", name, err, tc.want)
		}
	}

	// Delegation refuses the media audience and every wgm- name.
	if id, err := d.VerifyDelegate(ctx, "wgt", "acme", "cam-1"); err != nil || id.Name != "wgt-cam-1" {
		t.Fatalf("VerifyDelegate: %+v %v", id, err)
	}
	for name, tc := range map[string]struct {
		tok  string
		want error
	}{
		"media audience":         {"media", ErrUnauthenticated},
		"wgm- name, ztna aud":    {"media-as-ztna", ErrForbidden},
		"wgm- name, both audits": {"both", ErrForbidden},
	} {
		if _, err := d.VerifyDelegate(ctx, tc.tok, "acme", "cam-1"); !errors.Is(err, tc.want) {
			t.Errorf("VerifyDelegate %s: %v, want %v", name, err, tc.want)
		}
		if _, err := d.Verify(ctx, tc.tok, "acme", "cam-1", aliceEmail); !errors.Is(err, tc.want) {
			t.Errorf("Verify %s: %v, want %v", name, err, tc.want)
		}
	}
	// A token for both audiences is still a media SA's: VerifyMedia accepts it.
	if _, err := d.VerifyMedia(ctx, "both", "acme", "cam-1"); err != nil {
		t.Errorf("VerifyMedia both: %v", err)
	}
}

// ---- browser TURN (status listener) ----

type browserTURNRig struct {
	*rig
	srv  *httptest.Server
	auth *fakeStatusAuth
}

func newBrowserTURNRig(t *testing.T) *browserTURNRig {
	t.Helper()
	r := newRig(t)
	auth := &fakeStatusAuth{users: map[string]string{backstageToken: backstageSA, otherSAToken: "system:serviceaccount:teknoir-demo:default-editor"}}
	r.h.deps.Status, r.h.cfg.BackstageSA = auth, backstageSA
	srv := httptest.NewServer(r.h.StatusHandler())
	t.Cleanup(srv.Close)
	r.addSecret(browserSecr)
	return &browserTURNRig{rig: r, srv: srv, auth: auth}
}

func (b *browserTURNRig) turn(token, requester string, body any) (int, []byte) {
	b.t.Helper()
	var rd io.Reader
	switch v := body.(type) {
	case string:
		rd = strings.NewReader(v)
	default:
		raw, _ := json.Marshal(v)
		rd = strings.NewReader(string(raw))
	}
	req, err := http.NewRequest(http.MethodPost, b.srv.URL+api.BrowserTURNPath, rd)
	if err != nil {
		b.t.Fatal(err)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
		b.addSecret(token)
	}
	if requester != "" {
		req.Header.Set(api.StatusRequesterHeader, requester)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		b.t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	out, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, out
}

func TestBrowserTURN(t *testing.T) {
	b := newBrowserTURNRig(t)
	ok := api.BrowserTURNRequest{Namespace: "teknoir-demo"}

	st, body := b.turn("", "", ok)
	wantReason(t, st, body, http.StatusUnauthorized, api.ReasonUnauthenticated)
	st, body = b.turn(otherSAToken, "", ok)
	wantReason(t, st, body, http.StatusForbidden, api.ReasonForbidden)
	// Not configured: 503, and only after authentication.
	st, body = b.turn(backstageToken, aliceEmail, ok)
	wantReason(t, st, body, http.StatusServiceUnavailable, api.ReasonTURNUnavailable)

	urls := []string{"turn:turn.example.com:3479?transport=udp"}
	b.h.deps.BrowserTURN = NewTURNMinter(func() (string, error) { return browserSecr, nil }, urls, time.Hour, b.clock.Now)
	for _, bad := range []any{
		api.BrowserTURNRequest{}, api.BrowserTURNRequest{Namespace: "Teknoir"}, api.BrowserTURNRequest{Namespace: "a/b"},
		api.BrowserTURNRequest{Namespace: "a:b"}, api.BrowserTURNRequest{Namespace: strings.Repeat("a", 64)},
		api.BrowserTURNRequest{Namespace: "-a"}, "not json", "",
	} {
		st, body = b.turn(backstageToken, aliceEmail, bad)
		wantReason(t, st, body, http.StatusBadRequest, api.ReasonBadRequest)
	}
	st, body = b.turn(backstageToken, aliceEmail, strings.Repeat(" ", maxBrowserTURNBody+1))
	wantReason(t, st, body, http.StatusBadRequest, api.ReasonBadRequest)

	st, body = b.turn(backstageToken, aliceEmail, ok)
	if st != http.StatusOK {
		t.Fatalf("%d %s", st, body)
	}
	var cred api.TURNCredentials
	if err := json.Unmarshal(body, &cred); err != nil {
		t.Fatal(err)
	}
	b.addSecret(cred.Password)
	if !regexp.MustCompile(`^[0-9]+:browser/teknoir-demo/[0-9a-f]{16}$`).MatchString(cred.Username) {
		t.Fatalf("username %q", cred.Username)
	}
	if want := b.clock.Now().Add(time.Hour).Unix(); cred.ExpiresAt.Unix() != want {
		t.Errorf("expiresAt %v, want %d", cred.ExpiresAt, want)
	}
	if !slices.Equal(cred.URLs, urls) {
		t.Errorf("urls %v", cred.URLs)
	}
	// The browser secret signs it, never the device secret.
	if cred.Password != turncred.Password(browserSecr, cred.Username) {
		t.Error("password is not the HMAC with the browser secret")
	}
	if cred.Password == turncred.Password(turnSecret, cred.Username) {
		t.Error("password is the HMAC with the device secret")
	}
	// Every credential gets its own random id.
	_, body2 := b.turn(backstageToken, aliceEmail, ok)
	var cred2 api.TURNCredentials
	_ = json.Unmarshal(body2, &cred2)
	b.addSecret(cred2.Password)
	if cred2.Username == cred.Username {
		t.Error("two credentials share a user")
	}
	logs := b.logs.String()
	if !strings.Contains(logs, `"op":"turn_browser"`) || !strings.Contains(logs, `"requester":"`+aliceEmail+`"`) ||
		!strings.Contains(logs, `"via":"`+backstageSA+`"`) || !strings.Contains(logs, cred.Username) {
		t.Errorf("audit line missing:\n%s", logs)
	}
	for _, s := range []string{cred.Password, cred2.Password, browserSecr, backstageToken} {
		if strings.Contains(logs, s) {
			t.Errorf("a secret reached the logs: %.6q…", s)
		}
	}

	// An unreadable secret: 503.
	b.h.deps.BrowserTURN = NewTURNMinter(func() (string, error) { return "", errors.New("no secret") }, urls, time.Hour, b.clock.Now)
	st, body = b.turn(backstageToken, aliceEmail, ok)
	wantReason(t, st, body, http.StatusServiceUnavailable, api.ReasonTURNUnavailable)

	// A standby refuses before anything else.
	b.h.leading.Store(false)
	st, _ = b.turn(backstageToken, aliceEmail, ok)
	if st != http.StatusServiceUnavailable {
		t.Errorf("standby: %d", st)
	}
	b.h.leading.Store(true)
	// GET is not routed.
	req, _ := http.NewRequest(http.MethodGet, b.srv.URL+api.BrowserTURNPath, nil)
	req.Header.Set("Authorization", "Bearer "+backstageToken)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("GET: %d", resp.StatusCode)
	}
}

// ---- metrics ----

func TestMediaMetricsCarryTheAuthLabel(t *testing.T) {
	r := newMediaRig(t)
	mediaSessionOK(t, r)
	st, body := r.clientSessionInternal(mediaToken, func() api.ClientSessionRequest {
		q := mediaReq(r)
		q.Service = dbSvc.ID
		return q
	}())
	wantReason(t, st, body, http.StatusForbidden, api.ReasonForbidden)
	rec := httptest.NewRecorder()
	r.h.MetricsHandler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	out := rec.Body.String()
	for _, want := range []string{
		`wghub_client_sessions_active{auth="media"} 1`,
		`wghub_client_denials_total{auth="media",op="session",reason="forbidden"} 1`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("metrics lack %s", want)
		}
	}
}

// TestMediaSpliceRefusesABot: a new connection of a media session is refused
// once its device is a TeknoirBot, even before any enforcer runs (the flags
// change without notifying subscribers).
func TestMediaSpliceRefusesABot(t *testing.T) {
	agent := &svcAgent{}
	w := newSvcRig(t, capsFull, []api.ServiceSpec{liveSvc}, agent)
	w.sa.addMedia(mediaToken, mediaSA, testNS, testDevice)
	cli, _ := w.serviceClient(mediaToken, api.ServiceNVRLiveID, func(q *api.ClientSessionRequest) {
		q.Direct = true
		q.Posture = api.Posture{Software: api.PostureSoftwareMedia, Version: "test"}
	})
	c, err := dialSplice(cli)
	if err != nil {
		t.Fatal(err)
	}
	echo(t, c, "before")
	_ = c.Close()

	e, _ := w.flags.Flags(testNS, testDevice)
	e.BotKnown, e.Bot = true, "scout"
	w.flags.mu.Lock()
	w.flags.m[devKey{testNS, testDevice}] = e
	w.flags.mu.Unlock()

	c, err = dialSplice(cli)
	if err != nil {
		t.Fatal(err)
	}
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	_, _ = c.Write([]byte("x"))
	if _, err := c.Read(make([]byte, 1)); err == nil {
		t.Fatal("a connection to a TeknoirBot was spliced")
	}
	_ = c.Close()
	if n := len(agent.connects()); n != 1 {
		t.Fatalf("agent saw %d connects, want 1", n)
	}
}
