package hub

import (
	"bytes"
	"context"
	"encoding/json"

	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/teknoir/wg-tunnel/pkg/api"
	"github.com/teknoir/wg-tunnel/pkg/wgkey"
)

// Bot client sessions: the Backstage backend mints a single-use ticket on the
// status listener, the bot redeems it on the outside API as its creator, and
// its sessions end when the bot's access does.

const (
	testBot      = "scout"
	testBotDev   = "tb-scout"
	testBotDev2  = "tb-owl"
	testBotName2 = "owl"
	testCam2     = "cam-2"
)

// botRig is a rig with bot client sessions on, a live target device, the
// TeknoirBot's own flags and policy, and the status listener.
type botRig struct {
	*rig
	srv  *httptest.Server
	auth *fakeStatusAuth
}

func newBotRig(t *testing.T, on bool) *botRig {
	t.Helper()
	r := newRig(t, func(c *Config) { c.BotClients = on })
	r.deviceSessionOK()
	r.setBot(testBot, aliceEmail, api.BotAccessCreator)
	r.setBot(testBotName2, aliceEmail, api.BotAccessCreator)
	r.addIdleDevice(testCam2)
	auth := &fakeStatusAuth{users: map[string]string{backstageToken: backstageSA}}
	r.h.deps.Status, r.h.cfg.BackstageSA = auth, backstageSA
	srv := httptest.NewServer(r.h.StatusHandler())
	t.Cleanup(srv.Close)
	// No bot ticket, minted in a test or not, may ever reach the logs.
	t.Cleanup(func() {
		logs := r.logs.String()
		if i := strings.Index(logs, api.BotTicketPrefix); i >= 0 {
			lo := max(0, i-120)
			hi := min(len(logs), i+160)
			t.Errorf("a bot ticket reached the logs: %q", logs[lo:hi])
		}
	})
	return &botRig{rig: r, srv: srv, auth: auth}
}

// setBot writes the flags and the policy of a bot's own device.
func (r *rig) setBot(bot, creator, access string) {
	device := api.BotDevicePrefix + bot
	r.pol.Set(api.PolicyEntry{Device: device, Namespace: testNS, State: api.StateActive, AllowedPorts: []int{22}})
	e := api.FlagsEntry{Device: device, Namespace: testNS, Exists: true, WireGuard: true,
		BotKnown: true, Bot: bot, BotCreator: creator, BotAccess: access}
	r.flags.SetEntry(e)
}

// botFlagsEntry is the current flags entry of the bot's own device.
func (r *rig) botFlagsEntry(bot string) api.FlagsEntry {
	e, _ := r.flags.Flags(testNS, api.BotDevicePrefix+bot)
	return e
}

// addIdleDevice adds an active device in the test namespace (no agent).
func (r *rig) addIdleDevice(device string) {
	r.pol.Set(api.PolicyEntry{Device: device, Namespace: testNS, State: api.StateActive, AllowedPorts: []int{22},
		EnrollmentGeneration: 1, EnrollmentEpoch: "epoch-idle"})
	r.flags.Set(testNS, device, map[string]string{api.AnnotationWireGuard: "enabled"})
}

// botPost calls the status listener with the Backstage token.
func (b *botRig) botPost(path, requester string, body any) (int, []byte) {
	b.t.Helper()
	var rd io.Reader = http.NoBody
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			b.t.Fatal(err)
		}
		rd = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(http.MethodPost, b.srv.URL+path, rd)
	if err != nil {
		b.t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+backstageToken)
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

func newWGKey(t *testing.T) wgkey.PublicKey {
	t.Helper()
	_, pub, err := wgkey.Generate()
	if err != nil {
		t.Fatal(err)
	}
	return pub
}

// mint asks for a ticket the way Backstage does.
func (b *botRig) mint(bot, device, service string, port int, key wgkey.PublicKey, requester string) (int, []byte) {
	b.t.Helper()
	return b.botPost(api.BotTicketPath, requester, api.BotTicketRequest{
		Namespace: testNS, Bot: bot, Device: device, Service: service, Port: port, WGPublicKey: key.Base64(),
	})
}

// ticket mints a ticket that must succeed and returns it.
func (b *botRig) ticket(bot, device string, key wgkey.PublicKey) (string, time.Time) {
	b.t.Helper()
	st, body := b.mint(bot, device, api.ServiceSSHID, 0, key, aliceEmail)
	if st != http.StatusOK {
		b.t.Fatalf("mint: %d %s", st, body)
	}
	var resp api.BotTicketResponse
	if err := json.Unmarshal(body, &resp); err != nil {
		b.t.Fatal(err)
	}
	b.addSecret(resp.Ticket)
	return resp.Ticket, resp.ExpiresAt
}

// botReq is the session request wgclient sends in bot mode.
func botReq(key wgkey.PublicKey, device string) api.ClientSessionRequest {
	return api.ClientSessionRequest{
		Namespace: testNS, Device: device, Port: 0, Service: api.ServiceSSHID, WGPublicKey: key.Base64(),
		Posture: api.Posture{Software: "tnctl", Version: "test"},
	}
}

// botSession creates a bot session that must succeed.
func (b *botRig) botSession(bot string, device string) (api.SessionResponse, wgkey.PublicKey) {
	b.t.Helper()
	key := newWGKey(b.t)
	tok, _ := b.ticket(bot, device, key)
	st, body := b.post(api.ClientSessionPath, tok, botReq(key, device))
	if st != http.StatusCreated {
		b.t.Fatalf("bot session: %d %s", st, body)
	}
	var resp api.SessionResponse
	if err := json.Unmarshal(body, &resp); err != nil {
		b.t.Fatal(err)
	}
	return resp, key
}

func (b *botRig) session(resp api.SessionResponse) *session {
	b.t.Helper()
	s := b.h.sessionByAddr(mustAddr(b.t, resp.Address))
	if s == nil {
		b.t.Fatal("no session for the response address")
	}
	return s
}

func TestBotTicketMintRefusals(t *testing.T) {
	key := newWGKey(t)
	pub := key.Base64()

	t.Run("BOT_CLIENTS off", func(t *testing.T) {
		b := newBotRig(t, false)
		st, body := b.mint(testBot, testDevice, api.ServiceSSHID, 0, key, aliceEmail)
		wantReason(t, st, body, http.StatusNotFound, api.ReasonBotClientsOff)
	})
	t.Run("standby", func(t *testing.T) {
		b := newBotRig(t, true)
		b.h.SetLeading(false)
		defer b.h.SetLeading(true)
		st, body := b.mint(testBot, testDevice, api.ServiceSSHID, 0, key, aliceEmail)
		wantReason(t, st, body, http.StatusServiceUnavailable, api.ReasonInternal)
	})
	t.Run("bad shapes", func(t *testing.T) {
		b := newBotRig(t, true)
		cases := map[string]api.BotTicketRequest{
			"namespace":        {Namespace: "Acme", Bot: testBot, Device: testDevice, Service: "ssh", WGPublicKey: pub},
			"bot":              {Namespace: testNS, Bot: "Scout", Device: testDevice, Service: "ssh", WGPublicKey: pub},
			"tb- bot label":    {Namespace: testNS, Bot: strings.Repeat("a", 62), Device: testDevice, Service: "ssh", WGPublicKey: pub},
			"device":           {Namespace: testNS, Bot: testBot, Device: "cam/1", Service: "ssh", WGPublicKey: pub},
			"wg key":           {Namespace: testNS, Bot: testBot, Device: testDevice, Service: "ssh", WGPublicKey: "nope"},
			"service and port": {Namespace: testNS, Bot: testBot, Device: testDevice, Service: "web", Port: 22, WGPublicKey: pub},
			"port":             {Namespace: testNS, Bot: testBot, Device: testDevice, Port: 70000, WGPublicKey: pub},
			"empty":            {},
		}
		for name, req := range cases {
			st, body := b.botPost(api.BotTicketPath, aliceEmail, req)
			if st != http.StatusBadRequest {
				t.Errorf("%s: %d %s", name, st, body)
			}
		}
	})
	t.Run("bad requester", func(t *testing.T) {
		b := newBotRig(t, true)
		for _, requester := range []string{"", "Alice@Example.com", "not an email"} {
			st, body := b.mint(testBot, testDevice, api.ServiceSSHID, 0, key, requester)
			if st != http.StatusBadRequest {
				t.Errorf("%q: %d %s", requester, st, body)
			}
		}
	})
	t.Run("not at Act as me", func(t *testing.T) {
		cases := []struct {
			name   string
			setup  func(*botRig)
			device string
		}{
			{"unknown bot", func(b *botRig) { b.flags.Delete(testNS, testBotDev) }, testDevice},
			{"access read", func(b *botRig) { b.setBot(testBot, aliceEmail, api.BotAccessRead) }, testDevice},
			{"creator mismatch", func(b *botRig) { b.setBot(testBot, "bob@example.com", api.BotAccessCreator) }, testDevice},
			{"bot device inactive", func(b *botRig) {
				b.setBot(testBot, aliceEmail, api.BotAccessCreator)
				e := b.botFlagsEntry(testBot)
				e.WireGuard = false
				b.flags.SetEntry(e)
			}, testDevice},
			{"bot device without policy", func(b *botRig) { b.pol.Delete(testNS, testBotDev) }, testDevice},
			{"tb- target", func(b *botRig) { b.addIdleDevice("tb-other") }, "tb-other"},
		}
		for _, c := range cases {
			t.Run(c.name, func(t *testing.T) {
				b := newBotRig(t, true)
				c.setup(b)
				st, body := b.mint(testBot, c.device, api.ServiceSSHID, 0, key, aliceEmail)
				wantReason(t, st, body, http.StatusForbidden, api.ReasonBotAccess)
			})
		}
	})
	t.Run("inactive target", func(t *testing.T) {
		b := newBotRig(t, true)
		st, body := b.mint(testBot, "ghost", api.ServiceSSHID, 0, key, aliceEmail)
		wantReason(t, st, body, http.StatusForbidden, api.ReasonDeviceUnknown)
		b.flags.Set(testNS, testCam2, map[string]string{api.AnnotationWireGuard: "enabled", api.AnnotationCompromised: "true"})
		st, body = b.mint(testBot, testCam2, api.ServiceSSHID, 0, key, aliceEmail)
		wantReason(t, st, body, http.StatusForbidden, api.ReasonDeviceRevoked)
	})
	t.Run("32 live tickets", func(t *testing.T) {
		b := newBotRig(t, true)
		for i := range api.MaxBotTicketsPerBot {
			if st, body := b.mint(testBot, testDevice, api.ServiceSSHID, 0, newWGKey(t), aliceEmail); st != http.StatusOK {
				t.Fatalf("mint %d: %d %s", i, st, body)
			}
		}
		st, body := b.mint(testBot, testDevice, api.ServiceSSHID, 0, newWGKey(t), aliceEmail)
		wantReason(t, st, body, http.StatusTooManyRequests, api.ReasonRateLimited)
	})
}

func TestBotTicketMintOK(t *testing.T) {
	b := newBotRig(t, true)
	key := newWGKey(t)
	st, body := b.mint(testBot, testDevice, api.ServiceSSHID, 0, key, aliceEmail)
	if st != http.StatusOK {
		t.Fatalf("%d %s", st, body)
	}
	var resp api.BotTicketResponse
	_ = json.Unmarshal(body, &resp)
	if !strings.HasPrefix(resp.Ticket, api.BotTicketPrefix) || len(resp.Ticket) != len(api.BotTicketPrefix)+43 {
		t.Fatalf("ticket %q", resp.Ticket)
	}
	if want := b.clock.Now().Add(api.BotTicketTTL); !resp.ExpiresAt.Equal(want) {
		t.Fatalf("expires %v, want %v", resp.ExpiresAt, want)
	}
	logs := b.logs.String()
	if strings.Contains(logs, resp.Ticket) || strings.Contains(logs, strings.TrimPrefix(resp.Ticket, api.BotTicketPrefix)) {
		t.Fatalf("the ticket reached the logs:\n%s", logs)
	}
	if !strings.Contains(logs, `"bot":"`+testNS+"/"+testBot+`"`) || !strings.Contains(logs, `"creator":"`+aliceEmail+`"`) {
		t.Fatalf("the decision line does not name bot and creator:\n%s", logs)
	}
	if got := counterValue(t, b.h.met.botSessions, "created"); got != 0 {
		t.Fatalf("a mint counted a session: %v", got)
	}
}

func TestBotSessionRedeem(t *testing.T) {
	t.Run("unknown, used twice, wrong bindings", func(t *testing.T) {
		b := newBotRig(t, true)
		key := newWGKey(t)
		st, body := b.post(api.ClientSessionPath, api.BotTicketPrefix+"AAAA", botReq(key, testDevice))
		wantReason(t, st, body, http.StatusUnauthorized, api.ReasonTicketInvalid)

		tok, _ := b.ticket(testBot, testDevice, key)
		if st, body = b.post(api.ClientSessionPath, tok, botReq(key, testDevice)); st != http.StatusCreated {
			t.Fatalf("%d %s", st, body)
		}
		st, body = b.post(api.ClientSessionPath, tok, botReq(key, testDevice))
		wantReason(t, st, body, http.StatusUnauthorized, api.ReasonTicketInvalid)

		cases := map[string]struct {
			device string
			mut    func(*api.ClientSessionRequest)
		}{
			"wrong device":  {device: testCam2},
			"wrong service": {mut: func(q *api.ClientSessionRequest) { q.Service = "web" }},
			"wrong wg key":  {mut: func(q *api.ClientSessionRequest) { q.WGPublicKey = newWGKey(t).Base64() }},
			"raw port":      {mut: func(q *api.ClientSessionRequest) { q.Service, q.Port = "", 2222 }},
		}
		for name, c := range cases {
			tok, _ := b.ticket(testBot, testDevice, key)
			device := c.device
			if device == "" {
				device = testDevice
			}
			req := botReq(key, device)
			if c.mut != nil {
				c.mut(&req)
			}
			st, body := b.post(api.ClientSessionPath, tok, req)
			if st != http.StatusUnauthorized {
				t.Errorf("%s: %d %s", name, st, body)
			}
		}
	})
	t.Run("expired ticket", func(t *testing.T) {
		b := newBotRig(t, true)
		key := newWGKey(t)
		tok, _ := b.ticket(testBot, testDevice, key)
		b.clock.Advance(api.BotTicketTTL)
		st, body := b.post(api.ClientSessionPath, tok, botReq(key, testDevice))
		wantReason(t, st, body, http.StatusUnauthorized, api.ReasonTicketInvalid)
	})
	t.Run("posture not tnctl", func(t *testing.T) {
		b := newBotRig(t, true)
		key := newWGKey(t)
		tok, _ := b.ticket(testBot, testDevice, key)
		req := botReq(key, testDevice)
		req.Posture.Software = "curl"
		st, body := b.post(api.ClientSessionPath, tok, req)
		wantReason(t, st, body, http.StatusForbidden, api.ReasonPosture)
		// The ticket was consumed by the refusal.
		req = botReq(key, testDevice)
		st, body = b.post(api.ClientSessionPath, tok, req)
		wantReason(t, st, body, http.StatusUnauthorized, api.ReasonTicketInvalid)
	})
	t.Run("internal listener", func(t *testing.T) {
		b := newBotRig(t, true)
		key := newWGKey(t)
		tok, _ := b.ticket(testBot, testDevice, key)
		st, body := b.postTo(b.isrv.URL, api.ClientSessionPath, tok, botReq(key, testDevice))
		wantReason(t, st, body, http.StatusForbidden, api.ReasonForbidden)
	})
	t.Run("BOT_CLIENTS off", func(t *testing.T) {
		b := newBotRig(t, false)
		key := newWGKey(t)
		st, body := b.post(api.ClientSessionPath, api.BotTicketPrefix+"AAAA", botReq(key, testDevice))
		wantReason(t, st, body, http.StatusNotFound, api.ReasonBotClientsOff)
	})
	t.Run("creator without access", func(t *testing.T) {
		b := newBotRig(t, true)
		b.authz.set(aliceEmail, testNS, false)
		st, body := b.mint(testBot, testDevice, api.ServiceSSHID, 0, newWGKey(t), aliceEmail)
		if st != http.StatusOK {
			t.Fatalf("a mint does not depend on the creator's SAR: %d %s", st, body)
		}
	})
}

func TestBotSessionCreate(t *testing.T) {
	b := newBotRig(t, true)
	key := newWGKey(t)
	tok, exp := b.ticket(testBot, testDevice, key)
	req := botReq(key, testDevice)
	// A plane-B offer is ignored for a bot (it would be refused for anyone else).
	req.P2P = &api.P2POffer{WGPublicKey: "not a key"}
	st, body := b.post(api.ClientSessionPath, tok, req)
	if st != http.StatusCreated {
		t.Fatalf("%d %s", st, body)
	}
	var resp api.SessionResponse
	_ = json.Unmarshal(body, &resp)
	if resp.P2P != nil || resp.Kind != api.KindClient || resp.Service != api.ServiceSSHID {
		t.Fatalf("response %+v", resp)
	}
	if want := b.clock.Now().Add(3 * time.Minute); !resp.ExpiresAt.Equal(want) {
		t.Fatalf("expires %v, want %v (the ticket expiry + TTL is later)", resp.ExpiresAt, want)
	}
	s := b.session(resp)
	if s.authKind != authBot || s.subject != aliceEmail || s.botNS != testNS || s.botName != testBot {
		t.Fatalf("session %+v", s)
	}
	if got, want := s.limitKey(), "bot:"+testNS+"/"+testBot; got != want {
		t.Fatalf("limitKey %q, want %q", got, want)
	}
	if got, want := s.subjectLabel(), aliceEmail+" via bot:"+testNS+"/"+testBot; got != want {
		t.Fatalf("subjectLabel %q, want %q", got, want)
	}
	info := s.info()
	if info.Kind != "bot" || info.Subject != aliceEmail {
		t.Fatalf("console row %+v", info)
	}
	// The bot's sessions count under its own key, never the creator's.
	b.h.mu.Lock()
	botAll, creatorAll := b.h.perSubjAll["bot:"+testNS+"/"+testBot], b.h.perSubjAll[aliceEmail]
	b.h.mu.Unlock()
	if botAll != 1 || creatorAll != 0 {
		t.Fatalf("perSubjAll bot %d creator %d", botAll, creatorAll)
	}
	// The creator's own sessions keep their budget.
	b.clientSessionOK()
	b.h.mu.Lock()
	botAll, creatorAll = b.h.perSubjAll["bot:"+testNS+"/"+testBot], b.h.perSubjAll[aliceEmail]
	b.h.mu.Unlock()
	if botAll != 1 || creatorAll != 1 {
		t.Fatalf("perSubjAll bot %d creator %d", botAll, creatorAll)
	}
	if got := counterValue(t, b.h.met.botSessions, "created"); got != 1 {
		t.Fatalf("created %v", got)
	}
	if !exp.After(b.clock.Now()) || exp.Sub(b.clock.Now()) > api.BotTicketTTL {
		t.Fatalf("ticket expires %v", exp)
	}
}

// TestBotSessionEndsByMintPlusTTL pins design D6: a bot session ends by its ticket's mint time + SessionTTL, so a
// ticket redeemed late (just before it expires, after the turn that minted it ended) does not stretch the tunnel to
// the ticket's expiry + SessionTTL.
func TestBotSessionEndsByMintPlusTTL(t *testing.T) {
	b := newBotRig(t, true)
	key := newWGKey(t)
	minted := b.clock.Now()
	tok, _ := b.ticket(testBot, testDevice, key)
	b.clock.Advance(api.BotTicketTTL - time.Second)
	st, body := b.post(api.ClientSessionPath, tok, botReq(key, testDevice))
	if st != http.StatusCreated {
		t.Fatalf("%d %s", st, body)
	}
	var resp api.SessionResponse
	_ = json.Unmarshal(body, &resp)
	if want := minted.Add(b.h.cfg.SessionTTL); !resp.ExpiresAt.Equal(want) {
		t.Fatalf("expires %v, want the mint + SessionTTL %v", resp.ExpiresAt, want)
	}
	// A renewal with a ticket minted now moves the end to now + SessionTTL, never past it.
	b.clock.Advance(30 * time.Second)
	renewMint := b.clock.Now()
	tok2, _ := b.ticket(testBot, testDevice, key)
	b.clock.Advance(20 * time.Second)
	st, body = b.tunnelPost(api.RenewPath, resp.Address, tok2, nil)
	if st != http.StatusOK {
		t.Fatalf("renew %d %s", st, body)
	}
	var renewed api.RenewResponse
	_ = json.Unmarshal(body, &renewed)
	if want := renewMint.Add(b.h.cfg.SessionTTL); !renewed.ExpiresAt.Equal(want) {
		t.Fatalf("renewed expires %v, want the renewal ticket's mint + SessionTTL %v", renewed.ExpiresAt, want)
	}
}

func TestBotSessionLimits(t *testing.T) {
	b := newBotRig(t, true)
	for range b.h.cfg.MaxPerSubjectDevice {
		b.botSession(testBot, testDevice)
	}
	key := newWGKey(t)
	tok, _ := b.ticket(testBot, testDevice, key)
	st, body := b.post(api.ClientSessionPath, tok, botReq(key, testDevice))
	wantReason(t, st, body, http.StatusTooManyRequests, api.ReasonSessionLimit)
}

func TestBotSessionRenewal(t *testing.T) {
	t.Run("without a fresh ticket", func(t *testing.T) {
		b := newBotRig(t, true)
		resp, _ := b.botSession(testBot, testDevice)
		b.clock.Advance(60 * time.Second)
		// An unknown ticket is not a credential.
		st, body := b.tunnelPost(api.RenewPath, resp.Address, api.BotTicketPrefix+"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", nil)
		wantReason(t, st, body, http.StatusUnauthorized, api.ReasonTicketInvalid)
		if b.h.sessionByAddr(mustAddr(t, resp.Address)) != nil {
			t.Fatal("a denied renewal must end the session")
		}
	})
	t.Run("fresh ticket for another device", func(t *testing.T) {
		b := newBotRig(t, true)
		resp, key := b.botSession(testBot, testDevice)
		b.clock.Advance(60 * time.Second)
		tok, _ := b.ticket(testBot, testCam2, key)
		st, body := b.tunnelPost(api.RenewPath, resp.Address, tok, nil)
		wantReason(t, st, body, http.StatusUnauthorized, api.ReasonTicketInvalid)
	})
	t.Run("fresh ticket of another creator", func(t *testing.T) {
		b := newBotRig(t, true)
		resp, key := b.botSession(testBot, testDevice)
		b.clock.Advance(60 * time.Second)
		s := b.session(resp)
		tok, _, err := b.h.tickets.mint(botTicket{ns: testNS, bot: testBot, creator: "bob@example.com",
			device: testDevice, serviceKey: s.botSvcKey, wgPublicKey: key.Base64()}, s.botGen)
		if err != nil {
			t.Fatal(err)
		}
		st, body := b.tunnelPost(api.RenewPath, resp.Address, tok, nil)
		wantReason(t, st, body, http.StatusUnauthorized, api.ReasonTicketInvalid)
	})
	t.Run("every 60 s for 12 minutes", func(t *testing.T) {
		b := newBotRig(t, true)
		resp, key := b.botSession(testBot, testDevice)
		last := resp.ExpiresAt
		for i := range 12 {
			b.clock.Advance(60 * time.Second)
			// The reaper runs in real time; run it here so an expiry the
			// renewal failed to push forward would be seen.
			b.h.reap()
			if b.h.sessionByAddr(mustAddr(t, resp.Address)) == nil {
				t.Fatalf("the session died after %d renewals", i)
			}
			tok, exp := b.ticket(testBot, testDevice, key)
			if exp.Sub(b.clock.Now()) != api.BotTicketTTL {
				t.Fatalf("ticket expires in %v", exp.Sub(b.clock.Now()))
			}
			st, body := b.tunnelPost(api.RenewPath, resp.Address, tok, nil)
			if st != http.StatusOK {
				t.Fatalf("renewal %d: %d %s", i, st, body)
			}
			var rr api.RenewResponse
			_ = json.Unmarshal(body, &rr)
			if !rr.ExpiresAt.After(last) {
				t.Fatalf("renewal %d: expiry %v did not advance past %v", i, rr.ExpiresAt, last)
			}
			if want := b.clock.Now().Add(3 * time.Minute); !rr.ExpiresAt.Equal(want) {
				t.Fatalf("renewal %d: expiry %v, want %v", i, rr.ExpiresAt, want)
			}
			last = rr.ExpiresAt
		}
		if got := counterValue(t, b.h.met.botSessions, "renewed"); got != 12 {
			t.Fatalf("renewed %v", got)
		}
	})
	t.Run("bot below creator on renew", func(t *testing.T) {
		b := newBotRig(t, true)
		resp, key := b.botSession(testBot, testDevice)
		b.clock.Advance(60 * time.Second)
		tok, _ := b.ticket(testBot, testDevice, key)
		e := b.botFlagsEntry(testBot)
		e.BotAccess = api.BotAccessRead
		// Quietly: the enforcer must not end the session before the renewal.
		b.flags.setQuiet(testNS, testBotDev, e)
		st, body := b.tunnelPost(api.RenewPath, resp.Address, tok, nil)
		wantReason(t, st, body, http.StatusForbidden, api.ReasonBotAccess)
	})
}

// setQuiet replaces a flags entry without notifying the enforcer, so a test can
// present the new state to one request before the teardown runs.
func (f *fakeFlags) setQuiet(ns, device string, e api.FlagsEntry) {
	f.mu.Lock()
	f.m[devKey{ns, device}] = e
	f.mu.Unlock()
}

// fakeConn is a net.Conn whose RemoteAddr is a chosen overlay session address.
type fakeConn struct {
	net.Conn
	remote string
}

func (c fakeConn) RemoteAddr() net.Addr { return fakeAddr(c.remote) }

type fakeAddr string

func (a fakeAddr) Network() string { return "tcp" }
func (a fakeAddr) String() string  { return string(a) }

func TestBotSessionSpliceNeedsBotLive(t *testing.T) {
	b := newBotRig(t, true)
	resp, _ := b.botSession(testBot, testDevice)
	s := b.session(resp)

	dial := func() net.Conn {
		local, remote := net.Pipe()
		b.t.Cleanup(func() { _ = local.Close(); _ = remote.Close() })
		return fakeConn{Conn: remote, remote: net.JoinHostPort(resp.Address, "40000")}
	}
	// botLive true: the connection reaches the device lookup (there is a live
	// device session here, so it would splice; a closed pipe proves the refusal
	// instead: with the bot below creator it is refused at once).
	e := b.botFlagsEntry(testBot)
	e.BotAccess = api.BotAccessRead
	b.flags.setQuiet(testNS, testBotDev, e)
	if h := b.h; h.botLive(s) {
		t.Fatal("botLive with access read")
	}
	c := dial()
	b.h.handleSplice(context.Background(), c)
	logs := b.logs.String()
	if !strings.Contains(logs, `"op":"connect"`) || !strings.Contains(logs, `"reason":"`+api.ReasonBotAccess+`"`) {
		t.Fatalf("the splice was not refused with bot_access:\n%s", logs)
	}
	if !strings.Contains(logs, `"auth":"bot"`) {
		t.Fatalf("the splice denial does not carry the bot auth label:\n%s", logs)
	}
}

func TestBotEnforce(t *testing.T) {
	cases := []struct {
		name   string
		change func(*botRig)
	}{
		{"access lowered to read", func(b *botRig) { b.setBot(testBot, aliceEmail, api.BotAccessRead) }},
		{"creator changed", func(b *botRig) { b.setBot(testBot, "bob@example.com", api.BotAccessCreator) }},
		{"bot device disabled", func(b *botRig) {
			e := b.botFlagsEntry(testBot)
			e.WireGuard = false
			b.flags.SetEntry(e)
		}},
		{"bot device compromised", func(b *botRig) {
			e := b.botFlagsEntry(testBot)
			e.Compromised = true
			b.flags.SetEntry(e)
		}},
		{"bot device deleted", func(b *botRig) { b.flags.Delete(testNS, testBotDev) }},
		{"bot policy deleted", func(b *botRig) { b.pol.Delete(testNS, testBotDev) }},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			b := newBotRig(t, true)
			resp, _ := b.botSession(testBot, testDevice)
			other, _ := b.botSession(testBotName2, testDevice)
			creator := b.clientSessionOK()
			if d, n := b.h.sessionCounts(); d != 1 || n != 3 {
				t.Fatalf("sessions %d/%d", d, n)
			}
			c.change(b)
			waitFor(t, "the bot's session to end", func() bool { return b.h.sessionByAddr(mustAddr(t, resp.Address)) == nil })
			for _, addr := range []string{other.Address, creator.Address} {
				if b.h.sessionByAddr(mustAddr(t, addr)) == nil {
					t.Fatalf("an unrelated session (%s) ended", addr)
				}
			}
			if n := counterValue(t, b.h.met.botSessions, "ended"); n != 1 {
				t.Fatalf("ended %v", n)
			}
		})
	}
}

func TestBotEndRoute(t *testing.T) {
	b := newBotRig(t, true)
	resp, _ := b.botSession(testBot, testDevice)
	other, _ := b.botSession(testBotName2, testDevice)
	creator := b.clientSessionOK()
	// A live, unused ticket of the bot: the end must drop it.
	unusedKey := newWGKey(t)
	unused, _ := b.ticket(testBot, testDevice, unusedKey)

	end := func(bot string) (int, []byte) {
		return b.botPost(api.BotEndPath+testNS+"/"+bot+"/end", aliceEmail, nil)
	}
	st, body := end(testBot)
	if st != http.StatusOK {
		t.Fatalf("%d %s", st, body)
	}
	var er api.BotEndResponse
	_ = json.Unmarshal(body, &er)
	if er.Ended != 1 || er.Tickets != 1 {
		t.Fatalf("end response %+v", er)
	}
	if b.h.sessionByAddr(mustAddr(t, resp.Address)) != nil {
		t.Fatal("the bot's session survived the end")
	}
	if b.h.sessionByAddr(mustAddr(t, other.Address)) == nil || b.h.sessionByAddr(mustAddr(t, creator.Address)) == nil {
		t.Fatal("an unrelated session ended")
	}
	// Idempotent: nothing left, zeros.
	if st, body = end(testBot); st != http.StatusOK {
		t.Fatalf("%d %s", st, body)
	}
	_ = json.Unmarshal(body, &er)
	if er.Ended != 0 || er.Tickets != 0 {
		t.Fatalf("second end %+v", er)
	}
	// The dropped ticket is gone.
	if st, body := b.post(api.ClientSessionPath, unused, botReq(unusedKey, testDevice)); st != http.StatusUnauthorized {
		t.Fatalf("a dropped ticket redeemed: %d %s", st, body)
	}
	// Bad labels.
	for _, path := range []string{api.BotEndPath + "Acme/" + testBot + "/end", api.BotEndPath + testNS + "/Scout/end"} {
		st, body := b.botPost(path, aliceEmail, nil)
		if st != http.StatusBadRequest {
			t.Errorf("%s: %d %s", path, st, body)
		}
	}
	// A valid end with no requester header still answers (the requester is
	// audit only).
	if st, body := b.botPost(api.BotEndPath+testNS+"/"+testBotName2+"/end", "", nil); st != http.StatusOK {
		t.Errorf("no requester: %d %s", st, body)
	}

	// BOT_CLIENTS off: 200 with zeros, never 404.
	off := newBotRig(t, false)
	if st, body := off.botPost(api.BotEndPath+testNS+"/"+testBot+"/end", aliceEmail, nil); st != http.StatusOK {
		t.Fatalf("off: %d %s", st, body)
	}
}

// A Keycloak bearer and the OnBehalfOf/Direct refusals behave as before: the
// bot path is reachable only with a tbh_ bearer.
func TestBotPathLeavesOtherCredentialsAlone(t *testing.T) {
	b := newBotRig(t, true)
	req, _ := b.clientReq(22)
	if st, body := b.clientSession(aliceToken, req); st != http.StatusCreated {
		t.Fatalf("keycloak: %d %s", st, body)
	}
	req, _ = b.clientReq(22)
	req.OnBehalfOf = aliceEmail
	if st, body := b.post(api.ClientSessionPath, aliceToken, req); st != http.StatusForbidden {
		t.Fatalf("onBehalfOf: %d %s", st, body)
	}
}
