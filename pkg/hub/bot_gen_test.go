package hub

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/teknoir/wg-tunnel/pkg/api"
)

// The end generation closes the races between the end route and a create or a
// mint, a standby renewal neither spends nor ends, the "ended" metric counts in
// the shared session end path, and the create decision line names the bot.

// endBot calls the end route the way Backstage does.
func (b *botRig) endBot(bot string) (int, []byte) {
	b.t.Helper()
	return b.botPost(api.BotEndPath+testNS+"/"+bot+"/end", aliceEmail, nil)
}

func TestBotEndRacingCreate(t *testing.T) {
	t.Run("end between redeem and admit", func(t *testing.T) {
		b := newBotRig(t, true)
		key := newWGKey(t)
		tok, _ := b.ticket(testBot, testDevice, key)
		// The hook runs inside canOpen, after the ticket was redeemed and
		// before the session is admitted: the end route sees neither a ticket
		// (already consumed) nor a session (not registered yet).
		b.h.testHookCanOpen = func() {
			b.h.testHookCanOpen = nil
			if st, body := b.endBot(testBot); st != http.StatusOK {
				t.Errorf("end: %d %s", st, body)
			}
		}
		st, body := b.post(api.ClientSessionPath, tok, botReq(key, testDevice))
		wantReason(t, st, body, http.StatusForbidden, api.ReasonBotAccess)
		if _, n := b.h.sessionCounts(); n != 0 {
			t.Fatalf("%d client sessions survived a create that raced an end", n)
		}
	})

	t.Run("mint between its checks and the store", func(t *testing.T) {
		b := newBotRig(t, true)
		key := newWGKey(t)
		b.h.testHookBeforeMint = func() {
			b.h.testHookBeforeMint = nil
			if st, body := b.endBot(testBot); st != http.StatusOK {
				t.Errorf("end: %d %s", st, body)
			}
		}
		st, body := b.mint(testBot, testDevice, api.ServiceSSHID, 0, key, aliceEmail)
		wantReason(t, st, body, http.StatusForbidden, api.ReasonBotAccess)
	})

	t.Run("a session created after an end lives", func(t *testing.T) {
		b := newBotRig(t, true)
		if st, body := b.endBot(testBot); st != http.StatusOK {
			t.Fatalf("end: %d %s", st, body)
		}
		resp, key := b.botSession(testBot, testDevice)
		if b.h.sessionByAddr(mustAddr(t, resp.Address)) == nil {
			t.Fatal("a session created after an end must live")
		}
		// It must keep living: a renewal with a fresh ticket is accepted (the session
		// carries the generation it was created at, not a stale one).
		b.clock.Advance(60 * time.Second)
		tok, _ := b.ticket(testBot, testDevice, key)
		if st, body := b.tunnelPost(api.RenewPath, resp.Address, tok, nil); st != http.StatusOK {
			t.Fatalf("renew after an end: %d %s", st, body)
		}
		// A later end still ends it.
		st, body := b.endBot(testBot)
		if st != http.StatusOK {
			t.Fatalf("end: %d %s", st, body)
		}
		if er := botEndResponse(t, body); er.Ended != 1 {
			t.Fatalf("end response %+v", er)
		}
		if b.h.sessionByAddr(mustAddr(t, resp.Address)) != nil {
			t.Fatal("the session survived the end")
		}
	})
}

// TestBotRenewOnStandby: a hub that is no longer leading (a planned handover)
// answers 503 without spending the ticket and without ending the session.
func TestBotRenewOnStandby(t *testing.T) {
	b := newBotRig(t, true)
	resp, key := b.botSession(testBot, testDevice)
	b.clock.Advance(60 * time.Second)
	tok, _ := b.ticket(testBot, testDevice, key)

	b.h.SetLeading(false)
	st, body := b.tunnelPost(api.RenewPath, resp.Address, tok, nil)
	wantReason(t, st, body, http.StatusServiceUnavailable, api.ReasonInternal)
	if b.h.sessionByAddr(mustAddr(t, resp.Address)) == nil {
		t.Fatal("a standby renewal must not end the session")
	}

	b.h.SetLeading(true)
	st, body = b.tunnelPost(api.RenewPath, resp.Address, tok, nil)
	if st != http.StatusOK {
		t.Fatalf("the ticket was spent by the standby refusal: %d %s", st, body)
	}
}

// TestBotGenerationAtRenewAndConnect: a session whose bot's generation moved
// (the end route ran, here simulated by drop alone so the session survives the
// snapshot) is refused at renewal and at connect, and torn down.
func TestBotGenerationAtRenewAndConnect(t *testing.T) {
	t.Run("renew", func(t *testing.T) {
		b := newBotRig(t, true)
		resp, key := b.botSession(testBot, testDevice)
		b.clock.Advance(60 * time.Second)
		b.h.tickets.drop(testNS, testBot) // bump the generation; the session stays
		tok, _ := b.ticket(testBot, testDevice, key)
		st, body := b.tunnelPost(api.RenewPath, resp.Address, tok, nil)
		wantReason(t, st, body, http.StatusForbidden, api.ReasonBotAccess)
		if b.h.sessionByAddr(mustAddr(t, resp.Address)) != nil {
			t.Fatal("a renewal across an end must end the session")
		}
	})
	t.Run("connect", func(t *testing.T) {
		b := newBotRig(t, true)
		resp, _ := b.botSession(testBot, testDevice)
		b.h.tickets.drop(testNS, testBot)
		local, remote := net.Pipe()
		t.Cleanup(func() { _ = local.Close(); _ = remote.Close() })
		b.h.handleSplice(context.Background(), fakeConn{Conn: remote, remote: net.JoinHostPort(resp.Address, "40000")})
		logs := b.logs.String()
		if !strings.Contains(logs, `"op":"connect"`) || !strings.Contains(logs, `"reason":"`+api.ReasonBotAccess+`"`) {
			t.Fatalf("the connect was not refused with bot_access:\n%s", logs)
		}
		if b.h.sessionByAddr(mustAddr(t, resp.Address)) != nil {
			t.Fatal("a connect across an end must end the session")
		}
	})
}

// TestBotRenewReplayedTicket: the same fresh ticket twice, the second is
// refused and ends the session.
func TestBotRenewReplayedTicket(t *testing.T) {
	b := newBotRig(t, true)
	resp, key := b.botSession(testBot, testDevice)
	b.clock.Advance(60 * time.Second)
	tok, _ := b.ticket(testBot, testDevice, key)
	if st, body := b.tunnelPost(api.RenewPath, resp.Address, tok, nil); st != http.StatusOK {
		t.Fatalf("%d %s", st, body)
	}
	st, body := b.tunnelPost(api.RenewPath, resp.Address, tok, nil)
	wantReason(t, st, body, http.StatusUnauthorized, api.ReasonTicketInvalid)
	if b.h.sessionByAddr(mustAddr(t, resp.Address)) != nil {
		t.Fatal("a replayed ticket must end the session")
	}
}

// TestBotSessionEndedMetric: wghub_bot_sessions_total{decision="ended"} counts
// once per ended bot session, whatever the cause.
func TestBotSessionEndedMetric(t *testing.T) {
	t.Run("close", func(t *testing.T) {
		b := newBotRig(t, true)
		resp, _ := b.botSession(testBot, testDevice)
		if st, _ := b.tunnelPost(api.CloseSessionPath, resp.Address, "", nil); st != http.StatusNoContent {
			t.Fatalf("close: %d", st)
		}
		if got := counterValue(t, b.h.met.botSessions, "ended"); got != 1 {
			t.Fatalf("ended %v", got)
		}
	})
	t.Run("expiry", func(t *testing.T) {
		b := newBotRig(t, true)
		resp, _ := b.botSession(testBot, testDevice)
		b.clock.Advance(4 * time.Minute) // past SessionTTL
		b.h.reap()
		if b.h.sessionByAddr(mustAddr(t, resp.Address)) != nil {
			t.Fatal("the expired session survived the reaper")
		}
		if got := counterValue(t, b.h.met.botSessions, "ended"); got != 1 {
			t.Fatalf("ended %v", got)
		}
	})
	t.Run("end route", func(t *testing.T) {
		b := newBotRig(t, true)
		b.botSession(testBot, testDevice)
		st, body := b.endBot(testBot)
		if st != http.StatusOK {
			t.Fatalf("end: %d %s", st, body)
		}
		if er := botEndResponse(t, body); er.Ended != 1 {
			t.Fatalf("end response %+v", er)
		}
		if got := counterValue(t, b.h.met.botSessions, "ended"); got != 1 {
			t.Fatalf("ended %v", got)
		}
	})
	t.Run("refused after admit counts created and ended", func(t *testing.T) {
		b := newBotRig(t, true)
		b.h.testHookCanOpen = func() {
			b.h.testHookCanOpen = nil
			if st, body := b.endBot(testBot); st != http.StatusOK {
				t.Errorf("end: %d %s", st, body)
			}
		}
		key := newWGKey(t)
		tok, _ := b.ticket(testBot, testDevice, key)
		st, body := b.post(api.ClientSessionPath, tok, botReq(key, testDevice))
		wantReason(t, st, body, http.StatusForbidden, api.ReasonBotAccess)
		created := counterValue(t, b.h.met.botSessions, "created")
		ended := counterValue(t, b.h.met.botSessions, "ended")
		if created != ended {
			t.Fatalf("created %v ended %v", created, ended)
		}
	})
	t.Run("botEnforce", func(t *testing.T) {
		b := newBotRig(t, true)
		resp, _ := b.botSession(testBot, testDevice)
		e := b.botFlagsEntry(testBot)
		e.BotAccess = api.BotAccessRead
		b.flags.SetEntry(e)
		waitFor(t, "botEnforce to end the session", func() bool {
			return b.h.sessionByAddr(mustAddr(t, resp.Address)) == nil
		})
		if got := counterValue(t, b.h.met.botSessions, "ended"); got != 1 {
			t.Fatalf("ended %v", got)
		}
	})
}

// TestBotCreateLogSubject: the create decision line names the creator, the bot
// and the auth kind, like renew and connect.
func TestBotCreateLogSubject(t *testing.T) {
	b := newBotRig(t, true)
	b.botSession(testBot, testDevice)
	want := `"subject":"` + aliceEmail + ` via bot:` + testNS + "/" + testBot + `"`
	for _, line := range strings.Split(b.logs.String(), "\n") {
		if !strings.Contains(line, `"op":"session"`) || !strings.Contains(line, `"kind":"client"`) ||
			!strings.Contains(line, `"decision":"allow"`) {
			continue
		}
		if !strings.Contains(line, want) || !strings.Contains(line, `"auth":"bot"`) {
			t.Fatalf("create decision line: %s", line)
		}
		return
	}
	t.Fatalf("no create allow line in the logs:\n%s", b.logs.String())
}

// A ticket of another bot is not affected by an end of this one.
func TestBotEndGenerationIsPerBot(t *testing.T) {
	b := newBotRig(t, true)
	resp, _ := b.botSession(testBotName2, testDevice)
	if st, body := b.endBot(testBot); st != http.StatusOK {
		t.Fatalf("end: %d %s", st, body)
	}
	if b.h.sessionByAddr(mustAddr(t, resp.Address)) == nil {
		t.Fatal("an end of one bot ended another bot's session")
	}
	key := newWGKey(t)
	if st, body := b.mint(testBotName2, testDevice, api.ServiceSSHID, 0, key, aliceEmail); st != http.StatusOK {
		t.Fatalf("mint after another bot's end: %d %s", st, body)
	}
}

// botEndResponse decodes a BotEndResponse (unused elsewhere but keeps the
// assertion honest).
func botEndResponse(t *testing.T, body []byte) api.BotEndResponse {
	t.Helper()
	var er api.BotEndResponse
	if err := json.Unmarshal(body, &er); err != nil {
		t.Fatal(err)
	}
	return er
}
