package hub

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/teknoir/wg-tunnel/pkg/api"
	"github.com/teknoir/wg-tunnel/pkg/svc"
	"github.com/teknoir/wg-tunnel/pkg/wgkey"
)

// Bot client sessions. A TeknoirBot at access "creator" has no Keycloak token:
// the Backstage backend mints a single-use ticket for it on the status listener
// (handleBotTicket) and the bot redeems it as the bearer of the outside
// session API and of every in-tunnel renewal. The ticket binds the target
// (namespace, device, service, WireGuard public key) so a spent ticket cannot
// be replayed for anything else, and the session's subject is the creator, so
// canOpen applies the creator's live rights unchanged.

// reasonBotEnd is the log and metric label of the end of a bot's sessions on
// the Backstage backend's request (POST BotEndPath).
const reasonBotEnd = "bot_end"

// maxBotTicketBody bounds the body of a bot ticket request.
const maxBotTicketBody = 4 << 10

// errBotTicketsFull is returned by the ticket store when the bot holds
// api.MaxBotTicketsPerBot live tickets.
var errBotTicketsFull = errors.New("too many live bot tickets")

// errBotEnded is returned by the ticket store when the bot's end generation
// moved between the caller's checks and the store: the end route ran, so the
// ticket must not be minted.
var errBotEnded = errors.New("the bot's sessions were ended")

// botID names a bot in the ticket store.
type botID struct{ ns, bot string }

// botTicket is the binding a ticket carries. It is stored under the sha256 of
// the token, so the store never holds the token itself.
type botTicket struct {
	ns, bot, creator string
	device           string
	serviceKey       string
	wgPublicKey      string    // canonical base64 (wgkey.PublicKey.Base64)
	mintedAt         time.Time // a session it creates or renews ends by mintedAt+SessionTTL (D6)
	expiresAt        time.Time
}

// botTickets is the leader's in-memory ticket store: single use, 60 s TTL,
// pruned on every mint and redeem. Nothing is persisted; a handover loses the
// tickets, which is safe (a renewal just needs a fresh one).
//
// gen is the per-bot end generation: drop() (the end route) bumps it, a mint
// records the generation it saw and refuses to store if it moved, a redeem
// returns it, and the create/renew/connect paths compare it with the session's.
// Entries survive drop() even when the bot has no live tickets; bots are few
// and bounded, so the map is kept rather than pruned.
type botTickets struct {
	mu   sync.Mutex
	now  func() time.Time
	m    map[[32]byte]botTicket
	live map[botID]int
	gen  map[botID]uint64
}

func newBotTickets(now func() time.Time) *botTickets {
	return &botTickets{now: now, m: map[[32]byte]botTicket{}, live: map[botID]int{}, gen: map[botID]uint64{}}
}

// generation returns the bot's current end generation (0 if it was never
// ended).
func (t *botTickets) generation(ns, bot string) uint64 {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.gen[botID{ns, bot}]
}

// pruneLocked drops the expired tickets and recounts the live ones per bot.
func (t *botTickets) pruneLocked() {
	now := t.now()
	clear(t.live)
	for k, tk := range t.m {
		if !now.Before(tk.expiresAt) {
			delete(t.m, k)
			continue
		}
		t.live[botID{tk.ns, tk.bot}]++
	}
}

// mint stores tk with a fresh token and its expiry and returns both. gen is
// the bot's end generation the caller read before its checks: if drop() ran
// since, the ticket must not be stored and errBotEnded is returned.
func (t *botTickets) mint(tk botTicket, gen uint64) (string, time.Time, error) {
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", time.Time{}, err
	}
	token := api.BotTicketPrefix + base64.RawURLEncoding.EncodeToString(raw[:])
	t.mu.Lock()
	defer t.mu.Unlock()
	t.pruneLocked()
	id := botID{tk.ns, tk.bot}
	if t.gen[id] != gen {
		return "", time.Time{}, errBotEnded
	}
	if t.live[id] >= api.MaxBotTicketsPerBot {
		return "", time.Time{}, errBotTicketsFull
	}
	tk.mintedAt = t.now()
	tk.expiresAt = tk.mintedAt.Add(api.BotTicketTTL)
	t.m[sha256.Sum256([]byte(token))] = tk
	t.live[id]++
	return token, tk.expiresAt, nil
}

// redeem consumes the ticket of token, whatever the caller does next, and
// returns the bot's end generation at that moment. An unknown, expired or
// already used token gives false.
func (t *botTickets) redeem(token string) (botTicket, uint64, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.pruneLocked()
	k := sha256.Sum256([]byte(token))
	tk, ok := t.m[k]
	if !ok {
		return botTicket{}, 0, false
	}
	delete(t.m, k)
	id := botID{tk.ns, tk.bot}
	if t.live[id]--; t.live[id] <= 0 {
		delete(t.live, id)
	}
	return tk, t.gen[id], true
}

// drop removes every live ticket of a bot, bumps its end generation and
// returns how many tickets it removed. The bump happens before the caller
// snapshots the bot's sessions: a create that already redeemed sees the new
// generation after it registers, and one whose mint comes later is refused.
func (t *botTickets) drop(ns, bot string) int {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.pruneLocked()
	n := 0
	id := botID{ns, bot}
	for k, tk := range t.m {
		if tk.ns == ns && tk.bot == bot {
			delete(t.m, k)
			n++
		}
	}
	delete(t.live, id)
	t.gen[id]++
	return n
}

// botServiceKey normalises the service of a bot ticket request and of a bot
// session request to one comparison key, shared by mint, redeem and renewal:
//
//	{service:"ssh"}, {port:22}, {service:"ssh", port:22} -> "svc:ssh"
//	{service:X}, X != ssh and port 0                       -> "svc:X"
//	{port:P}, P != 22                                      -> "port:P"
//	anything else                                          -> false (refused)
func botServiceKey(service string, port int) (string, bool) {
	switch {
	case service == "" && port == 22:
		return "svc:" + api.ServiceSSHID, true
	case service == api.ServiceSSHID && (port == 0 || port == 22):
		return "svc:" + api.ServiceSSHID, true
	case service != "" && port == 0:
		if !svc.ValidID(service) {
			return "", false
		}
		return "svc:" + service, true
	case service == "" && port >= 1 && port <= 65535:
		// A raw port the device agent reserves could never be spliced, and
		// resolveRequest refuses it anyway: do not mint a ticket for it.
		if reservedPort(port) {
			return "", false
		}
		return "port:" + strconv.Itoa(port), true
	}
	return "", false
}

// botLive reports whether the TeknoirBot of an authBot session may continue:
// its flags still name the bot, put it at access "creator" with the session's
// subject as creator, and its device is active. It reads the flags and policy
// stores only; it makes no Kubernetes call.
func (h *Hub) botLive(s *session) bool {
	device := api.BotDevicePrefix + s.botName
	entry, ok := h.deps.Flags.Flags(s.botNS, device)
	if !ok || !entry.BotKnown || entry.Bot != s.botName || entry.BotAccess != api.BotAccessCreator ||
		normBotCreator(entry.BotCreator) != s.subject {
		return false
	}
	return computeEffective(h.deps.Policy, h.deps.Flags, s.botNS, device).Active
}

// botSessions returns the bot's authBot client sessions.
func (h *Hub) botSessions(ns, bot string) []*session {
	h.mu.Lock()
	defer h.mu.Unlock()
	var out []*session
	for _, m := range h.clients {
		for _, s := range m {
			if s.authKind == authBot && s.botNS == ns && s.botName == bot {
				out = append(out, s)
			}
		}
	}
	return out
}

// endBotSessions ends every authBot session of a bot and returns how many it
// ended. The wghub_bot_sessions_total{decision="ended"} count is taken once, in
// the shared session end path (endSessionNotice).
func (h *Hub) endBotSessions(sessions []*session, reason string) int {
	ended := 0
	for _, s := range sessions {
		if h.endSession(s, reason) {
			ended++
		}
	}
	return ended
}

// botEnforce ends the bot's authBot sessions whose botLive turned false: its
// access dropped below creator, its creator changed, or its device was
// disabled, compromised or deleted. Sessions of other bots and the creator's
// own sessions are untouched.
func (h *Hub) botEnforce(ns, bot string) {
	var dead []*session
	for _, s := range h.botSessions(ns, bot) {
		if !h.botLive(s) {
			dead = append(dead, s)
		}
	}
	for _, s := range dead {
		if !h.endSession(s, api.ReasonBotAccess) {
			continue
		}
		h.met.revocations.WithLabelValues(api.ReasonBotAccess).Inc()
		h.logRevoke(s.key(), api.ReasonBotAccess, "the bot is not at Act as me", s.id, slog.String("bot", s.botLabel()))
	}
}

// handleBotTicket mints a single-use ticket for a TeknoirBot at access
// "creator" (POST api.BotTicketPath). Only the Backstage backend reaches it
// (statusAuth) and only the leader answers (a standby refuses before auth).
// The ticket is returned once and never logged.
func (h *Hub) handleBotTicket(w http.ResponseWriter, r *http.Request, d *dctx, user string) *denial {
	if !h.cfg.BotClients {
		return deny(api.ReasonBotClientsOff, "bot client sessions are off")
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBotTicketBody))
	if err != nil {
		return deny(api.ReasonBadRequest, "unreadable or oversized body")
	}
	var req api.BotTicketRequest
	if den := decodeJSON(body, &req); den != nil {
		return den
	}
	if !validLabel(req.Namespace) || !validLabel(req.Bot) || !validLabel(api.BotDevicePrefix+req.Bot) ||
		!validLabel(req.Device) {
		return deny(api.ReasonBadRequest, "invalid namespace, bot or device")
	}
	wgPub, err := wgkey.ParsePublic(req.WGPublicKey)
	if err != nil {
		return deny(api.ReasonBadRequest, "invalid WireGuard public key")
	}
	svcKey, ok := botServiceKey(req.Service, req.Port)
	if !ok {
		return deny(api.ReasonBadRequest, "invalid service or port")
	}
	requester := r.Header.Get(api.StatusRequesterHeader)
	if !ValidEmail(requester) {
		return deny(api.ReasonBadRequest, "X-Ztna-Requester must be a lowercase email address")
	}
	d.ns, d.bot, d.creator = req.Namespace, req.Namespace+"/"+req.Bot, requester

	if h.tickets == nil {
		return deny(api.ReasonInternal, "bot tickets are not enabled")
	}
	// The end generation goes in before the checks below: an end route that
	// runs during them bumps it, and mint refuses to store the ticket then.
	gen := h.tickets.generation(req.Namespace, req.Bot)

	botDevice := api.BotDevicePrefix + req.Bot
	entry, found := h.deps.Flags.Flags(req.Namespace, botDevice)
	if !found || !entry.BotKnown || entry.Bot != req.Bot || entry.BotAccess != api.BotAccessCreator ||
		normBotCreator(entry.BotCreator) != requester {
		return deny(api.ReasonBotAccess, "this TeknoirBot is not at Act as me")
	}
	if !computeEffective(h.deps.Policy, h.deps.Flags, req.Namespace, botDevice).Active {
		return deny(api.ReasonBotAccess, "this TeknoirBot is not active")
	}
	if strings.HasPrefix(req.Device, api.BotDevicePrefix) {
		return deny(api.ReasonBotAccess, "a TeknoirBot is not a device to open")
	}
	if eff := computeEffective(h.deps.Policy, h.deps.Flags, req.Namespace, req.Device); !eff.Active {
		return deny(eff.Reason, eff.Detail)
	}
	if h.testHookBeforeMint != nil {
		h.testHookBeforeMint()
	}
	ticket, expiresAt, err := h.tickets.mint(botTicket{
		ns: req.Namespace, bot: req.Bot, creator: requester, device: req.Device,
		serviceKey: svcKey, wgPublicKey: wgPub.Base64(),
	}, gen)
	switch {
	case errors.Is(err, errBotEnded):
		return deny(api.ReasonBotAccess, "the TeknoirBot's sessions were ended")
	case errors.Is(err, errBotTicketsFull):
		return deny(api.ReasonRateLimited, "too many bot tickets for this bot")
	case err != nil:
		h.log.Error("minting a bot ticket failed", "err", err)
		return deny(api.ReasonInternal, "internal error")
	}
	h.met.decisions.WithLabelValues(d.op, "allow", "ok").Inc()
	h.log.LogAttrs(context.Background(), slog.LevelInfo, "decision",
		slog.String("op", d.op), slog.String("decision", "allow"), slog.String("reason", "ok"),
		slog.String("ns", req.Namespace), slog.String("bot", req.Namespace+"/"+req.Bot),
		slog.String("creator", requester), slog.String("device", req.Device),
		slog.String("service", svcKey), slog.Time("expires_at", expiresAt),
		slog.String("requester", requester), slog.String("via", user), slog.String("remote", d.remote))
	writeJSON(w, http.StatusOK, &api.BotTicketResponse{Ticket: ticket, ExpiresAt: expiresAt})
	return nil
}

// handleBotEnd ends every authBot session of a bot and drops its live tickets
// (POST api.BotEndPath + "<ns>/<bot>/end"). It is idempotent, answers 200 with
// zero counts when there is nothing to end, and does the same when
// BOT_CLIENTS is off, so Backstage can call it at every lifecycle point.
func (h *Hub) handleBotEnd(w http.ResponseWriter, r *http.Request, d *dctx, user string) *denial {
	ns, bot := r.PathValue("ns"), r.PathValue("bot")
	if !validLabel(ns) || !validLabel(bot) || !validLabel(api.BotDevicePrefix+bot) {
		return deny(api.ReasonBadRequest, "invalid namespace or bot")
	}
	d.ns, d.device, d.bot = ns, api.BotDevicePrefix+bot, ns+"/"+bot
	requester := r.Header.Get(api.StatusRequesterHeader)
	if !ValidEmail(requester) {
		requester = "unknown"
	}
	// The end generation is bumped before the sessions are snapshotted below
	// (drop does it), and a create reads the generation only after admit
	// registered its session. So a create that already redeemed its ticket is
	// either in this snapshot or sees the bump after admit and is refused: no
	// session can slip between the two sets.
	tickets := 0
	if h.tickets != nil {
		tickets = h.tickets.drop(ns, bot)
	}
	ended := h.endBotSessions(h.botSessions(ns, bot), reasonBotEnd)
	if ended > 0 {
		h.met.revocations.WithLabelValues(reasonBotEnd).Inc()
	}
	h.met.decisions.WithLabelValues(d.op, "allow", "ok").Inc()
	h.log.LogAttrs(context.Background(), slog.LevelInfo, "decision",
		slog.String("op", d.op), slog.String("decision", "allow"), slog.String("reason", "ok"),
		slog.String("ns", ns), slog.String("bot", ns+"/"+bot),
		slog.Int("ended", ended), slog.Int("tickets", tickets),
		slog.String("requester", requester), slog.String("via", user), slog.String("remote", d.remote))
	writeJSON(w, http.StatusOK, &api.BotEndResponse{Ended: ended, Tickets: tickets})
	return nil
}
