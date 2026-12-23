package peer

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"path"
	"sort"
	"strings"
	"sync"
	"time"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/protocol"
	"go.entitychurch.org/entity-core-go/core/session"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// defaultTCPProfileID is the profile-id Go assigns when RegisterRemote
// stores a peer's TCP profile entity at
// system/peer/transport/{peer_id_hex}/{profile-id}. Per EXTENSION-NETWORK
// §6.5 a peer MAY publish multiple profiles of the same transport-type
// (primary, cdn-mirror, backup-relay); the SELECTION RULE among them
// is undefined — flagged for arch as E1 in CROSS-IMPL-HANDOFF §10.
// "primary" matches the cohort default while arch pins a stable rule.
const defaultTCPProfileID = "primary"

// defaultHTTPProfileID is the profile-id Go assigns when
// RegisterRemoteHTTP stores a peer's HTTP profile entity. Per PROPOSAL-
// TRANSPORT-FAMILY-LIVE-REACHABILITY-AND-SESSION-LIFECYCLE §7.3 (G1),
// HTTP MUST NOT collide with the TCP default "primary" — registering
// both transports on the same peer must produce two distinct profile
// entries, not a silent overwrite. Lex-sorts after "primary" under D-1
// so TCP remains the first-tried transport when both are published.
const defaultHTTPProfileID = "primary-http"

// defaultWSProfileID is the profile-id Go assigns when RegisterRemoteWS
// stores a peer's WebSocket profile entity. Distinct from the TCP
// "primary" and HTTP "primary-http" defaults so a single peer can
// advertise all three transports concurrently per G1 (one profile-id
// per published transport, no silent overwrite). Lex-sorts after both,
// so TCP and HTTP are tried first when multiple substrates coexist.
const defaultWSProfileID = "primary-ws"

// transportProfilePrefix returns the location-index prefix under which
// {peerID}'s transport profile entries live: system/peer/transport/{peer_id_hex}/
// Per EXTENSION-NETWORK §6.5 + v7.64 path-encoding alignment.
//
// V7.64: the path segment is the canonical content_hash hex of the peer's
// `system/peer` entity (not the Base58 PeerID). For identity-form PeerIDs
// (v7.64 default) this is a pure local computation; for SHA-256-form
// PeerIDs the helper falls back to an empty string and callers must
// route through a public_key-aware variant.
func transportProfilePrefix(peerID crypto.PeerID) string {
	h, err := types.ComputePeerIdentityHashFromPeerID(peerID)
	if err != nil {
		return ""
	}
	return "system/peer/transport/" + types.PeerIdentityHashHex(h) + "/"
}

// transportProfilePrefixForHash is the canonical form taking the already-
// derived identity hash. Use this when the caller already holds the hash
// (e.g. handshake-time from remote_identity_hash).
func transportProfilePrefixForHash(peerHash hash.Hash) string {
	return "system/peer/transport/" + types.PeerIdentityHashHex(peerHash) + "/"
}

// remoteState holds the connection pool for outbound remote-peer
// endpoints. Values are remoteEndpoint — concretely *Connection for TCP
// or *HTTPConnection for HTTP. The pool is transport-agnostic; the
// transport-specific dial path runs inside getRemoteConnection.
type remoteState struct {
	mu    sync.Mutex
	conns map[crypto.PeerID]remoteEndpoint
	// inboundConns is the V7 §6.11 reentry fallback pool: server-side
	// connections registered at handshake completion so an inbound
	// handler can originate outbound EXECUTE to the remote peer reusing
	// the SAME connection. Consulted by getRemoteConnection only when
	// transport-profile resolution fails — the dialed pool above wins
	// when both are available. See registerInboundForReentry.
	inboundConns map[crypto.PeerID]*Connection
	// preferRelay is the session-local, NEVER-published prefer-relay memo
	// (NETWORK §10.3 obligation 4 / SIGNALING §7.2): a peer whose direct-path
	// traversal failed under a §4.1 reconnect is marked here so later reconnects
	// skip the live-establishment seam and let the relay path carry it. Cleared
	// once the peer is reachable again. Local optimization only — it is a MAY and
	// affects nothing on the wire.
	preferRelay map[crypto.PeerID]bool
	// dialing is the NETWORK §10.3 obligation-5 single-flight gate: the
	// establishment currently in flight for each target peer, if any. Guarded by
	// the same mu as conns so "pool miss" and "become the leader" are one atomic
	// decision — the check-then-act race is exactly what would let two
	// establishments start. Entries are removed by the leader when it publishes
	// its result, so the map is bounded by the number of concurrently-dialing
	// peers; waiters hold the *dialGate directly and need no entry to read it.
	dialing map[crypto.PeerID]*dialGate
	// seamConsult bounds NETWORK §10.3 obligation-6 (v1.7) consultation FREQUENCY
	// of the live-establishment seam, per target peer. Obligations 4 and 5 bound the
	// retry and fan-in faces of "bounded third-party load per peer"; this is the
	// SEQUENTIAL face — a dispatch pool-miss driven by an application poll can
	// re-enter the seam without limit, and every consultation is individually
	// conformant, so §11.5 (which bounds deposits per establishment) cannot see the
	// series. After a small grace window of consecutive consultations that pool
	// nothing, further consultations for that peer are spaced by a non-decreasing
	// interval up to a cap; any connection to the peer reaching the pool clears its
	// entry (resetConsultLocked), resetting the sequence. Charged when a
	// consultation STARTS (obligation 6's MUST), so a caller that cancels mid-flight
	// is still counted for the deposit its negotiation already made at the carrier.
	// Guarded by mu; lazily created like dialing.
	seamConsult map[crypto.PeerID]*consultState
}

// consultState is one peer's §10.3 obligation-6 consultation schedule. misses
// counts consecutive dispatch consultations that pooled nothing; nextAllowed is
// the earliest wall-time the next consultation may start once the grace window is
// exhausted. Both fields are advanced only by chargeSeamConsult and cleared only by
// resetConsultLocked, both under remote.mu.
type consultState struct {
	misses      int
	nextAllowed time.Time
}

// The §10.3 obligation-6 schedule. The values are IMPLEMENTATION-DEFINED (v1.7
// leaves cap, growth curve, and grace-window size to the impl, exactly as
// obligation 5 leaves its coalescing mechanism idiomatic); these bound third-party
// consultation load without making a counterpart that becomes reachable wait more
// than one cap to be consulted again.
const (
	// defaultSeamConsultGrace is how many consecutive consultations for one peer run
	// UNSPACED before the interval engages — "a small number" (v1.7), kept low so a
	// genuinely-unreachable peer stops hammering the shared carrier within a few
	// pool-misses.
	defaultSeamConsultGrace = 3
	// defaultSeamConsultBase is the first spacing interval after the grace window;
	// it doubles per subsequent consultation up to defaultSeamConsultCap.
	defaultSeamConsultBase = 1 * time.Second
	// defaultSeamConsultCap is the ceiling on the spacing interval — a counterpart
	// that becomes reachable is consulted again at most this late (obligation 6's
	// "noticed within the cap", which binds a caller that KEEPS consulting).
	defaultSeamConsultCap = 30 * time.Second
)

// dialGate is one in-flight establishment. The leader fills conn/err and then
// closes done; every waiter reads them only after done is closed, so the close
// is the happens-before edge and no lock is needed on the result fields.
type dialGate struct {
	done chan struct{}
	conn remoteEndpoint
	err  error
}

// establishMode selects which §10.3 step-3b behavior the establishment funnel
// applies when the ordinary profile dial fails.
type establishMode int

const (
	// establishPoolOnly resolves and dials only — no §10.3 seam. Used by the
	// RELAY raw-frame path, which delivers over a transport the caller already
	// expects to exist.
	establishPoolOnly establishMode = iota
	// establishDispatch consults the §10.3 seam under the caller's own context
	// (§10 step 3b, before §10.2's store-and-forward).
	establishDispatch
	// establishReconnect is the §4.1 maintain-peer/reconnect path: the seam runs
	// CALLER-OWNED (its exchange budget must not nest with §4.1's backoff,
	// obligation 4) and the prefer-relay memo is consulted and maintained.
	establishReconnect
)

// transportTarget is the resolution result for a remote peer's
// transport profile. typeURI is the entity type URI of the chosen
// profile (TypePeerTransportTCP or TypePeerTransportHTTP); endpoint
// is the host:port (tcp) or full URL (http) extracted from the profile.
type transportTarget struct {
	typeURI  string
	endpoint string
}

// DispatchFallbackFunc is the NETWORK §10 step-4 sender-side store-and-
// forward seam per PROPOSAL-DISPATCH-FALLBACK-SEAM-SENDER-SIDE-STORE-AND-
// FORWARD (DRAFT). Consulted by remoteExecute / RemoteExecute
// / RemoteExecuteWithIncluded when getRemoteConnection fails — no live
// session, no transport profile, dial refused — AFTER the §6.11 reentry
// fallback and BEFORE returning the unreachable error.
//
// Return contract:
//
//   - (resp, true,  nil) — fallback handled the dispatch. resp surfaces
//     to the caller as the synthetic Response (typically a relay-style
//     queued-fallback status with the inner stored_at namespace).
//   - (nil,  false, nil) — fallback declined (e.g. no inbox-relay
//     declaration known, no usable home relay). Caller falls through to
//     today's local-queue/502 path; behavior is byte-identical to v1.
//   - (nil,  true,  err) — fallback attempted but failed. NETWORK never
//     silent-drops (§4.3 fail-closed); the error wraps the cause.
//
// RELAY (or any other extension) registers a fallback via
// (*Peer).SetDispatchFallback at peer-builder time. Layer-honest by
// construction: NETWORK consults a function value, never reaches into
// RELAY semantics.
type DispatchFallbackFunc func(ctx context.Context, peerID crypto.PeerID,
	uri, operation string, params entity.Entity,
	resource *types.ResourceTarget) (*handler.Response, bool, error)

// SetDispatchFallback installs the NETWORK §10 step-4 fallback seam.
// Pass nil to disable. Non-RELAY peers leave it unset and the dispatch
// ladder behaves exactly as v1 (queue/502 on unreachable).
func (p *Peer) SetDispatchFallback(fn DispatchFallbackFunc) {
	p.dispatchFallback = fn
}

// LiveEstablishFunc is the NETWORK §10.3 step-3b live-establishment seam
// (Amendment 14). Consulted by remoteExecute / RemoteExecuteWithIncluded when
// getRemoteConnection fails (no durable profile connected) and BEFORE
// dispatchFallback (§10.2 — the normative "live first, store-and-forward last"
// ordering). A traversal extension (EXTENSION-SIGNALING §7's hole punch)
// registers the policy behind this seam; peers with none leave it nil and the
// ladder is byte-identical to the pre-seam behavior.
//
// It carries a context (the §10.3 review delta this impl fed back to arch: a
// traversal "takes seconds" and a caller with no deadline is a hang — so the
// seam MUST be cancellable). It returns a CONNECTION, not a delivered result:
// on a non-nil return the ladder re-enters ordinary dispatch and the
// connection is pooled (AddRemoteConnection), so every later dispatch to that
// peer reuses it and it runs §5 keepalive — §10.3 obligations 1 and 2.
//
// Return contract:
//   - (conn, nil)  — traversal established a live transport; the ladder pools
//     and sends through it.
//   - (nil,  nil)  — no traversal path (symmetric NAT / CGNAT / not eligible);
//     the ladder falls through to dispatchFallback, then the terminal.
//   - (nil,  err)  — traversal attempted and failed; treated as (nil, nil) for
//     dispatch (fall through) — the error is for the seam's own observability.
type LiveEstablishFunc func(ctx context.Context, peerID crypto.PeerID) (*Connection, error)

// SetLiveEstablish installs the NETWORK §10.3 step-3b live-establishment seam.
// Pass nil to disable. Peers with no traversal extension leave it unset and the
// dispatch ladder behaves exactly as pre-Amendment-14 (fall straight to §10.2 /
// the terminal on a NAT'd target with no durable profile).
func (p *Peer) SetLiveEstablish(fn LiveEstablishFunc) {
	p.establishLive = fn
}

// tryEstablishLive consults the §10.3 seam and, on a live connection, pools it
// (which also begins §5 keepalive — §10.3 obligation 2) so the ladder re-enters
// ordinary dispatch and later calls reuse it. Returns nil when no seam is
// registered, the seam declines, or pooling fails — every one of which is a
// "fall through to §10.2" signal, never a hard error (traversal is best-effort;
// correctness is preserved by the store-and-forward fallback below it).
func (p *Peer) tryEstablishLive(ctx context.Context, peerID crypto.PeerID) remoteEndpoint {
	seam := p.establishLive
	if seam == nil {
		return nil
	}
	conn, err := seam(ctx, peerID)
	if err != nil || conn == nil {
		// THE OUTCOME IS UNCHANGED — still nil, still a fall-through to §10.2.
		// What changes is that the REASON is no longer discarded.
		//
		// Every live-establishment failure used to arrive here and vanish: not
		// logged, not counted, not distinguishable. That is fine while every
		// failure really is "no direct path" — and stops being fine the moment
		// a §6.3 collect policy can refuse a counterpart, because a policy
		// refusal then presents to an operator as a NAT problem and gets
		// diagnosed as one. entity-core-rust hit exactly this on their own
		// policy raise (their refusal logged at debug alongside every traversal
		// failure, driver reporting "no direct path within the deadline") and
		// fixed it; ours is currently worse, because there is no log at all.
		//
		// It is LATENT here rather than live: Go's production posture is
		// tolerant (peerwiring.DefaultTrust), so no refusal can reach this line
		// yet. It arms itself the moment that constant flips to Require, which
		// is the next step of the §6.1 flag day — so this lands before the flip
		// rather than after it.
		//
		// core/peer cannot name the §6.3 sentinel: the DAG forbids core from
		// importing ext, and ext/signaling is where that error lives. It does
		// not need to — the error's own text says which check refused, so the
		// reason travels without this layer knowing the taxonomy.
		if err != nil {
			p.debugf("live-establishment seam declined for %s: %v", peerID, err)
		}
		return nil
	}
	// Pool it as an ordinary transport (§10.3 obligation 1) and start keepalive
	// (obligation 2). AddRemoteConnection resolves the race if a connection for
	// peerID already landed, returning whichever is now pooled.
	pooled, aerr := p.AddRemoteConnection(peerID, conn)
	if aerr != nil {
		conn.Close()
		return nil
	}
	return pooled
}

// callerOwnedRetryKey marks a live-establishment consultation whose retry is owned
// by the CALLER — a §4.1 maintain-peer/reconnect continuation whose own backoff is
// the retry authority. A seam implementation reads it (CallerOwnsRetry) and makes
// exactly ONE attempt, per NETWORK §10.3 obligation 4 / SIGNALING §7.2: the punch
// attempt budget and the reconnection backoff MUST NOT nest — nesting multiplies
// load onto third-party carrier and reflector peers, which the buggy peer never
// sees locally.
type callerOwnedRetryKey struct{}

// WithCallerOwnedRetry marks ctx so a live-establishment seam consulted under it
// makes a single attempt (the caller's own loop owns retry). The §4.1 reconnect
// path (EnsureConnected) sets this; a §10 dispatch does NOT, so it spends the full
// §7.2 budget.
func WithCallerOwnedRetry(ctx context.Context) context.Context {
	return context.WithValue(ctx, callerOwnedRetryKey{}, true)
}

// CallerOwnsRetry reports whether ctx was marked by WithCallerOwnedRetry. A live-
// establishment seam implementation reads it to cap itself at one attempt.
func CallerOwnsRetry(ctx context.Context) bool {
	v, _ := ctx.Value(callerOwnedRetryKey{}).(bool)
	return v
}

// markPreferRelay records (session-local, never published) that direct-path
// traversal to peerID failed, so a later §4.1 reconnect skips the seam.
func (p *Peer) markPreferRelay(peerID crypto.PeerID) {
	p.remote.mu.Lock()
	defer p.remote.mu.Unlock()
	if p.remote.preferRelay == nil {
		p.remote.preferRelay = make(map[crypto.PeerID]bool)
	}
	p.remote.preferRelay[peerID] = true
}

// clearPreferRelay drops any prefer-relay memo for peerID — called when the peer
// is reachable again, so a future disconnect re-attempts the punch.
func (p *Peer) clearPreferRelay(peerID crypto.PeerID) {
	p.remote.mu.Lock()
	defer p.remote.mu.Unlock()
	delete(p.remote.preferRelay, peerID)
}

// prefersRelay reports whether peerID carries a prefer-relay memo this session.
func (p *Peer) prefersRelay(peerID crypto.PeerID) bool {
	p.remote.mu.Lock()
	defer p.remote.mu.Unlock()
	return p.remote.preferRelay[peerID]
}

// chargeSeamConsult applies NETWORK §10.3 obligation 6 (v1.7) to a dispatch-path
// consultation of the live-establishment seam for peerID, and reports whether the
// consultation may proceed. It is the SEQUENTIAL-face bound: the dispatch arm can be
// re-entered on every application-driven pool-miss, and without spacing each entry
// deposits a fresh negotiation at the shared carrier — every one conformant, the sum
// a denial of service.
//
// It charges at the START, not at the return — obligation 6's MUST. Advancing the
// schedule is a side effect of ALLOWING a consultation, done here before the seam is
// ever called, so a caller that abandons the consultation mid-flight is still charged
// for the deposit its negotiation has already made. (Charging at the outcome exempts
// exactly the attempts a loaded caller makes most of.)
//
// The first defaultSeamConsultGrace consecutive consultations that pool nothing run
// unspaced; after that, at most one consultation is allowed per non-decreasing
// interval up to the cap. A refusal is a "fall through to §10.2" signal, identical to
// a seam decline — never a hard error. Rate zero is bounded trivially: a peer never
// consulted has no entry, and obligation 6 is a ceiling, not a floor.
func (p *Peer) chargeSeamConsult(peerID crypto.PeerID) bool {
	now := time.Now()
	p.remote.mu.Lock()
	defer p.remote.mu.Unlock()
	if p.remote.seamConsult == nil {
		p.remote.seamConsult = make(map[crypto.PeerID]*consultState)
	}
	st := p.remote.seamConsult[peerID]
	if st == nil {
		st = &consultState{}
		p.remote.seamConsult[peerID] = st
	}
	// Past the grace window, refuse a consultation that arrives before the peer's
	// next-allowed time — this is the spacing.
	if st.misses >= defaultSeamConsultGrace && now.Before(st.nextAllowed) {
		return false
	}
	// Charge at start: count this consultation and schedule the next one now,
	// regardless of how the seam call turns out.
	st.misses++
	st.nextAllowed = now.Add(seamConsultInterval(st.misses - defaultSeamConsultGrace))
	return true
}

// resetConsultLocked clears any §10.3 obligation-6 consultation schedule for peerID.
// Called with remote.mu held from every pool-insert site: "any connection to that
// peer reaching the pool resets the sequence" (v1.7), so a counterpart that becomes
// reachable is consulted freely again — at most one cooldown after it did. delete on
// a nil map is a no-op, so it is safe before the map's first use.
func (p *Peer) resetConsultLocked(peerID crypto.PeerID) {
	delete(p.remote.seamConsult, peerID)
}

// seamConsultInterval is the obligation-6 spacing schedule: step 1 (the first
// consultation past the grace window) gets the base interval, and each subsequent
// step doubles it up to the cap. Non-decreasing and capped by construction — the two
// observable properties v1.7 requires; the exact numbers are implementation-defined.
func seamConsultInterval(step int) time.Duration {
	if step < 1 {
		step = 1
	}
	d := defaultSeamConsultBase
	for i := 1; i < step; i++ {
		d *= 2
		if d >= defaultSeamConsultCap {
			return defaultSeamConsultCap
		}
	}
	return d
}

// RegisterRemote registers a remote peer's transport address in the
// tree as a TCPProfileData entity at
// system/peer/transport/{peer_id_hex}/{profile-id}, per EXTENSION-NETWORK
// §6.5 v1.4 Amendment 2. The Go default profile-id is "primary" (see
// defaultTCPProfileID). The endpoint URL is `tcp://addr` per the
// §4.1 / D-14 single-{url} endpoint shape.
//
// addr SHOULD be a `host:port` string (e.g. "10.0.0.1:9002"). The
// scheme is prepended automatically — passing a pre-schemed value
// like "tcp://x:9002" is rejected because the cohort wire shape pins
// the scheme position.
func (p *Peer) RegisterRemote(peerID crypto.PeerID, addr string) error {
	channel, addr, err := SplitChannelAddress(addr)
	if err != nil {
		return fmt.Errorf("RegisterRemote: %w", err)
	}
	if strings.Contains(addr, "://") {
		return fmt.Errorf("RegisterRemote: addr %q already carries a scheme; pass host:port only", addr)
	}
	if channel == session.ChannelECS {
		channel = "" // absent is ecs (§4.3)
	}
	data := types.TCPProfileData{
		Channel:       channel,
		PeerID:        string(peerID),
		TransportType: "tcp",
		Endpoint:      types.TransportEndpointURL{URL: "tcp://" + addr},
		SupportedOps:  []string{types.OpExecute},
		Freshness:     "live",
		NonceRequired: true,
		CapFlow:       "both",
		AdvertisedAt:  uint64(time.Now().UnixMilli()),
	}
	ent, err := data.ToEntity()
	if err != nil {
		return fmt.Errorf("create tcp profile entity: %w", err)
	}
	h, err := p.store.Put(ent)
	if err != nil {
		return fmt.Errorf("store tcp profile entity: %w", err)
	}
	if err := p.locationIndex.Set(transportProfilePrefix(peerID)+defaultTCPProfileID, h); err != nil {
		return fmt.Errorf("bind tcp profile: %w", err)
	}
	return nil
}

// RegisterRemoteHTTP registers a remote peer's HTTP-live transport
// profile per EXTENSION-NETWORK §6.5 Amendment 3. url MUST carry an
// http:// or https:// scheme and the full POST target path (e.g.
// "https://peer.example:9003/entity"). Lives at the same
// system/peer/transport/{peer_id_hex}/{profile-id} prefix as the TCP
// profile; profile-id defaults to "primary-http" (see
// defaultHTTPProfileID). A distinct default from the TCP "primary"
// closes the G1 collision flagged in PROPOSAL-TRANSPORT-FAMILY-LIVE-
// REACHABILITY §7.3 — both transports can coexist on the same peer.
//
// Callers that need additional profiles (cdn-mirror, backup-relay)
// can drive p.LocationIndex().Set() directly with any unique profile-
// id; per D-1 "primary" is tried first, then remaining profile-ids in
// lexicographic order — "primary-http" therefore sits after "primary"
// but before "z*".
func (p *Peer) RegisterRemoteHTTP(peerID crypto.PeerID, url string) error {
	if !strings.HasPrefix(url, "http://") && !strings.HasPrefix(url, "https://") {
		return fmt.Errorf("RegisterRemoteHTTP: url %q missing http(s):// scheme", url)
	}
	data := types.HTTPProfileData{
		PeerID:        string(peerID),
		TransportType: "http",
		Endpoint:      types.TransportEndpointURL{URL: url},
		SupportedOps:  []string{types.OpExecute},
		Freshness:     "live",
		NonceRequired: true,
		CapFlow:       "both",
		AdvertisedAt:  uint64(time.Now().UnixMilli()),
	}
	ent, err := data.ToEntity()
	if err != nil {
		return fmt.Errorf("create http profile entity: %w", err)
	}
	h, err := p.store.Put(ent)
	if err != nil {
		return fmt.Errorf("store http profile entity: %w", err)
	}
	if err := p.locationIndex.Set(transportProfilePrefix(peerID)+defaultHTTPProfileID, h); err != nil {
		return fmt.Errorf("bind http profile: %w", err)
	}
	return nil
}

// RegisterRemoteWS registers a remote peer's WebSocket-live transport
// profile per EXTENSION-NETWORK §6.5.2b. url MUST carry a ws:// or
// wss:// scheme (e.g. "ws://peer.example:9004/ws"). Lives at the
// same system/peer/transport/{peer_id_hex}/{profile-id} prefix as the TCP
// and HTTP profiles; profile-id defaults to "primary-ws".
func (p *Peer) RegisterRemoteWS(peerID crypto.PeerID, url string) error {
	if !strings.HasPrefix(url, "ws://") && !strings.HasPrefix(url, "wss://") {
		return fmt.Errorf("RegisterRemoteWS: url %q missing ws(s):// scheme", url)
	}
	data := types.WebSocketProfileData{
		PeerID:        string(peerID),
		TransportType: "websocket",
		Endpoint:      types.TransportEndpointURL{URL: url},
		SupportedOps:  []string{types.OpExecute},
		Freshness:     "live",
		NonceRequired: true,
		CapFlow:       "both",
		AdvertisedAt:  uint64(time.Now().UnixMilli()),
	}
	ent, err := data.ToEntity()
	if err != nil {
		return fmt.Errorf("create ws profile entity: %w", err)
	}
	h, err := p.store.Put(ent)
	if err != nil {
		return fmt.Errorf("store ws profile entity: %w", err)
	}
	if err := p.locationIndex.Set(transportProfilePrefix(peerID)+defaultWSProfileID, h); err != nil {
		return fmt.Errorf("bind ws profile: %w", err)
	}
	return nil
}

// RemoveRemote unregisters a remote peer and closes any cached
// connection. Removes all profile entries under the per-peer
// prefix (system/peer/transport/{peer_id_hex}/*) so secondary profiles
// (cdn-mirror, backup-relay, etc.) don't linger.
func (p *Peer) RemoveRemote(peerID crypto.PeerID) {
	p.remote.mu.Lock()
	if conn, ok := p.remote.conns[peerID]; ok {
		conn.Close()
		delete(p.remote.conns, peerID)
	}
	p.remote.mu.Unlock()

	prefix := transportProfilePrefix(peerID)
	for _, e := range p.locationIndex.List(prefix) {
		p.locationIndex.Remove(e.Path)
	}
}

// AddRemoteConnection caches an established outbound connection in the
// remote pool keyed by remote peer-id. Subsequent EXECUTEs whose URI
// targets peerID reuse this connection rather than dialing fresh.
//
// Behavior follows getRemoteConnection's race-resolution pattern: if
// the pool already holds a connection for peerID, the supplied conn is
// closed and the existing one returned. The returned Connection is
// the one currently in the pool (usually conn unless a race resolved
// in favor of an existing entry).
//
// The connection must have completed PerformConnect — that is, its
// session and capability must be set. Otherwise an error is returned
// and the supplied conn is left untouched.
func (p *Peer) AddRemoteConnection(peerID crypto.PeerID, conn *Connection) (*Connection, error) {
	if conn == nil {
		return nil, fmt.Errorf("nil connection")
	}
	if conn.session == nil || conn.session.Capability == nil {
		return nil, fmt.Errorf("connection not established (PerformConnect not completed)")
	}

	p.remote.mu.Lock()
	if existing, ok := p.remote.conns[peerID]; ok {
		p.remote.mu.Unlock()
		conn.Close()
		// The pool stores remoteEndpoints polymorphically. AddRemoteConnection
		// is the TCP-specific entry point — callers expect a *Connection back.
		// If the existing entry is non-TCP (e.g. an HTTPConnection was
		// pooled first), surface that rather than silently lying about the
		// type.
		existingTCP, ok := existing.(*Connection)
		if !ok {
			return nil, fmt.Errorf("existing pool entry for %s is not *Connection (mixed transports)", peerID)
		}
		return existingTCP, nil
	}
	p.remote.conns[peerID] = conn
	p.resetConsultLocked(peerID) // §10.3 obligation 6: a pooled connection resets the sequence.
	p.remote.mu.Unlock()

	// Pool insert = liveness tracking begins (§5 keepalive, Amendment 12
	// rung 2). Outside the pool lock — startKeepalive takes keepalive.mu.
	p.startKeepalive(peerID)
	return conn, nil
}

// reciprocalGrantWait bounds how long an acceptor waits for the §6.5 (b)
// reciprocal grant before originating anyway (and failing closed). Sized to
// cover the ≈1-round-trip delivery window on a real link with slack, and
// deliberately short: the cost of waiting too long is a stalled dispatch, the
// cost of not waiting is a spurious 401 on an establishment that was about to
// work.
//
// This value is IMPLEMENTATION-LOCAL and stays that way (§11.4). The spec pins
// no bound; what it pins is a conformance-vector FLOOR — see
// ReciprocalGrantVectorFloor.
const reciprocalGrantWait = 2 * time.Second

// ReciprocalGrantVectorFloor is the minimum a §6.5 (b) conformance vector must
// allow the peer under test before declaring the reciprocal grant absent
// (arch f8f736a, Q3 ruling 2026-08-05).
//
// The distinction matters and is easy to collapse. Go's own 2s above is a
// production timeout, free to change. The floor is a property of the VECTOR:
// a vector that waits only as long as the fast implementation that wrote it
// fails a slower-but-correct peer, and reports it as a conformance failure of
// the peer rather than of the harness. So the floor is what a vector waits, and
// a vector MUST NOT tighten it to its author's own bound. Two seconds happens
// to be both here; they are not the same number and must not be merged.
const ReciprocalGrantVectorFloor = 2 * time.Second

// registerInboundForReentry caches a server-side connection in a
// secondary map keyed by remote peer-id so a handler invoked over it
// can originate outbound EXECUTEs to the remote peer reusing the SAME
// connection (V7 §6.11 reentry seam; GUIDE-CONFORMANCE §7a.2a — the
// substantive surface §10.2 verifies). Called from
// Connection.initServerSessionLocked once the server-side handshake
// completes.
//
// The registration is in a SEPARATE map (p.remote.inboundConns), NOT
// the main outbound pool (p.remote.conns). Rationale:
//   - The main pool is preferred for outbound dispatch (a real dialed
//     connection with a tree-resolved transport profile is the
//     canonical endpoint).
//   - The inbound map is the §6.11 fallback: only consulted by
//     getRemoteConnection when transport-profile resolution fails
//     (no published profile entry for the remote — the validator-as-B
//     case, where the validator has no listener).
//   - Without the split, an inbound registration would race the
//     outbound AddRemoteConnection on bidirectional peer setups
//     (TestConnection_ReentrantCrossPeerDoesNotDeadlock pre-fix) and
//     cause the second AddRemoteConnection to close its own conn
//     because the inbound already claimed the pool slot.
//
// Best-effort: a nil peer-id (handshake didn't populate one) is a
// no-op. Multiple inbound connections from the same peer overwrite —
// the newest wins, since the older inbound's serve loop will close
// the conn shortly after.
func (p *Peer) registerInboundForReentry(peerID crypto.PeerID, conn *Connection) {
	if conn == nil || peerID == "" {
		return
	}
	p.remote.mu.Lock()
	defer p.remote.mu.Unlock()
	if p.remote.inboundConns == nil {
		p.remote.inboundConns = make(map[crypto.PeerID]*Connection)
	}
	p.remote.inboundConns[peerID] = conn
	p.debugf("remote: registered inbound connection from %s for §6.11 reentry reuse", peerID)
}

// inboundForReentry returns a server-side connection from the same
// remote peer-id, if one is registered. Used by getRemoteConnection as
// the §6.11 reentry fallback when transport-profile resolution misses.
func (p *Peer) inboundForReentry(peerID crypto.PeerID) *Connection {
	p.remote.mu.Lock()
	defer p.remote.mu.Unlock()
	if p.remote.inboundConns == nil {
		return nil
	}
	return p.remote.inboundConns[peerID]
}

// unregisterInboundForReentry removes the inbound reentry registration
// for a server-side connection (called from the serve loop's deferred
// teardown). Only deletes when the registered entry is exactly conn —
// a newer inbound from the same peer-id may have already overwritten
// us, in which case the new entry must stay.
func (p *Peer) unregisterInboundForReentry(peerID crypto.PeerID, conn *Connection) {
	if conn == nil || peerID == "" {
		return
	}
	p.remote.mu.Lock()
	defer p.remote.mu.Unlock()
	if p.remote.inboundConns == nil {
		return
	}
	if existing, ok := p.remote.inboundConns[peerID]; ok && existing == conn {
		delete(p.remote.inboundConns, peerID)
	}
}

// ErrLiveHTTPFenced is a dial of a live `http` profile. Live `http` is fenced
// at go, rust and py until NETWORK's redesign (arch
// ROUTING-2026-11-16-h-entity-core-go-entity-core-keystone-the-sender-checks-only-that-the-target-minted-a-credential-and-live-http-is-fenced-at-all-three
// §2): core §4.0 runs every session over an ordered byte stream, and NETWORK
// §6.5.2c says nothing of how the binding's flights cross separate POSTs. The
// dial fails locally and nothing is sent; a remote execute reports it as
// 501 unsupported_operation.
var ErrLiveHTTPFenced = errors.New("live http is fenced: no session runs over it (core §4.0; NETWORK §6.5.2c)")

// ErrNoOpenConnection is core -I I2's refusal: a dispatch marked
// open_connection_only found no session established with its target, so
// nothing was sent and no session was begun. Callers answer it 503
// no_open_connection (§6.12). It is not a failure observation: nothing about
// the target was learned, so it writes no peer status (NETWORK §10.4).
var ErrNoOpenConnection = errors.New("no_open_connection: no session is established with the target, and a dispatch marked open_connection_only begins none (core -I)")

// noOpenConnection is ErrNoOpenConnection as the caller-side answer.
func noOpenConnection(peerID crypto.PeerID) (*handler.Response, error) {
	return handler.NewErrorResponse(503, "no_open_connection",
		"no session is established with "+string(peerID)+", and this dispatch may not begin one (open_connection_only)")
}

// openSessionTo is NETWORK §10.4's *open session*: one established with
// peerID, in either direction, that is active — not closed and not
// draining. The outbound pooled binding first (§10 step 1), else a
// full-duplex session peerID opened to us, which a marked dispatch MUST use
// (§10.4: §6.5.1b's MAY is a MUST under the mark, or two peers answer the
// same dispatch two ways). The peer's system/peer/status does not enter the
// test. Establishes nothing.
func (p *Peer) openSessionTo(ctx context.Context, peerID crypto.PeerID) remoteEndpoint {
	if ep := p.pooledRemote(peerID); ep != nil && endpointActive(ep) {
		return ep
	}
	if inbound := p.reentryEndpoint(ctx, peerID); inbound != nil && endpointActive(inbound) {
		return inbound
	}
	return nil
}

// endpointActive is a session record's `active` (core §3.13), read from the
// connection: not closed, and not draining (a draining session admits no new
// request).
func endpointActive(ep remoteEndpoint) bool {
	if ep == nil || ep.IsClosed() {
		return false
	}
	if c, ok := ep.(*Connection); ok && c.draining.Load() {
		return false
	}
	return true
}

// remoteExecute dispatches an EXECUTE to a remote peer. Resolves the
// peer's transport profile (TCP or HTTP) from the tree, gets or creates
// a pooled outbound endpoint, and sends the request through whichever
// substrate the resolution selected.
func (p *Peer) remoteExecute(ctx context.Context, uri, operation string, params entity.Entity, resource *types.ResourceTarget, async ...*protocol.AsyncDelivery) (*handler.Response, error) {
	parsed, err := entity.ParseURI(uri)
	if err != nil {
		return nil, fmt.Errorf("parse remote URI: %w", err)
	}
	peerID := crypto.PeerID(parsed.PeerID)

	conn, err := p.establishRemote(ctx, peerID, establishDispatch)
	if err != nil {
		// Under the mark, §10.2's store-and-forward is never consulted
		// (NETWORK §10.4): the refusal is the answer.
		if errors.Is(err, ErrNoOpenConnection) {
			return noOpenConnection(peerID)
		}
		if p.dispatchFallback != nil {
			if resp, ok, ferr := p.dispatchFallback(ctx, peerID, uri, operation, params, resource); ok {
				if ferr != nil {
					return nil, fmt.Errorf("dispatch_fallback for %s: %w", peerID, ferr)
				}
				return resp, nil
			}
		}
		if errors.Is(err, ErrLiveHTTPFenced) {
			return handler.NewErrorResponse(501, "unsupported_operation", err.Error())
		}
		return nil, fmt.Errorf("remote connection to %s: %w", peerID, err)
	}

	respEnv, err := conn.Execute(ctx, uri, operation, params, resource, async...)
	if err != nil {
		// Transport error on a connection we believed active (§10 step 1):
		// evict the dead conn from the pool AND demote peer liveness to
		// suspect (Amendment 12 §A1), idempotently under the no-clobber
		// guard. Also clears the §6.11 reentry entry so the next call redials
		// rather than reusing the broken conn.
		p.demotePeerOnTransportError(peerID, conn, err)
		// Under the mark the demotion stands as for any dispatch, and the
		// redispatch keeps the mark (NETWORK §10.4): it reaches step 1a, which
		// finds the session just evicted gone and refuses.
		if handler.OpenConnectionOnlyFrom(ctx) {
			return p.redispatchOpenOnly(ctx, peerID, func(ep remoteEndpoint) (entity.Envelope, error) {
				return ep.Execute(ctx, uri, operation, params, resource, async...)
			})
		}
		return nil, fmt.Errorf("remote execute to %s: %w", peerID, err)
	}
	// §5.4 adaptive suppression: a successful exchange counts as liveness,
	// so the keepalive loop skips its next idle ping.
	p.markPeerActivity(peerID)

	return decodeExecuteResponse(respEnv, p.Store(), p.LocationIndex())
}

// redispatchOpenOnly is the transport-error seam's redispatch for a dispatch
// marked open_connection_only (NETWORK §10.4, Amendment 12 §A1): once, through
// step 1a only. The failed session has been demoted and evicted, so this finds
// another open session to the target or refuses 503 no_open_connection; it
// never dials. A transport error on the redispatch is demoted as any is, and
// is the answer.
func (p *Peer) redispatchOpenOnly(ctx context.Context, peerID crypto.PeerID, send func(remoteEndpoint) (entity.Envelope, error)) (*handler.Response, error) {
	ep := p.openSessionTo(ctx, peerID)
	if ep == nil {
		return noOpenConnection(peerID)
	}
	respEnv, err := send(ep)
	if err != nil {
		p.demotePeerOnTransportError(peerID, ep, err)
		return nil, fmt.Errorf("remote execute to %s: %w", peerID, err)
	}
	p.markPeerActivity(peerID)
	return decodeExecuteResponse(respEnv, p.Store(), p.LocationIndex())
}

// SendRawFrameTo writes pre-encoded envelope bytes verbatim onto the outbound
// connection to peerID, dialing the pool if necessary. Used by the RELAY
// production dispatcher at the terminal hop (§3.1.1 / §9 / §10.4): the inner
// envelope bytes are forwarded opaquely — the relay MUST NOT decode or
// re-encode them. Returns an error wrapping "transport profile" / "dial" /
// connection-refused when the destination is unreachable; isUnreachable in
// the dispatcher translates that to relay.ErrDestinationUnreachable so the
// handler fires §6.2.1 Mode-S fallback.
//
// Transport-agnostic: TCP writes the bytes as a length-prefixed wire frame;
// HTTP-live POSTs them verbatim as the request body (the destination's
// HTTP server decodes the body as a bare ECF envelope per Amendment 3 and
// dispatches through the same path TCP uses). RELAY §3.1.1 names the
// semantic ("deliver verbatim"), never the substrate — Go follows whichever
// transport the destination's published §6.5 profile resolved to.
func (p *Peer) SendRawFrameTo(ctx context.Context, peerID crypto.PeerID, frame []byte) error {
	conn, err := p.establishRemote(ctx, peerID, establishPoolOnly)
	if err != nil {
		return fmt.Errorf("remote connection to %s: %w", peerID, err)
	}
	switch c := conn.(type) {
	case *Connection:
		if err := c.SendRawFrame(frame); err != nil {
			p.removeRemoteConnection(peerID)
			return fmt.Errorf("raw-frame send to %s (tcp): %w", peerID, err)
		}
		return nil
	default:
		return fmt.Errorf("raw-frame send to %s: unsupported transport type %T", peerID, conn)
	}
}

// RemoteExecute is the public counterpart of remoteExecute. RELAY
// production dispatcher uses it to deliver inner envelopes (§3.1.1
// terminal hop) without reaching into peer internals.
func (p *Peer) RemoteExecute(ctx context.Context, uri, operation string, params entity.Entity, resource *types.ResourceTarget) (*handler.Response, error) {
	return p.remoteExecute(ctx, uri, operation, params, resource)
}

// RemoteExecuteWithIncluded is RemoteExecute plus an extra included set.
// RELAY production dispatcher uses it to ride the opaque inner envelope
// (§9) on a forward-request to an intermediate hop — the inner entity
// keyed by its content hash MUST be included so the next relay's
// `lookupIncluded` resolves it.
func (p *Peer) RemoteExecuteWithIncluded(ctx context.Context, uri, operation string, params entity.Entity, resource *types.ResourceTarget, extras map[hash.Hash]entity.Entity) (*handler.Response, error) {
	parsed, err := entity.ParseURI(uri)
	if err != nil {
		return nil, fmt.Errorf("parse remote URI: %w", err)
	}
	peerID := crypto.PeerID(parsed.PeerID)

	conn, err := p.establishRemote(ctx, peerID, establishDispatch)
	if err != nil {
		if errors.Is(err, ErrNoOpenConnection) {
			return noOpenConnection(peerID)
		}
		if p.dispatchFallback != nil {
			if resp, ok, ferr := p.dispatchFallback(ctx, peerID, uri, operation, params, resource); ok {
				if ferr != nil {
					return nil, fmt.Errorf("dispatch_fallback for %s: %w", peerID, ferr)
				}
				return resp, nil
			}
		}
		if errors.Is(err, ErrLiveHTTPFenced) {
			return handler.NewErrorResponse(501, "unsupported_operation", err.Error())
		}
		return nil, fmt.Errorf("remote connection to %s: %w", peerID, err)
	}

	switch c := conn.(type) {
	case *Connection:
		respEnv, err := c.ExecuteWithIncluded(ctx, uri, operation, params, resource, extras)
		if err != nil {
			p.demotePeerOnTransportError(peerID, c, err)
			if handler.OpenConnectionOnlyFrom(ctx) {
				return p.redispatchOpenOnly(ctx, peerID, func(ep remoteEndpoint) (entity.Envelope, error) {
					c2, ok := ep.(*Connection)
					if !ok {
						return entity.Envelope{}, fmt.Errorf("unsupported transport type %T", ep)
					}
					return c2.ExecuteWithIncluded(ctx, uri, operation, params, resource, extras)
				})
			}
			return nil, fmt.Errorf("remote execute with included to %s (tcp): %w", peerID, err)
		}
		p.markPeerActivity(peerID)
		return decodeExecuteResponse(respEnv, p.Store(), p.LocationIndex())
	default:
		return nil, fmt.Errorf("remote execute with included to %s: unsupported transport type %T", peerID, conn)
	}
}

// reentryEndpoint is the V7 §6.11 reentry fallback (GUIDE-CONFORMANCE §7a.2a):
// when transport-profile resolution misses, check whether a server-side
// connection from the same peer-id is registered. If so, reuse it for outbound
// dispatch — the inbound conn IS the outbound seam (the validator-as-B /
// no-listener case §10.2 verifies). Returns nil when there is none.
//
// It establishes nothing — it hands back a connection the COUNTERPART dialed —
// which is why establishRemote probes it outside the obligation-5 gate: its
// bounded grant wait below would otherwise serialize concurrent originations to
// the same peer for no third-party-load benefit at all.
func (p *Peer) reentryEndpoint(ctx context.Context, peerID crypto.PeerID) *Connection {
	inbound := p.inboundForReentry(peerID)
	if inbound == nil {
		return nil
	}
	p.debugf("remote: §6.11 reentry to %s reuses inbound connection (no published transport profile)", peerID)
	// EXTENSION-SIGNALING §6.5 (b) "Delivery + timing": on a symmetric
	// rendezvous establishment our originating authority is the reciprocal
	// grant, and it lands ≈1 round trip after the channel opens. Originating in
	// that window would dispatch under the cap we minted for THEM —
	// `grantee != author`, a guaranteed 401. So gate on grant-received,
	// bounded: on expiry we fall through and let the dispatch fail closed
	// rather than block. A counterpart that never adopts the grant therefore
	// degrades to one-directional, not to a hang.
	//
	// Only on a rendezvous establishment: an ordinary dial-by-address acceptor
	// is asymmetric, expects no grant, and must not pay the wait.
	if inbound.EstablishedViaRendezvousKey() {
		if !inbound.AwaitOriginatingCapability(ctx, reciprocalGrantWait) {
			p.debugf("remote: §6.5 (b) reciprocal grant from %s not in hand within %s — originating fails closed", peerID, reciprocalGrantWait)
		}
	}
	return inbound
}

// pooledRemote returns the pooled outbound endpoint for peerID, or nil.
func (p *Peer) pooledRemote(peerID crypto.PeerID) remoteEndpoint {
	p.remote.mu.Lock()
	defer p.remote.mu.Unlock()
	return p.remote.conns[peerID]
}

// enterDialGate makes the §10.3 obligation-5 leader/waiter decision atomically
// with the §10-step-1 pool check. Exactly one of the three results is non-zero:
// a pooled connection (someone finished while we were arriving), the in-flight
// gate to await (we are a waiter), or leader=true with the gate we must publish.
func (p *Peer) enterDialGate(peerID crypto.PeerID) (remoteEndpoint, *dialGate, bool) {
	p.remote.mu.Lock()
	defer p.remote.mu.Unlock()
	if conn, ok := p.remote.conns[peerID]; ok {
		return conn, nil, false
	}
	if g, ok := p.remote.dialing[peerID]; ok {
		return nil, g, false
	}
	if p.remote.dialing == nil {
		p.remote.dialing = make(map[crypto.PeerID]*dialGate)
	}
	g := &dialGate{done: make(chan struct{})}
	p.remote.dialing[peerID] = g
	return nil, g, true
}

// leaveDialGate publishes the leader's result to every waiter and drops the map
// entry, so the gate is held for exactly one establishment and the map stays
// bounded by the number of peers being dialed right now.
func (p *Peer) leaveDialGate(peerID crypto.PeerID, g *dialGate, conn remoteEndpoint, err error) {
	p.remote.mu.Lock()
	if p.remote.dialing[peerID] == g {
		delete(p.remote.dialing, peerID)
	}
	p.remote.mu.Unlock()
	g.conn, g.err = conn, err
	close(g.done)
}

// establishRemote is the single funnel through which every §10-step-1 pool miss
// reaches a dial or the §10.3 step-3b seam, and it is where NETWORK §10.3
// obligation 5 — SINGLE-FLIGHT ESTABLISHMENT PER PEER — is enforced.
//
// At most one establishment to a given peer is in flight at a time; concurrent
// triggers coalesce onto it and await its result rather than each spawning a
// fresh one. Obligation 4 does not cover this: it bounds the RETRY axis and
// explicitly grants each standalone §10 dispatch its own budget, so N concurrent
// dispatches are N individually-conformant establishments whose SUM is the
// multiplicative third-party load the discipline exists to prevent. This is the
// FAN-IN face of the same invariant. (Found by entity-browser-rust on the WebRTC
// leg — ~470 deposits/side vs 4 — and folded as a general MUST every impl
// inherits; Go's crossing is TCP simultaneous-open, but the deposits the
// obligation counts land on the SAME shared rendezvous node either way.)
//
// Two things stay deliberately outside the gate because they establish nothing:
// a pooled hit, and the §6.11 reentry reuse (whose bounded grant wait would
// otherwise serialize concurrent originations). What is inside is the dial, the
// handshake, and the seam.
//
// Re-entrancy: the seam negotiates through the signaling node and reflector —
// different peers, hence different gates, and in Go through the coordinator's
// own client rather than this pool at all (peerwiring.Coordinator.Establish
// never re-enters getRemoteConnection). So single-flight-per-peer cannot
// deadlock its own establishment.
//
// A waiter takes the leader's outcome verbatim, including its mode: a waiter
// that wanted the seam and coalesced onto an establishPoolOnly leader gets that
// leader's failure without a seam attempt of its own. That is the obligation
// working as written — the next trigger after the gate clears is free to
// establish — not a missed escalation.
func (p *Peer) establishRemote(ctx context.Context, peerID crypto.PeerID, mode establishMode) (remoteEndpoint, error) {
	// Core -I I1, NETWORK §10 step 1a: a dispatch marked open_connection_only
	// is carried by an open session or not at all. Every road that could
	// begin one passes this funnel (dispatch, the raw-frame relay hop,
	// HeldGrant, EnsureConnected), so the mark is read here once: no dial, no
	// seam, no coalescing onto an establishment another dispatch started
	// (§10.4, obligation 5's wait).
	if handler.OpenConnectionOnlyFrom(ctx) {
		if conn := p.openSessionTo(ctx, peerID); conn != nil {
			return conn, nil
		}
		p.debugf("remote: open_connection_only — no open session to %s; nothing dialed (core -I, NETWORK §10.4)", peerID)
		return nil, fmt.Errorf("%w: %s", ErrNoOpenConnection, peerID)
	}
	if conn := p.pooledRemote(peerID); conn != nil {
		return conn, nil
	}
	if _, terr := p.resolveTransportTarget(peerID); terr != nil {
		if inbound := p.reentryEndpoint(ctx, peerID); inbound != nil {
			return inbound, nil
		}
	}

	conn, gate, leader := p.enterDialGate(peerID)
	if conn != nil {
		return conn, nil
	}
	if !leader {
		p.debugf("remote: §10.3 obligation 5 — coalescing onto the in-flight establishment to %s", peerID)
		select {
		case <-gate.done:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		if gate.conn != nil {
			return gate.conn, nil
		}
		return nil, gate.err
	}

	conn, err := p.dialOrEstablish(ctx, peerID, mode)
	p.leaveDialGate(peerID, gate, conn, err)
	return conn, err
}

// dialOrEstablish is the leader's body: the ordinary profile dial, then the
// §10.3 step-3b seam per mode. Split out so the gate in establishRemote wraps it
// whole — gating only the dial would leave N callers to fan into the seam the
// moment the dial failed, which is precisely the shape obligation 5 forbids.
func (p *Peer) dialOrEstablish(ctx context.Context, peerID crypto.PeerID, mode establishMode) (remoteEndpoint, error) {
	conn, err := p.getRemoteConnection(ctx, peerID)
	if err == nil {
		if mode == establishReconnect {
			p.clearPreferRelay(peerID)
		}
		return conn, nil
	}
	switch mode {
	case establishDispatch:
		// §10.3 step 3b — live-establishment seam, consulted BEFORE §10.2's
		// dispatch_fallback (the normative "live first, store-and-forward last"
		// ordering). On success the connection is pooled and the ladder
		// re-enters ordinary dispatch through it.
		//
		// Obligation 6 (v1.7): bound the CONSULTATION FREQUENCY. This arm is the one
		// an application poll re-enters on every pool-miss — the unbounded sequential
		// series is latent here — so a repeat consultation for the same peer is
		// spaced after a small grace window. chargeSeamConsult charges at the START
		// of a consultation (obligation 6's MUST) and, when it refuses, we fall
		// through to §10.2 exactly as a seam decline does. The reconnect arm below is
		// already rate-zero-bounded (prefer-relay memo + §4.1's own backoff) and is
		// left unchanged, per the ruling.
		if p.chargeSeamConsult(peerID) {
			if live := p.tryEstablishLive(ctx, peerID); live != nil {
				return live, nil
			}
		}
	case establishReconnect:
		// No seam registered, or this peer is memoed prefer-relay: preserve the
		// plain-dial error and fall through to the caller's backoff.
		if p.establishLive == nil || p.prefersRelay(peerID) {
			return nil, err
		}
		if live := p.tryEstablishLive(WithCallerOwnedRetry(ctx), peerID); live != nil {
			p.clearPreferRelay(peerID)
			return live, nil
		}
		// One punch attempt failed; §4.1's backoff owns the next try. Memo
		// prefer-relay so subsequent reconnects skip a punch that just proved
		// untraversable.
		p.markPreferRelay(peerID)
	}
	return nil, err
}

// getRemoteConnection returns a cached outbound endpoint or creates one.
// Branches on the resolved transport type — TCP dials a net.Conn through
// p.Connect; HTTP builds an HTTPConnection bound to the profile's URL.
// Both paths run the same HELLO/AUTHENTICATE handshake; the only
// difference is the substrate.
func (p *Peer) getRemoteConnection(ctx context.Context, peerID crypto.PeerID) (remoteEndpoint, error) {
	p.remote.mu.Lock()
	if conn, ok := p.remote.conns[peerID]; ok {
		p.remote.mu.Unlock()
		return conn, nil
	}
	p.remote.mu.Unlock()

	target, err := p.resolveTransportTarget(peerID)
	if err != nil {
		if inbound := p.reentryEndpoint(ctx, peerID); inbound != nil {
			return inbound, nil
		}
		return nil, err
	}

	var endpoint remoteEndpoint
	switch target.typeURI {
	case types.TypePeerTransportTCP:
		tcpConn, err := p.Connect(ctx, target.endpoint)
		if err != nil {
			return nil, fmt.Errorf("dial %s at %s: %w", peerID, target.endpoint, err)
		}
		tcpConn.ExpectPeer(peerID)
		if err := tcpConn.PerformConnect(ctx); err != nil {
			tcpConn.Close()
			return nil, fmt.Errorf("handshake with %s: %w", peerID, err)
		}
		endpoint = tcpConn
	case types.TypePeerTransportHTTP:
		// Fenced (arch ROUTING-2026-11-16-h §2): nothing is sent.
		return nil, fmt.Errorf("%w: %s at %s", ErrLiveHTTPFenced, peerID, target.endpoint)
	case types.TypePeerTransportWebSocket:
		wsConn, err := p.ConnectWebSocket(ctx, target.endpoint)
		if err != nil {
			return nil, fmt.Errorf("ws-dial %s at %s: %w", peerID, target.endpoint, err)
		}
		wsConn.ExpectPeer(peerID)
		if err := wsConn.PerformConnect(ctx); err != nil {
			wsConn.Close()
			return nil, fmt.Errorf("ws-handshake with %s: %w", peerID, err)
		}
		endpoint = wsConn
	default:
		return nil, fmt.Errorf("unknown transport type %q for peer %s", target.typeURI, peerID)
	}

	p.debugf("remote: connected to %s via %s at %s", peerID, target.typeURI, target.endpoint)

	// Cache the endpoint. Resolve a race with another goroutine that may
	// have completed its own dial in the meantime.
	p.remote.mu.Lock()
	if existing, ok := p.remote.conns[peerID]; ok {
		p.remote.mu.Unlock()
		endpoint.Close()
		return existing, nil
	}
	p.remote.conns[peerID] = endpoint
	p.resetConsultLocked(peerID) // §10.3 obligation 6: a pooled connection resets the sequence.
	p.remote.mu.Unlock()

	// Pool insert = liveness tracking begins: start the §5 keepalive loop
	// (Amendment 12 rung 2). Idempotent — a running loop for this peer
	// simply keeps watching the new binding.
	p.startKeepalive(peerID)

	return endpoint, nil
}

// removeRemoteConnection removes and closes a cached connection.
func (p *Peer) removeRemoteConnection(peerID crypto.PeerID) {
	p.remote.mu.Lock()
	if conn, ok := p.remote.conns[peerID]; ok {
		conn.Close()
		delete(p.remote.conns, peerID)
	}
	p.remote.mu.Unlock()
}

// EnsureConnected establishes (or reuses) the pooled outbound connection to
// peerID: pool hit returns immediately; otherwise transport-profile
// resolution → dial → §6.2 handshake → pool insert, which writes the §3.13
// connected status and starts the §5 keepalive loop. This is the
// EXTENSION-NETWORK §4.1 "connect if needed" seam the system/network
// handler's maintain-peer/reconnect operations compose on — the connect
// path is exactly the one ordinary dispatch takes, so the handler adds no
// second establish flow (§A4 discipline).
//
// When the ordinary profile-dial fails, EnsureConnected consults the §10.3
// live-establishment seam (step 3b) so a NAT'd peer can still be reached by a
// punch — marked CALLER-OWNED (WithCallerOwnedRetry). EnsureConnected is only
// reached from the §4.1 maintain-peer/reconnect continuations, whose backoff owns
// the retry loop; the seam runs a single carrier exchange per consult (SIGNALING
// §7.2 / §10.3 obligation 4 — the exchange budget and the reconnect backoff MUST
// NOT nest), and the marker carries that boundary to the seam. A session-local
// prefer-relay memo short-circuits the seam for a peer whose traversal already
// failed this session, so the loop stops re-punching an untraversable (e.g.
// symmetric-NAT) peer and lets relay carry it; the memo clears the moment the
// peer is reachable again.
//
// It is single-flight per peer (§10.3 obligation 5): concurrent maintain-peer
// continuations and dispatches racing to the same unpooled peer coalesce onto
// one establishment via establishRemote rather than each spending a coordination
// exchange against the shared node.
func (p *Peer) EnsureConnected(ctx context.Context, peerID crypto.PeerID) error {
	_, err := p.establishRemote(ctx, peerID, establishReconnect)
	return err
}

// HeldGrant connects to peerID — or reuses the connection already held — and
// returns the capability an EXECUTE on that connection presents, with the
// entities its chain verifies against: the grant peerID delivered when this
// peer connected (V7 §4.4; §6.9a.2 "the path by which a remote peer receives
// authority over the local peer's namespace"), or the connection-scoped grant
// it issued since. It is minted by peerID and names this peer, so it is
// exactly §1.4 PD-2's presented credential for a handler's outbound
// sub-dispatch to peerID. Connecting spends no handler's grant, so the
// connection comes first and the gate runs on what it delivered
// (EXTENSION-RELAY 1.8 §3.1.1). The error on a failed connection reads as the
// one RemoteExecuteWithIncluded returns, so callers classify it the same way.
func (p *Peer) HeldGrant(ctx context.Context, peerID crypto.PeerID) (entity.Entity, []entity.Entity, error) {
	conn, err := p.establishRemote(ctx, peerID, establishDispatch)
	if err != nil {
		return entity.Entity{}, nil, fmt.Errorf("remote connection to %s: %w", peerID, err)
	}
	var sess *Session
	switch c := conn.(type) {
	case *Connection:
		if cap, sup, ok := c.OriginatingCapability(); ok {
			chain := make([]entity.Entity, 0, len(sup))
			for _, e := range sup {
				chain = append(chain, e)
			}
			return cap, chain, nil
		}
		sess = c.session
	default:
		return entity.Entity{}, nil, fmt.Errorf("held grant for %s: endpoint %T carries no session grant", peerID, conn)
	}
	if sess == nil || sess.Capability == nil {
		return entity.Entity{}, nil, fmt.Errorf("held grant for %s: connection not established", peerID)
	}
	chain := make([]entity.Entity, 0, len(sess.Envelope.Included))
	for _, e := range sess.Envelope.Included {
		chain = append(chain, e)
	}
	return *sess.Capability, chain, nil
}

// IsConnected reports whether an outbound pooled connection (or a §6.11
// inbound-reentry binding) currently exists for peerID. Observational only —
// liveness truth is the system/peer/status entity.
func (p *Peer) IsConnected(peerID crypto.PeerID) bool {
	p.remote.mu.Lock()
	_, pooled := p.remote.conns[peerID]
	p.remote.mu.Unlock()
	if pooled {
		return true
	}
	return p.inboundForReentry(peerID) != nil
}

// EvictRemoteConnection drops any cached outbound connection to peerID
// and forces a fresh transport-profile resolution + dial on the next
// remote call. It is a no-op when no cached connection exists.
//
// This is impl-internal API — connection pooling is not protocol-
// normative (see ARCH-RESPONSE-RELAY-PRE-RELEASE-BATCHED-HANDOFF
// Item 2). It exists so test rigs and operators can force
// re-resolution after rotating a peer's transport profile (the
// mp2-over-HTTP fixture's primary use case).
func (p *Peer) EvictRemoteConnection(peerID crypto.PeerID) {
	p.removeRemoteConnection(peerID)
}

// closeRemoteConnections closes all cached remote connections.
func (p *Peer) closeRemoteConnections() {
	p.remote.mu.Lock()
	for id, conn := range p.remote.conns {
		conn.Close()
		delete(p.remote.conns, id)
	}
	// The inbound reentry map holds references to server-accepted
	// connections owned by the serve loop; their lifecycle is driven by
	// the listener teardown path (peer.Close cancels serveCtx) and the
	// connection's own deferred close, not by us. Drop the map entries
	// so a stopped peer doesn't keep stale references; the underlying
	// conns will be closed by the serve-loop teardown.
	for id := range p.remote.inboundConns {
		delete(p.remote.inboundConns, id)
	}
	p.remote.mu.Unlock()
}

// resolveTransportTarget walks the §6.5 transport-profile prefix for
// the given peer (system/peer/transport/{peer_id_hex}/*) and returns the
// first usable target — TCP or HTTP — for outbound dispatch.
//
// Per D-1 of PROPOSAL-TRANSPORT-FAMILY-CHUNK-C-AMENDMENTS the
// selection rule is a deterministic ordered candidate list:
//
//  1. the reserved profile-id "primary" first (if present);
//  2. then the remaining profiles sorted lexicographically by profile-id;
//  3. each attempted in order until one returns a usable target.
//
// advertised_at is NOT a selection key (D-3 informational only).
// Lexicographic profile-id is stable across every location-index
// backend. Self-publication is SHOULD (D-1); consumers MUST NOT assume
// the path exists. Legacy flat-shape entries at the old
// system/network/transport-address path are silently invisible — no
// migration shim (D-6).
//
// Both TypePeerTransportTCP and TypePeerTransportHTTP entries are
// candidates; ordering is by profile-id only (not by transport type).
// Selection-among-types under a single profile-id is forbidden by the
// store/index shape — each profile-id binds one entity. When a peer
// needs to advertise both substrates, they live under different
// profile-ids (e.g. "primary" + "secondary"). The choice of which
// transport-type maps to which profile-id is operator policy; arch's
// D-1 ruling pins lex-order, not type-precedence.
// channelPresentEmpty reports a transport record whose `channel` member is
// present and the empty string.
func channelPresentEmpty(ent entity.Entity) bool {
	var present struct {
		Channel *string `cbor:"channel"`
	}
	if err := ecf.Decode(ent.Data, &present); err != nil {
		return false
	}
	return present.Channel != nil && *present.Channel == ""
}

func (p *Peer) resolveTransportTarget(peerID crypto.PeerID) (transportTarget, error) {
	prefix := transportProfilePrefix(peerID)
	entries := p.locationIndex.List(prefix)
	if len(entries) == 0 {
		return transportTarget{}, fmt.Errorf("no transport profile for peer %s (checked %s*)", peerID, prefix)
	}

	// Q1 / arch §8.9 selection: sort by (effective priority asc,
	// profile-id lex). Effective priority comes from the loaded
	// entity's data.priority (when present) or the default rule
	// (profile-id "primary" → 0; others → 100). Loading happens
	// here so the priority field is observable during sort.
	candidates := p.collectProfileCandidates(entries)

	for _, c := range candidates {
		switch c.ent.Type {
		case types.TypePeerTransportTCP:
			data, err := types.TCPProfileDataFromEntity(c.ent)
			if err != nil {
				p.debugf("remote: %s decode failed: %v, skipping", c.entry.Path, err)
				continue
			}
			host, err := parseTCPEndpointURL(data.Endpoint.URL)
			if err != nil {
				p.debugf("remote: %s endpoint %q: %v, skipping", c.entry.Path, data.Endpoint.URL, err)
				continue
			}
			// The profile names its binding; Connect dials that one and
			// no other (§4.3), so a channel go does not dial skips the
			// profile rather than falling back to ecs.
			//
			// -41-A Z6: a present `channel: ""` is not the absent default.
			// It names no binding, so the profile is not dialed, as rust
			// and py read it (rust -30-c A-30c-2, interim until arch
			// rules). TCPProfileData.Channel decodes "" and absent alike.
			if channelPresentEmpty(c.ent) {
				p.debugf("remote: %s: channel \"\" names no binding, skipping", c.entry.Path)
				continue
			}
			if data.Channel != "" {
				host = data.Channel + "://" + host
				if _, _, err := SplitChannelAddress(host); err != nil {
					p.debugf("remote: %s: %v, skipping", c.entry.Path, err)
					continue
				}
			}
			return transportTarget{typeURI: types.TypePeerTransportTCP, endpoint: host}, nil
		case types.TypePeerTransportHTTP:
			data, err := types.HTTPProfileDataFromEntity(c.ent)
			if err != nil {
				p.debugf("remote: %s decode failed: %v, skipping", c.entry.Path, err)
				continue
			}
			if data.Endpoint.URL == "" {
				p.debugf("remote: %s empty http endpoint url, skipping", c.entry.Path)
				continue
			}
			if !strings.HasPrefix(data.Endpoint.URL, "http://") && !strings.HasPrefix(data.Endpoint.URL, "https://") {
				p.debugf("remote: %s endpoint %q missing http(s):// scheme, skipping", c.entry.Path, data.Endpoint.URL)
				continue
			}
			return transportTarget{typeURI: types.TypePeerTransportHTTP, endpoint: data.Endpoint.URL}, nil
		case types.TypePeerTransportWebSocket:
			data, err := types.WebSocketProfileDataFromEntity(c.ent)
			if err != nil {
				p.debugf("remote: %s decode failed: %v, skipping", c.entry.Path, err)
				continue
			}
			if data.Endpoint.URL == "" {
				p.debugf("remote: %s empty ws endpoint url, skipping", c.entry.Path)
				continue
			}
			if !strings.HasPrefix(data.Endpoint.URL, "ws://") && !strings.HasPrefix(data.Endpoint.URL, "wss://") {
				p.debugf("remote: %s endpoint %q missing ws(s):// scheme, skipping", c.entry.Path, data.Endpoint.URL)
				continue
			}
			return transportTarget{typeURI: types.TypePeerTransportWebSocket, endpoint: data.Endpoint.URL}, nil
		default:
			p.debugf("remote: %s has unsupported transport type %q, skipping", c.entry.Path, c.ent.Type)
			continue
		}
	}
	return transportTarget{}, fmt.Errorf("no usable transport profile for peer %s under %s* (TCP or HTTP)", peerID, prefix)
}

// profileCandidate bundles a LocationEntry with the loaded entity and
// the effective priority used for Q1 selection ordering.
type profileCandidate struct {
	entry             store.LocationEntry
	ent               entity.Entity
	profileID         string
	effectivePriority uint64
}

// collectProfileCandidates loads each entry's entity from the store,
// extracts the priority field, applies the Q1 default rule, and
// returns the candidates sorted by (effectivePriority asc, profileID
// lex). Entities missing from the store are silently skipped (logged
// in debug).
func (p *Peer) collectProfileCandidates(entries []store.LocationEntry) []profileCandidate {
	out := make([]profileCandidate, 0, len(entries))
	for _, e := range entries {
		ent, ok := p.store.Get(e.Hash)
		if !ok {
			p.debugf("remote: %s entity missing in store, skipping", e.Path)
			continue
		}
		profileID := path.Base(e.Path)
		prio := effectiveProfilePriority(ent, profileID)
		out = append(out, profileCandidate{
			entry:             e,
			ent:               ent,
			profileID:         profileID,
			effectivePriority: prio,
		})
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].effectivePriority != out[j].effectivePriority {
			return out[i].effectivePriority < out[j].effectivePriority
		}
		return out[i].profileID < out[j].profileID
	})
	return out
}

// effectiveProfilePriority returns the value used to order profile
// candidates per arch §8.9 / Q1:
//
//   - If the entity carries an explicit priority field, that value
//     wins (including explicit 0).
//   - If priority is omitted and profileID == "primary", the default
//     is 0 (reserved-name back-compat with the pre-Q1 "primary first"
//     rule).
//   - If priority is omitted and profileID is anything else, the
//     default is 100 (DNS-SRV-style "ordinary" priority).
//
// Unsupported entity types fall through to 100 (they will be skipped
// at the dispatch loop's type switch; the priority value chosen for
// them does not change selection outcomes among usable profiles).
func effectiveProfilePriority(ent entity.Entity, profileID string) uint64 {
	const (
		defaultPrimary = uint64(0)
		defaultOther   = uint64(100)
	)
	defaulted := defaultOther
	if profileID == defaultTCPProfileID {
		defaulted = defaultPrimary
	}
	switch ent.Type {
	case types.TypePeerTransportTCP:
		data, err := types.TCPProfileDataFromEntity(ent)
		if err == nil && data.Priority != nil {
			return *data.Priority
		}
	case types.TypePeerTransportHTTP:
		data, err := types.HTTPProfileDataFromEntity(ent)
		if err == nil && data.Priority != nil {
			return *data.Priority
		}
	case types.TypePeerTransportWebSocket:
		data, err := types.WebSocketProfileDataFromEntity(ent)
		if err == nil && data.Priority != nil {
			return *data.Priority
		}
	case types.TypePeerTransportHTTPPoll:
		data, err := types.HTTPPollProfileDataFromEntity(ent)
		if err == nil && data.Priority != nil {
			return *data.Priority
		}
	}
	return defaulted
}

// sortProfileEntriesD1 orders LocationEntry under the per-peer profile
// prefix per D-1: profile-id "primary" first, then remaining profile-ids
// in lexicographic order.
//
// Per arch's Q2 ruling (TRANSPORT-FAMILY-OPEN-QUESTIONS) the
// profile-id is **the final path segment**, not "the suffix after the
// caller's prefix string." The previous TrimPrefix shape was a path-
// resolution bug: callers pass a relative prefix
// (system/peer/transport/{peer_id_hex}/) but LocationIndex.List returns
// absolute paths (/{local_peer_id}/system/peer/transport/{peer_id_hex}/{id})
// per the namespacing contract — so the trim never matched and the
// "primary" special case never fired. Using path.Base derives the
// profile-id directly from the path's final segment, which is the same
// answer regardless of whether the caller's prefix is relative or
// absolute. The prefix argument is retained for API compatibility (and
// for future selection-priority work — Q1).
func sortProfileEntriesD1(entries []store.LocationEntry, prefix string) {
	_ = prefix // intentionally unused after the Q2 ruling; see comment above.
	sort.SliceStable(entries, func(i, j int) bool {
		idI := path.Base(entries[i].Path)
		idJ := path.Base(entries[j].Path)
		if idI == defaultTCPProfileID && idJ != defaultTCPProfileID {
			return true
		}
		if idJ == defaultTCPProfileID && idI != defaultTCPProfileID {
			return false
		}
		return idI < idJ
	})
}

// parseTCPEndpointURL extracts host:port from a `tcp://host:port`
// endpoint URL per §4.1 / D-14 endpoint shape. Returns an error if
// the scheme isn't tcp or the host part is empty.
func parseTCPEndpointURL(endpoint string) (string, error) {
	u, err := url.Parse(endpoint)
	if err != nil {
		return "", fmt.Errorf("parse: %w", err)
	}
	if u.Scheme != "tcp" {
		return "", fmt.Errorf("expected scheme tcp, got %q", u.Scheme)
	}
	if u.Host == "" {
		return "", fmt.Errorf("empty host")
	}
	return u.Host, nil
}

// decodeExecuteResponse converts a wire EXECUTE_RESPONSE envelope into a
// handler.Response.
//
// E4 / F64 (0.8.2.19): envelope-included ingestion is generalized to ANY
// received envelope carrying an `included` map — not just inbound EXECUTE
// (execute.go) and the connect/authenticate response (connection.go). An
// EXECUTE_RESPONSE is a received envelope: a delegate result or a re-attenuated
// cap chain arrives here, and its signatures/identities MUST land in the store
// so a later local chain-walk (MintReattenuated, VerifyChain) resolves instead
// of hitting chain_unreachable. Soft-fail on ingest error, matching the inbound
// EXECUTE and connect paths — a signature conflict must not fail an otherwise
// successful response. cs/li are nil only in unit callers that decode without a
// peer; ingestion is skipped then.
func decodeExecuteResponse(env entity.Envelope, cs store.ContentStore, li store.LocationIndex) (*handler.Response, error) {
	respData, err := types.ExecuteResponseDataFromEntity(env.Root)
	if err != nil {
		return nil, fmt.Errorf("decode execute response: %w", err)
	}

	var resultEntity entity.Entity
	if len(respData.Result) > 0 {
		if err := ecf.Decode(respData.Result, &resultEntity); err != nil {
			return nil, fmt.Errorf("decode result entity: %w", err)
		}
	}

	if cs != nil && li != nil && len(env.Included) > 0 {
		if ingestErr := protocol.IngestEnvelopeSignatures(cs, li, env.Included, env.Root.ContentHash); ingestErr != nil {
			// Soft-fail (as the inbound EXECUTE / connect-response paths do):
			// a received response envelope must not be rejected on a signature
			// ingest conflict; later chain-walks fail-closed if they needed it.
			_ = ingestErr
		}
	}

	// Convert included map from envelope format.
	included := make(map[hash.Hash]entity.Entity, len(env.Included))
	for h, ent := range env.Included {
		included[h] = ent
	}

	return &handler.Response{
		Status:   respData.Status,
		Result:   resultEntity,
		Included: included,
	}, nil
}
