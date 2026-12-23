package peer

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"go.entitychurch.org/entity-core-go/core/capability"
	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	ecerrors "go.entitychurch.org/entity-core-go/core/errors"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/protocol"
	"go.entitychurch.org/entity-core-go/core/session"
	"go.entitychurch.org/entity-core-go/core/types"
	"go.entitychurch.org/entity-core-go/core/wire"

	"github.com/fxamacker/cbor/v2"
)

// Connection wraps a net.Conn and manages wire framing and connection state.
//
// Client side (created via Peer.Connect → PerformConnect):
//   - After handshake completes, a background reader goroutine demultiplexes
//     incoming EXECUTE_RESPONSE frames by request_id into per-request response
//     channels. Multiple Execute calls may be in flight concurrently; their
//     responses are matched by request_id (V7 wire contract).
//   - writeMu serializes envelope WRITES only — cheap, just prevents byte
//     interleaving on the wire; does NOT block readers.
//   - Per-request deadlines are enforced via select+timer at the caller; the
//     connection-wide net.Conn deadline is not used after handshake.
//
// Server side (created via accept → serve):
//   - The serve() loop reads incoming frames and dispatches them concurrently
//     in worker goroutines. SendEnvelope (responses) shares writeMu with any
//     client-side Execute calls — only the byte-write phase is serialized.
//   - The server side does NOT call Execute on its own Connection; outbound
//     dispatch from inside a server-side handler uses Peer.remoteExecute which
//     resolves to the pooled CLIENT-side Connection for the destination peer.
//
// Class G / F-WB28 fix: this multiplexed design replaces the previous
// single-pending-per-pooled-connection pattern, which deadlocked under
// bidirectional symmetric load — peer A's subscription engine held the
// outbound mutex on A's pooled connection to B while waiting for B's
// response; the handler processing B's inbound (on A's server side) then
// reentered A's pooled connection to B for a cross-peer fetch, blocking on
// the same held mutex. Workbench-go's STAGE-4 round-1 surfaced this at the
// canonical 2-peer bidirectional concurrent-write shape. See the
// stage-3 claim-amendment review and the Stage 4 round-1
// coordination memo §4.
type Connection struct {
	peer      *Peer
	conn      net.Conn
	connState *protocol.ConnectionState
	session   *Session
	debugLog  *log.Logger

	// sessionMu orders the one assignment of session — on the serve
	// goroutine after an accepted handshake, or at the end of PerformConnect
	// — against Session(), which an embedder calls from any goroutine (a
	// connection table polled while connections come up). The Session is
	// built whole before it is published and never mutated after, so a
	// reader holding the pointer needs no lock. In-package reads on the
	// goroutine that assigned it read the field directly.
	sessionMu sync.RWMutex

	// writeMu serializes envelope writes on the wire (prevents byte
	// interleaving). Held briefly per write — does NOT span recv.
	writeMu sync.Mutex

	// Close synchronization. closed is read by Execute / SendEnvelope to
	// fail fast when the connection has been torn down.
	mu        sync.Mutex
	closed    bool
	closeOnce sync.Once
	// outbound records whether THIS peer initiated the connection (dialed it),
	// set in PerformConnect (the dialer-only handshake). Guarded by mu. Row 13.
	outbound bool

	// Client-side multiplexing state. Initialized via startReader after
	// PerformConnect completes; nil/closed on server-side connections that
	// never call PerformConnect.
	//
	// pending maps requestID → chan responseResult. Reader goroutine
	// LoadAndDeletes on response arrival; Execute Stores before send and
	// Deletes on early exit (timeout, ctx cancel, reader exit).
	//
	// readerDone closes when the reader goroutine exits; closeErr holds
	// the read-side error that triggered exit (or ErrConnClosed on Close).
	// Both are nil/zero on server-side connections.
	pending    sync.Map
	readerOnce sync.Once
	readerDone chan struct{}
	closeErr   error

	// Connection-scoped originating authority (PROPOSAL-SYMMETRIC-REENTRY
	// §9 Q2 precedence pin / §11.2 "Where the grant lives"). A reciprocal
	// grant minted by the counterpart for a rendezvous-established
	// connection lives HERE and nowhere else: it is establishment-scoped
	// and drop-on-disconnect, deliberately NOT written to
	// /{local}/system/peer/session/{remote}. Not persisting is the security
	// property — a stale grant reused on reconnect, without re-meeting at
	// the key, would authorize outside the establishment that justified it.
	//
	// This is a DISTINCT SLOT from the session entity's durable
	// `held_capability` (the reconnect-skip authority for dial-by-address),
	// and the two MUST NOT be conflated. The origination path consults
	// this in addition to the durable read; see Execute.
	//
	// Guarded by authMu because the grant arrives ≈1 round-trip after
	// channel-open, concurrently with any Execute already in flight.
	authMu              sync.RWMutex
	originatingCap      *entity.Entity
	originatingIncluded map[hash.Hash]entity.Entity
	viaRendezvousKey    bool
	// originatingReady closes when a grant is installed, so an origination
	// that races the ≈1-round-trip delivery window can wait on it instead of
	// dispatching under authority it does not yet hold.
	originatingReady chan struct{}
	// sessionPending is true while a session-mode inbound connection counts
	// toward the §4.10(e) unestablished bound (core post-0.8.3.25).
	// expectPeer is the peer this dial is for, and discovery an explicit
	// discovery dial's decision (§4.7 as amended by S-2; core rev 6 #6).
	expectPeer crypto.PeerID
	// establishBy is the dial's establishment deadline, set where the dial
	// started (newOutboundBy); zero for a transport handed in (ConnectVia),
	// which PerformConnect bounds from its own start.
	establishBy    time.Time
	discovery      DiscoveryDecision
	sessionPending bool
	// draining, closeSent and inflight are §4.0's two-phase close on a
	// session: draining refuses new EXECUTEs 503 session_closing; CLOSE goes
	// out once inflight (admitted, unanswered) reaches zero.
	draining  atomic.Bool
	closeSent atomic.Bool
	inflight  atomic.Int64
	// preAuth counts a session responder's bytes until establishment
	// (§4.10(g)); nil otherwise.
	preAuth *preAuthConn
	// drained records that a refused authenticate's drain ended the session
	// (serve's goroutine only).
	drained bool
}

func newConnection(p *Peer, conn net.Conn) *Connection {
	cs := protocol.NewConnectionState()
	cs.PreSession = !p.session
	return &Connection{
		peer:             p,
		conn:             conn,
		connState:        cs,
		debugLog:         p.debugLog,
		readerDone:       make(chan struct{}),
		originatingReady: make(chan struct{}),
	}
}

// IsOutbound reports whether THIS peer initiated the connection (dialed and ran
// the §6 connect handshake). A server-side (accepted) connection returns false.
// Row 13: an application can ask "did I originate this session?" — the question a
// sharing UI actually has, which Connections() loses when it merges the inbound
// and outbound lists and which IsConnected conflates with a §6.11 reentry binding.
func (c *Connection) IsOutbound() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.outbound
}

// Direction returns "outbound" when this peer dialed the connection, else
// "inbound". A stable string for surfaces that render connection direction.
func (c *Connection) Direction() string {
	if c.IsOutbound() {
		return "outbound"
	}
	return "inbound"
}

// MarkEstablishedViaRendezvousKey records that this connection was reached by
// meeting at a §3 rendezvous key (`pair` / `tag` / `secret` / `lobby`) — the
// PROPOSAL-SYMMETRIC-REENTRY §4.4 discriminator, in its rev-3 form.
//
// The test is POSITIVE and ON THE KEY: was a §3 rendezvous key mutually
// brought? A §3 key is one both peers brought independently, and §3.4's
// rendezvous-hash routing (§3.2's `pair_key` for the `pair` case) means they
// meet only if both used the same key — so the joint bringing of the key IS
// the mutual-authorization act, regardless of why either peer showed up. A
// co-occurring profile resolution does not demote it, and substrate is
// irrelevant (a punch may itself be key-established).
//
// Locally derived, NEVER wire-carried: each peer sets its own flag from its
// own establishment path. A field the counterpart sets would be the §7.4.1
// one-sided-claim failure shape. It need not be — meeting proves both brought
// the same key, so both sides classify identically by construction.
//
// This flag is the mint decision's only input: PerformConnect reads it at the
// handshake's tail and, when set, mints the reciprocal grant for the acceptor.
// It MUST therefore be set before PerformConnect runs.
func (c *Connection) MarkEstablishedViaRendezvousKey() {
	c.authMu.Lock()
	defer c.authMu.Unlock()
	c.viaRendezvousKey = true
}

// EstablishedViaRendezvousKey reports the §4.4 classification of this
// connection. False means an establishment reached by dialing a resolved
// transport endpoint (profile resolution or a direct address) — the asymmetric
// case, where §6.6's one-directional mint stands alone.
func (c *Connection) EstablishedViaRendezvousKey() bool {
	c.authMu.RLock()
	defer c.authMu.RUnlock()
	return c.viaRendezvousKey
}

// SetOriginatingCapability installs the connection-scoped originating
// authority for this connection: a capability the counterpart granted US,
// under which we may originate to them over this connection. supporting
// carries the entities the far side needs to walk the chain (the granter
// identity and the cap signature), which our own handshake `auth_included`
// does not contain.
//
// Establishment-scoped by construction: it lives on the Connection, so it dies
// with the connection and is re-granted on reconnect. Nothing writes it to the
// tree.
func (c *Connection) SetOriginatingCapability(cap entity.Entity, supporting map[hash.Hash]entity.Entity) {
	c.authMu.Lock()
	defer c.authMu.Unlock()
	first := c.originatingCap == nil
	capCopy := cap
	c.originatingCap = &capCopy
	if first && c.originatingReady != nil {
		close(c.originatingReady)
	}
	if len(supporting) == 0 {
		c.originatingIncluded = nil
		return
	}
	c.originatingIncluded = make(map[hash.Hash]entity.Entity, len(supporting))
	for h, ent := range supporting {
		c.originatingIncluded[h] = ent
	}
}

// AwaitOriginatingCapability blocks until this connection's reciprocal grant
// arrives, the bound elapses, the connection closes, or ctx is done. Reports
// whether a grant is in hand.
//
// EXTENSION-SIGNALING §6.5 (b) "Delivery + timing": the grant lands ≈1 round
// trip after the channel opens, so an acceptor that originates in that window
// has no authority yet. Origination gates on grant-received — a state
// condition, not a timer — **with a bounded wait**, and on expiry the peer
// fails closed rather than blocking. The bound is what makes a non-adopting
// counterpart (one that never sends a grant) degrade to one-directional
// instead of hanging forever.
func (c *Connection) AwaitOriginatingCapability(ctx context.Context, bound time.Duration) bool {
	if _, _, ok := c.OriginatingCapability(); ok {
		return true
	}
	timer := time.NewTimer(bound)
	defer timer.Stop()
	select {
	case <-c.originatingReady:
		return true
	case <-timer.C:
		return false
	case <-c.readerDone:
		return false
	case <-ctx.Done():
		return false
	}
}

// OriginatingCapability returns the connection-scoped originating authority
// and its supporting entities, if one has been installed.
func (c *Connection) OriginatingCapability() (entity.Entity, map[hash.Hash]entity.Entity, bool) {
	c.authMu.RLock()
	defer c.authMu.RUnlock()
	if c.originatingCap == nil {
		return entity.Entity{}, nil, false
	}
	return *c.originatingCap, c.originatingIncluded, true
}

func (c *Connection) debugf(format string, args ...any) {
	if c.debugLog != nil {
		c.debugLog.Printf(format, args...)
	}
}

// validateRecv validates all entity hashes in a received envelope. On mismatch,
// dumps full diagnostic info (data bytes, claimed vs recomputed hash, ECF hash
// input) to the debug log before returning the error.
func (c *Connection) validateRecv(label string, env entity.Envelope) error {
	if err := env.ValidateAll(); err != nil {
		if c.debugLog != nil {
			c.debugLog.Printf("[%s] hash mismatch in %s — dumping all entities:", c.conn.RemoteAddr(), label)
			c.debugLog.Printf("root:\n%s", env.Root.DiagnoseHash())
			for h, ent := range env.Included {
				c.debugLog.Printf("included[%s]:\n%s", h, ent.DiagnoseHash())
			}
		}
		return fmt.Errorf("validate %s: %w", label, err)
	}
	return nil
}

// Session returns the connection's session state: nil until the handshake
// completes, then the established session, which is never mutated after it is
// published. Safe to call from any goroutine.
func (c *Connection) Session() *Session {
	c.sessionMu.RLock()
	defer c.sessionMu.RUnlock()
	return c.session
}

// setSession publishes a fully built session.
func (c *Connection) setSession(s *Session) {
	c.sessionMu.Lock()
	c.session = s
	c.sessionMu.Unlock()
}

// ConnState returns the connection's handshake state. The pointer is fixed at
// construction, but its fields are written by the handshake on the serve
// goroutine (accepted) or in PerformConnect (dialed), unsynchronized: read
// them only from that goroutine or after the handshake has completed. From
// another goroutine, ask Session() — non-nil means established, and it carries
// the remote peer-id.
func (c *Connection) ConnState() *protocol.ConnectionState {
	return c.connState
}

// SendEnvelope writes an envelope to the connection. Serialized on writeMu
// to prevent byte interleaving — does NOT block the read side. Multiple
// goroutines may call SendEnvelope concurrently; each frame writes atomically.
//
// Wire hooks (GUIDE-INSPECTABILITY v1.1 §2.1 #7) fire post-write with the
// raw CBOR frame bytes when registered on the owning peer.
func (c *Connection) SendEnvelope(env entity.Envelope) error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()

	if len(c.peer.wireHooks) == 0 {
		return wire.WriteEnvelope(c.conn, env)
	}
	// Encode once, write, then fire the hook with the same bytes. Avoids
	// double-encode cost in the observed-peer case.
	data, err := ecf.Encode(env)
	if err != nil {
		return fmt.Errorf("encode envelope: %w", err)
	}
	if err := wire.WriteFrame(c.conn, data); err != nil {
		return err
	}
	c.fireWireHooks(WireEvent{
		Direction:   WireOutbound,
		FrameBytes:  data,
		PeerAddress: c.conn.RemoteAddr().String(),
		RequestID:   bestEffortRequestID(env.Root),
		RootType:    env.Root.Type,
		Timestamp:   time.Now(),
	})
	return nil
}

// SendRawFrame writes pre-encoded envelope bytes verbatim as a length-prefixed
// frame. Used by the RELAY OutboundDispatcher at the terminal hop (§3.1.1):
// the inner envelope is opaque to the relay (§9 / §10.4); we copy bytes onto
// the destination's inbound frame without decoding or re-encoding so the
// destination sees the source's signed envelope exactly as on a direct
// connection.
//
// Wire hooks fire post-write with the bytes themselves; the RequestID /
// RootType fields are intentionally empty because the relay MUST NOT inspect
// the inner.
func (c *Connection) SendRawFrame(data []byte) error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()

	if err := wire.WriteFrame(c.conn, data); err != nil {
		return err
	}
	if len(c.peer.wireHooks) > 0 {
		c.fireWireHooks(WireEvent{
			Direction:   WireOutbound,
			FrameBytes:  data,
			PeerAddress: c.conn.RemoteAddr().String(),
			Timestamp:   time.Now(),
		})
	}
	return nil
}

// RecvEnvelope reads and decodes an envelope from the connection.
// Hash validation is performed separately by the caller (serve, PerformConnect)
// so that diagnostic output can be produced on mismatch.
//
// After PerformConnect starts the client-side reader goroutine, callers MUST
// NOT call RecvEnvelope on a client connection — responses are demuxed
// through Execute's per-request response channels. RecvEnvelope remains
// callable from the server-side serve() loop and from PerformConnect's
// handshake phase.
//
// Wire hooks (GUIDE-INSPECTABILITY v1.1 §2.1 #7) fire post-decode with the
// raw CBOR frame bytes when registered on the owning peer.
func (c *Connection) RecvEnvelope() (entity.Envelope, error) {
	if len(c.peer.wireHooks) == 0 {
		return wire.ReadEnvelopeNoValidate(c.conn)
	}
	data, err := wire.ReadFrame(c.conn)
	if err != nil {
		return entity.Envelope{}, err
	}
	// One receive-side decode for both readers (well-formedness, then canonicity,
	// then the struct decode — see wire.DecodeFrame for why the order binds).
	env, err := wire.DecodeFrame(data)
	if err != nil {
		return env, err
	}
	c.fireWireHooks(WireEvent{
		Direction:   WireInbound,
		FrameBytes:  data,
		PeerAddress: c.conn.RemoteAddr().String(),
		RequestID:   bestEffortRequestID(env.Root),
		RootType:    env.Root.Type,
		Timestamp:   time.Now(),
	})
	return env, nil
}

// fireWireHooks invokes every registered wire hook with the event. Inline
// on the wire hot path — hooks MUST be fast.
func (c *Connection) fireWireHooks(evt WireEvent) {
	for _, h := range c.peer.wireHooks {
		h.Fn(evt)
	}
}

// Close closes the connection. Safe to call multiple times. Drains any
// pending client-side response channels with ErrConnClosed so blocked
// Execute callers unblock instead of hanging until their per-request
// deadline.
func (c *Connection) Close() error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil
	}
	c.closed = true
	c.mu.Unlock()

	c.peer.removeConnection(c)

	// Close the underlying net.Conn first — this unblocks any in-flight
	// read in the reader goroutine, which then drives pending-response
	// cleanup via closeOnce in the reader's defer. If no reader is
	// running (server-side connection or never-handshaked client), we
	// still need to drain pending — closeOnce ensures it runs exactly
	// once regardless of who gets there first.
	err := c.conn.Close()
	c.closeOnce.Do(func() {
		if c.closeErr == nil {
			c.closeErr = ErrConnClosed
		}
		c.failPending(c.closeErr)
	})
	return err
}

// ErrConnClosed is returned to in-flight Execute callers when the
// connection is closed (either by an explicit Close or by the reader
// goroutine exiting on a wire-level read error).
var ErrConnClosed = fmt.Errorf("connection closed")

// errRecvTimeout is Execute's per-request deadline firing before a response
// (§6.11(c)): the caller answers it recv_timeout (§6.12).
var errRecvTimeout = errors.New("i/o timeout")

// failPending delivers err to every registered pending response channel
// and clears the map. Idempotent — second call finds an empty map.
func (c *Connection) failPending(err error) {
	c.pending.Range(func(k, v any) bool {
		c.pending.Delete(k)
		select {
		case v.(*pendingCall).ch <- responseResult{err: err}:
		default:
			// Channel was already delivered to (race with reader);
			// nothing more to do.
		}
		return true
	})
}

// responseResult carries one demuxed response from the reader goroutine
// to a waiting Execute caller. err is non-nil for connection-level
// failures (wire read error, validation error, connection closed); env
// is the response envelope on success.
type responseResult struct {
	env entity.Envelope
	err error
}

// pendingCall is one request awaiting its response: where to deliver it, the
// name of the envelope sent (protocol.RequestName), which a signed response
// must carry as request (carried-request DRAFT 6 §3a), and the request's
// audience, which picks the key it verifies under (core -M M2).
type pendingCall struct {
	ch       chan responseResult
	request  hash.Hash
	audience string
}

// registerPending records a request awaiting its response, keyed by its
// request_id, before it is sent. Every request this peer sends and awaits
// passes here, so it is where the sender's half of D-8 holds: a request_id
// is never the empty string, which is what a refusal that read none carries
// (amendment PROPOSAL-POST-0.8.3.28 D-8).
func (c *Connection) registerPending(requestID string, env entity.Envelope) (chan responseResult, error) {
	if err := protocol.SendableRequestID(requestID); err != nil {
		return nil, err
	}
	ch := make(chan responseResult, 1)
	call := &pendingCall{ch: ch, request: protocol.RequestName(env)}
	if ed, err := types.ExecuteDataFromEntity(env.Root); err == nil {
		call.audience = ed.Audience
	}
	c.pending.Store(requestID, call)
	return ch, nil
}

// deliverResponse routes a response to the call waiting on its request_id,
// after §3a's caller test. A response that fails it is discarded and the call
// stays outstanding, ending at its own deadline if nothing valid arrives: a
// forged response must not be able to end a wait it could not answer.
func (c *Connection) deliverResponse(where string, env entity.Envelope) {
	reqID, ok := responseRequestID(env)
	if !ok {
		c.debugf("[%s] %s: response without request_id (type=%s); dropped", c.conn.RemoteAddr(), where, env.Root.Type)
		return
	}
	v, found := c.pending.Load(reqID)
	if !found {
		c.debugf("[%s] %s: orphan response request_id=%q (caller deadline likely fired)", c.conn.RemoteAddr(), where, reqID)
		return
	}
	call := v.(*pendingCall)
	var result responseResult
	if vErr := c.validateRecv("execute_response", env); vErr != nil {
		result = responseResult{err: vErr}
	} else if sErr := c.verifyResponse(env, call); sErr != nil {
		if c.peer != nil {
			c.peer.discardedResponses.Add(1)
		}
		c.debugf("[%s] %s: response to request_id=%q discarded: %v", c.conn.RemoteAddr(), where, reqID, sErr)
		return
	} else {
		result = responseResult{env: env}
	}
	if _, still := c.pending.LoadAndDelete(reqID); !still {
		return
	}
	select {
	case call.ch <- result:
	default:
	}
}

// discardResponseFrame is §3.3's "a response is never answered" (0.8.3.27,
// F125): a frame that decodes as CBOR, whose root is an EXECUTE_RESPONSE, and
// that failed the receive boundary is discarded and counted, and nothing is
// written back — a refusal of a response is a reply nobody waits for, and two
// peers answering each other's bad responses would loop. A frame that is not
// well-formed CBOR keeps §4.11's refusal. It reports whether it discarded.
func (c *Connection) discardResponseFrame(env entity.Envelope, err error, where string) bool {
	if env.Root.Type != types.TypeExecuteResponse || errors.Is(err, wire.ErrNotWellFormed) {
		return false
	}
	if c.peer != nil {
		c.peer.discardedResponses.Add(1)
	}
	c.debugf("[%s] %s: a response that fails the receive boundary is discarded, not answered: %v", c.conn.RemoteAddr(), where, err)
	return true
}

// verifyResponse is §3a's caller test: against the peer this connection
// authenticated when the request's audience is that peer, else against a
// carried system/peer that derives to the audience (core -M M2).
func (c *Connection) verifyResponse(env entity.Envelope, call *pendingCall) error {
	// An unknown identity verifies nothing: VerifyResponse then fails every
	// response.
	id, _ := c.remoteIdentity()
	return protocol.VerifyResponseForAudience(env, id, c.remotePeerID(), call.audience, call.request)
}

// remotePeerID is the peer_id this connection authenticated.
func (c *Connection) remotePeerID() crypto.PeerID {
	if c.connState == nil {
		return ""
	}
	if pid := c.connState.RemotePeerID; pid != "" {
		return pid
	}
	if c.session != nil {
		return c.session.RemotePeerID
	}
	return ""
}

// remoteIdentity is the system/peer entity of the peer this connection
// authenticated: from the store by its identity hash, else derived from an
// identity-form peer_id.
func (c *Connection) remoteIdentity() (entity.Entity, error) {
	if c.connState == nil {
		return entity.Entity{}, fmt.Errorf("no connection state")
	}
	if h := c.connState.RemoteIdentityHash; !h.IsZero() && c.peer != nil && c.peer.Store() != nil {
		if e, ok := c.peer.Store().Get(h); ok && e.Type == crypto.TypePeer {
			return e, nil
		}
	}
	pid := c.connState.RemotePeerID
	if pid == "" && c.session != nil {
		pid = c.session.RemotePeerID
	}
	pub, kt, ok := crypto.DerivePeerFromPeerID(pid)
	if !ok {
		return entity.Entity{}, fmt.Errorf("remote identity of %q not known", pid)
	}
	return types.PeerData{PublicKey: pub, KeyType: crypto.KeyTypeString(kt)}.ToEntity()
}

// startReader spawns the client-side multiplexed reader goroutine.
// Called from PerformConnect after the handshake completes; idempotent
// via readerOnce so accidental double-start is safe.
//
// The reader runs until the wire read errors (peer disconnected, framing
// error, or local Close closed the underlying net.Conn). On exit it:
//   - records the read-side error as closeErr (or ErrConnClosed if Close
//     beat it to the punch)
//   - drains pending response channels with closeErr so blocked callers
//     unblock with a meaningful error
//   - closes readerDone so any selecting caller sees the connection-gone
//     signal
func (c *Connection) startReader() {
	c.readerOnce.Do(func() {
		go c.reader()
	})
}

func (c *Connection) reader() {
	var exitErr error
	defer func() {
		c.closeOnce.Do(func() {
			if exitErr == nil {
				exitErr = ErrConnClosed
			}
			// §4.0 Close step 3: the other end's CLOSE means every request
			// outstanding here was not admitted — resendable — and this end
			// answers what it admitted and sends its own CLOSE (Close below).
			// A transport that ended otherwise is a truncation.
			peerClosed := false
			if sc, ok := c.conn.(*session.Conn); ok && sc.PeerClosed() {
				exitErr, peerClosed = ErrNotAdmitted, true
			}
			c.closeErr = exitErr
			c.failPending(exitErr)
			if peerClosed {
				// Originate nothing new and send our own CLOSE: the
				// transport ends once both sides have sent and received one.
				go func() { _ = c.Close() }()
			}
		})
		close(c.readerDone)
	}()

	// §6.11(b) dialer-side reentry needs the same bounded concurrency the
	// server-side serve loop uses: an inbound EXECUTE runs a handler, and a
	// slow handler must not stall the reader that demuxes our own responses.
	sem := make(chan struct{}, maxConcurrentHandlers)

	for {
		// RecvEnvelope, not wire.ReadEnvelopeNoValidate: the same read and
		// decode, and the wire hooks fire on every frame the dialing end
		// reads (GUIDE-INSPECTABILITY §2.1 #7). Until 2026-12-10 they fired
		// on this end's handshake frames only, so a response the reader went
		// on to discard (§3.3) was invisible to the tap.
		env, err := c.RecvEnvelope()
		if err != nil {
			// §4.11 (0.8.2.25) on the dialer-side reentry seam: a WHOLE frame
			// that will not decode must not tear down the reader — doing so would
			// fail every in-flight response awaiting demux here (§4.9(c)). Emit a
			// best-effort 400 invalid_request coded frame and keep reading. Any
			// other read error is a genuine transport break: exit as before.
			if errors.Is(err, ecerrors.ErrNonCanonicalECF) {
				// §1.11/§9.2/§6.3 (0.8.3.23): well-formed but non-canonical frame
				// (tag at any position, non-minimal/indefinite/mis-ordered/duplicate/
				// non-shortest). 400 non_canonical_ecf; keep reading (stream
				// synchronized). Checked before the undecodable arm — distinct code.
				if c.discardResponseFrame(env, err, "reader") {
					continue
				}
				c.debugf("[%s] reader: pre-admission refusal of non-canonical frame: %v", c.conn.RemoteAddr(), err)
				if respEnv, berr := c.decodeRefusal(env.Root, err); berr == nil {
					_ = c.SendEnvelope(respEnv)
				}
				continue
			}
			if errors.Is(err, ecerrors.ErrEnvelopeDecode) {
				if c.discardResponseFrame(env, err, "reader") {
					continue
				}
				c.debugf("[%s] reader: pre-admission refusal of un-decodable frame: %v", c.conn.RemoteAddr(), err)
				if respEnv, berr := c.undecodableRefusal(env.Root, err); berr == nil {
					_ = c.SendEnvelope(respEnv)
				}
				if c.refusedFirstAuthenticate() {
					return
				}
				continue
			}
			exitErr = fmt.Errorf("connection read: %w", err)
			return
		}

		// V7 §6.11(b) — DIALER-SIDE reentry. Not every inbound frame on an
		// outbound connection is a response to something we sent: the
		// counterpart may ORIGINATE to us over this same channel. That is the
		// whole point of EXTENSION-SIGNALING §6.5 (b) — after a symmetric
		// rendezvous establishment the acceptor holds a reciprocal grant and
		// may dispatch to us spontaneously.
		//
		// Without this branch the frame fell through to the response demux,
		// found no pending waiter, and was dropped as an "orphan response" —
		// so the acceptor's authority was real and its dispatch still timed
		// out. Authority without a serving path is not reach-back.
		//
		// Server-side connections have always served both directions (see
		// serve()); this is the missing dialer-side half. Responses we write
		// here share writeMu with our own outbound Executes, so they
		// interleave safely, and request_id correlates each one.
		if env.Root.Type == types.TypeExecute {
			// §4.0 Close on the dialed end too: a draining session admits
			// nothing new, and what it admits is counted, so BeginDrain sends
			// CLOSE only after it is answered. Until 2026-12-11 this branch did
			// neither, so a drain of a connection this peer dialed (NETWORK
			// close, N-16) sent CLOSE over reentry requests still running.
			if c.refuseWhileDraining(env) {
				continue
			}
			if vErr := c.validateRecv("inbound execute", env); vErr != nil {
				c.inflight.Add(-1)
				c.debugf("[%s] reader: inbound EXECUTE failed validation: %v", c.conn.RemoteAddr(), vErr)
				// N4 (0.8.2.24 §1): decode-boundary refusal of a reach-back
				// EXECUTE — the root decoded as a valid EXECUTE so the request_id
				// correlates; emit the coded frame rather than dropping silently.
				// This dialer-side reader keeps the connection (its own choice per
				// N4); it does not close.
				if respEnv, berr := c.decodeRefusal(env.Root, vErr); berr == nil {
					_ = c.SendEnvelope(respEnv)
				}
				continue
			}
			select {
			case sem <- struct{}{}:
			default:
				// Saturated: drop rather than grow the reader's backlog. The
				// originator's per-request deadline surfaces it.
				c.inflight.Add(-1)
				c.debugf("[%s] reader: inbound EXECUTE dropped — dispatch pool saturated", c.conn.RemoteAddr())
				continue
			}
			go func(env entity.Envelope) {
				defer c.inflight.Add(-1)
				defer func() { <-sem }()
				respEnv, dErr := c.peer.dispatcher.DispatchEnvelope(context.Background(), env, c.connState)
				if dErr != nil {
					c.debugf("[%s] reader: inbound EXECUTE dispatch error: %v", c.conn.RemoteAddr(), dErr)
					return
				}
				if sErr := c.SendEnvelope(respEnv); sErr != nil {
					c.debugf("[%s] reader: inbound EXECUTE response send error: %v", c.conn.RemoteAddr(), sErr)
					return
				}
				// EXTENSION-NETWORK §5.0/§5.4: an inbound request we answered on
				// this DIALED connection — including the acceptor's keepalive
				// ping — is a successful exchange, so it is activity for our §5.4
				// loop watching this peer, mirroring the serve-loop stamp. With
				// both ends running a loop (1.12), this is what lets the end that
				// RECEIVES pings stay silent while the other keeps its cadence
				// (our own pings are excluded from suppression — GO-K1), so the
				// pair desynchronizes to ~one ping per interval regardless of who
				// dialed.
				if c.peer != nil && c.connState != nil && c.connState.RemotePeerID != "" {
					c.peer.markPeerActivity(c.connState.RemotePeerID)
				}
			}(env)
			continue
		}

		c.deliverResponse("reader", env)
	}
}

// responseRequestID extracts the request_id from an EXECUTE_RESPONSE
// envelope. Returns ("", false) if the root entity isn't a recognizable
// response shape — the caller logs and drops.
func responseRequestID(env entity.Envelope) (string, bool) {
	respData, err := types.ExecuteResponseDataFromEntity(env.Root)
	if err != nil {
		return "", false
	}
	if respData.RequestID == "" {
		return "", false
	}
	return respData.RequestID, true
}

// IsClosed reports whether the connection has been closed (either via an
// explicit Close call or because the reader goroutine exited on a
// wire-level read error). Safe to call concurrently.
func (c *Connection) IsClosed() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.closed
}

// RemoteAddr returns the remote address.
func (c *Connection) RemoteAddr() net.Addr {
	return c.conn.RemoteAddr()
}

// maxConcurrentHandlers bounds the number of in-flight inbound dispatches per
// connection. Holds the work in a buffered semaphore so a slow handler can't
// unbounded-queue inbound frames.
const maxConcurrentHandlers = 64

// serve handles incoming messages on a server-side connection.
//
// Frames received before the handshake completes (HELLO, AUTHENTICATE) are
// dispatched synchronously — they mutate connState and the protocol requires
// strict ordering. Once connState.Completed is true, subsequent frames are
// dispatched in worker goroutines so a long-running handler can't block the
// read loop. SendEnvelope is mutex-serialized, so concurrent worker responses
// interleave safely on the wire; the request_id field correlates each EXECUTE
// to its EXECUTE_RESPONSE so out-of-order replies are demuxed by the caller.
//
// This unblocks bidirectional P2P where each side dispatches outbound EXECUTEs
// from inside a handler — previously the symmetric case deadlocked because each
// side's serve loop couldn't read the other's outbound while busy in its own
// handler. See the workbench persistence-feedback review, Finding 9b.
func (c *Connection) serve(ctx context.Context) {
	var wg sync.WaitGroup
	defer func() {
		wg.Wait() // let in-flight handlers finish writing responses
		// Unregister §6.11 reentry inbound entry if one was registered
		// during this connection's lifetime. Idempotent and only deletes
		// when the registered entry is THIS connection (a newer inbound
		// from the same peer-id may have overwritten us first).
		if c.peer != nil && c.connState != nil && c.connState.RemotePeerID != "" {
			c.peer.unregisterInboundForReentry(c.connState.RemotePeerID, c)
		}
		c.debugf("[%s] connection closed", c.conn.RemoteAddr())
		// §4.2, §4.10(e)–(h): a responder's session that ends before
		// establishment, other than by a refused authenticate's drain, ends
		// with no byte — Close would send a CLOSE (keystone K-02b-6: 19 bytes
		// on an authenticate past (g)).
		if c.preAuth != nil && !c.drained {
			c.endBeforeEstablishment()
		}
		c.establishedOrGone()
		c.Close()
	}()

	sem := make(chan struct{}, maxConcurrentHandlers)

	for {
		select {
		case <-ctx.Done():
			return
		default:
		}

		env, err := c.RecvEnvelope()
		if c.firstFramePastG() {
			// §4.10(g), counted to the end of this frame: before establishment
			// a bound reached ends the session with no byte, whatever the frame.
			c.debugf("[%s] session: §4.10(g) pre-establishment size bound (%d bytes) passed by the first frame; ending the session with no byte", c.conn.RemoteAddr(), maxPreEstablishment)
			c.endNoByte()
			return
		}
		if err != nil {
			c.debugf("[%s] recv error: %v", c.conn.RemoteAddr(), err)
			// §4.11 (0.8.2.25) — the pre-admission refusal class. Each arm puts
			// a coded frame on the wire before any close; a bare close and a
			// silent drop are two distinct non-conformances (§1 relay). The
			// classification is a pure function so every arm — including the
			// transport-break arm that must NOT emit — is unit-teeth'd.
			switch classifyRecvError(err) {
			case dispOversizeClose:
				// -41-B G1 (go -30-c P5): before establishment nothing past the
				// prefix was read, so the frame is not known to be an
				// authenticate: no byte.
				if c.silentBeforeEstablishment(entity.Envelope{}) {
					return
				}
				// §4.10(a): oversize rejected at the length prefix (nothing past
				// the prefix was read), so no request_id to correlate. Best-effort
				// 413 coded frame. The prefix completed, so the stream is
				// synchronized once the declared body is past: §4.11 makes the
				// close a choice, and with an admitted request in flight forbids
				// it. Skip the body unbuffered and keep serving; only a stream
				// that ends inside it closes (keystone -08-e G-K08e-2).
				if respEnv, perr := c.signRefusal(hash.Hash{})(buildPayloadTooLargeResponse()); perr == nil {
					_ = c.SendEnvelope(respEnv)
				}
				if n, ok := wire.DeclaredOversize(err); ok {
					if _, derr := io.CopyN(io.Discard, c.conn, int64(n)); derr == nil {
						continue
					}
				}
				return
			case dispUndecodableContinue:
				// Framing / un-parseable / non-canonical CBOR: a WHOLE frame was
				// read (stream still synchronized on the next boundary) but did
				// not decode into an Envelope. 400 invalid_request, and KEEP the
				// connection — §4.9(c) forbids destroying admitted in-flight
				// requests on a multiplexed connection over one bad frame.
				//
				// -41-B G1 (DRAFT 6): a frame refused for its nesting depth
				// before establishment ends the session with no byte, even an
				// authenticate — depth is judged before uri and operation can
				// be read, so a coded answer would depend on how far a decoder
				// had got.
				if wire.ExceedsNestingBound(err) && c.endBeforeEstablishment() {
					c.debugf("[%s] session: a frame past the nesting bound before establishment; ending the session with no byte (-41-B G1)", c.conn.RemoteAddr())
					return
				}
				if c.silentBeforeEstablishment(env) {
					c.debugf("[%s] session: an undecodable non-authenticate frame before establishment; ending the session with no byte (-41-B G1)", c.conn.RemoteAddr())
					return
				}
				if c.discardResponseFrame(env, err, "serve") {
					continue
				}
				if respEnv, berr := c.undecodableRefusal(env.Root, err); berr == nil {
					_ = c.SendEnvelope(respEnv)
				}
				if c.refusedFirstAuthenticate() {
					return
				}
				continue
			case dispTruncatedClose:
				if c.silentBeforeEstablishment(entity.Envelope{}) {
					return // -41-B G1: bytes that do not decode, before establishment
				}
				// §4.11's framing row: "a frame cut by a CLOSE is §4.0's
				// malformed message and ends the session with no byte" (a2-close).
				// session.Conn turns the CLOSE into io.EOF, which io.ReadFull
				// reports as ErrUnexpectedEOF, the same error a transport that
				// ended mid-frame gives; PeerClosed tells them apart. Abort sends
				// nothing, our CLOSE included. A transport that ended mid-frame
				// (a2-end) is owed the coded 400 below.
				if sc, ok := c.conn.(*session.Conn); ok && sc.PeerClosed() {
					c.debugf("[%s] session: a frame cut by the peer's CLOSE; ending the session with no byte (§4.11, §4.0)", c.conn.RemoteAddr())
					sc.Abort()
					return
				}
				// A truncated frame (io.ErrUnexpectedEOF): the framing population
				// of §4.11 too, but the stream is now misaligned, so the close is
				// forced (SA-PY-62). Best-effort 400 invalid_request, then close.
				if respEnv, berr := c.signRefusal(hash.Hash{})(buildInvalidRequestResponse("",
					"truncated frame (§4.11 pre-admission refusal)")); berr == nil {
					_ = c.SendEnvelope(respEnv)
				}
				return
			case dispNonCanonicalContinue:
				// §1.11/§9.2/§6.3 (0.8.3.23): a WHOLE frame was read that is
				// well-formed CBOR but NOT canonical ECF — a CBOR tag at any
				// position (envelope wrapper included), or a non-minimal / indefinite
				// / mis-ordered / duplicate / non-shortest encoding. 400
				// non_canonical_ecf, and KEEP the connection (the stream is
				// synchronized on the next boundary; §4.9(c) forbids destroying
				// admitted in-flight work over one bad frame). request_id is
				// best-effort — a wrapper-level fault may leave the root unreadable.
				if c.silentBeforeEstablishment(env) {
					return // -41-B G1: only an authenticate is answered before establishment
				}
				if c.discardResponseFrame(env, err, "serve") {
					continue
				}
				if respEnv, berr := c.decodeRefusal(env.Root, err); berr == nil {
					_ = c.SendEnvelope(respEnv)
				}
				if c.refusedFirstAuthenticate() {
					return
				}
				continue
			default: // dispSilentClose
				// A clean io.EOF at a frame boundary (ordinary disconnect) or a
				// genuine transport break (reset, broken pipe, deadline, cancel).
				// Neither is a §4.11 refusal — close silently, do NOT emit a 400
				// at a socket that is already gone (rust ROUTING-2026-09-15-d §1).
				return
			}
		}
		c.debugf("[%s] <- envelope root_type=%s", c.conn.RemoteAddr(), env.Root.Type)
		if err := c.validateRecv("incoming", env); err != nil {
			c.debugf("[%s] %v", c.conn.RemoteAddr(), err)
			if c.silentBeforeEstablishment(env) {
				c.debugf("[%s] session: a non-authenticate frame failing the boundary before establishment; ending the session with no byte (-41-B G1)", c.conn.RemoteAddr())
				return
			}
			if c.discardResponseFrame(env, err, "serve") {
				continue
			}
			// N4 (0.8.2.24 §1): a decode-boundary refusal MUST put a coded frame
			// on the wire before the close — correlated by request_id where the
			// root still decodes (the mis-keyed-included forgery case: only an
			// included entry is bad, the root is a valid EXECUTE), else a
			// best-effort empty-id frame. A bare close (the pre-N4 behaviour) is
			// non-conformant.
			if respEnv, berr := c.decodeRefusal(env.Root, err); berr == nil {
				_ = c.SendEnvelope(respEnv)
			}
			if c.refusedFirstAuthenticate() {
				return
			}
			// 0.8.2.29 item B (ROUTING-2026-09-16-j): EVERY validateRecv failure at
			// this point is whole-decoded — RecvEnvelope already succeeded, so
			// ecf.Decode passed and ValidateAll then found the fault (a CBOR tag
			// §6.3, a root-entity-hash self-inconsistency, or a mis-keyed included
			// entry). The length prefix completed and the stream is synchronized on
			// the next frame boundary, so the cause of the refusal says nothing
			// about our ability to read the next frame. §4.9(c) owes every admitted
			// in-flight request a response and §4.10 forbids degrading service to
			// them, so on a multiplexed connection the peer MUST NOT close — CONTINUE
			// on ALL of them, matching the pre-admission undecodable arm, the
			// dialer-side reader, and entity-core-{rust,py}. This binds every
			// whole-decoded member of the class identically; the earlier per-cause
			// split (close on hash/key-binding, continue on tag) inferred a
			// disposition from N4's CODE fold, which pinned no disposition. The only
			// forced close is a DESYNCHRONIZED stream (truncated/oversize), handled
			// in the classifyRecvError switch above — never here.
			continue
		}

		// Handshake frames mutate connState and require strict ordering.
		if !c.connState.Completed {
			// Core post-0.8.3.25 S-2: before establishment the only frame a
			// session responder accepts is authenticate; anything else ends
			// the session with no frame.
			if c.connState.SessionBinding != nil && !isSessionAuthenticate(env) {
				c.debugf("[%s] session: a %s before authenticate; ending the session with no byte", c.conn.RemoteAddr(), env.Root.Type)
				c.endNoByte() // -41-B G1: "with no frame" is no byte, no CLOSE
				return
			}
			respEnv, err := c.peer.dispatcher.DispatchEnvelope(ctx, env, c.connState)
			if err != nil {
				c.debugf("[%s] dispatch error: %v", c.conn.RemoteAddr(), err)
				continue
			}
			c.debugf("[%s] -> response root_type=%s", c.conn.RemoteAddr(), respEnv.Root.Type)
			if err := c.SendEnvelope(respEnv); err != nil {
				c.debugf("[%s] send error: %v", c.conn.RemoteAddr(), err)
				return
			}
			// V7 §6.11 reentry seam: once handshake completes, register the
			// inbound connection as the pooled outbound endpoint for the
			// remote peer-id. Any handler invoked over this connection that
			// originates outbound EXECUTE to the remote peer will then reuse
			// THIS connection (the substantive surface §10.2 / GUIDE-
			// CONFORMANCE §7a.2a verifies). Without this, outbound dispatch
			// requires a published transport profile + fresh dial — which the
			// validator-as-B case doesn't have (no listener).
			//
			// Idempotent on second post-handshake frame via session-nil check.
			if c.connState.Completed && c.session == nil {
				c.initServerSessionLocked()
			}
			if c.connState.SessionBinding != nil {
				if !c.connState.Completed {
					// A refused authenticate is answered, then the session
					// closes; EXECUTEs pipelined behind it are discarded —
					// neither admitted, recorded nor answered (S-2, rev 4).
					// §4.2: the responder drains, then closes, so the refusal
					// is not lost to a reset (-42-A DRAFT 3 P4-b).
					c.drainRefused()
					return
				}
				_ = c.conn.SetDeadline(time.Time{}) // §4.10(f) met
				c.establishedOrGone()
				// S-4: the initiator's grant, carried in its authenticate,
				// is what this peer originates with on the session.
				if g := c.connState.HeldGrant; g != nil {
					c.SetOriginatingCapability(*g, c.connState.HeldGrantSupporting)
				}
			}
			continue
		}

		// Post-handshake: EXECUTE_RESPONSE frames route to the per-request
		// pending map (so Connection.Execute over the SAME connection — the
		// §6.11 reentry path — can demux its responses); EXECUTE frames
		// dispatch concurrently as before.
		if env.Root.Type == types.TypeExecuteResponse {
			c.routeServerResponse(env)
			continue
		}

		// EXTENSION-SIGNALING §6.5 (b): an inbound reciprocal grant carries the
		// capability the dialer minted FOR US, which is what gives this
		// acceptor authority to originate back over this same channel.
		//
		// It is intercepted here rather than dispatched because it carries no
		// author, capability or signature of its own — it CANNOT, since it
		// arrives before any authority relationship exists that would cover a
		// deposit handler, and §4.4's default connection grants do not reach
		// one. It self-verifies instead, through the granter signature
		// enclosed in the frame. (This is a departure from the folded
		// carriage sentence; see docs/validation/spec-issues/.)
		//
		// Best-effort by design: a malformed or mis-granted frame is logged
		// and dropped, leaving us without originating authority — the
		// pre-adoption state — and never breaks the connection.
		if protocol.IsReentryGrant(env) {
			c.acceptReciprocalGrant(env)
			continue
		}

		// §3.3 / §4.11 (0.8.2.25): a post-handshake frame whose root entity is
		// neither EXECUTE nor EXECUTE_RESPONSE (the reentry grant, handled just
		// above, is the one other admissible shape) is a pre-admission refusal.
		// 400 invalid_request with a coded frame — the pre-N4 corpus mandated a
		// bare close here, and §4.11 replaces that: a bare close is
		// indistinguishable from a network fault and, on a multiplexed
		// connection, destroys unrelated admitted requests. The frame decoded
		// whole so the stream is synchronized; keep the connection (§4.9(c)).
		if env.Root.Type != types.TypeExecute {
			c.debugf("[%s] pre-admission refusal: unexpected root type %q", c.conn.RemoteAddr(), env.Root.Type)
			if respEnv, berr := c.signRefusal(protocol.RequestName(env))(buildInvalidRequestResponse(bestEffortRequestID(env.Root),
				"root entity is neither EXECUTE nor EXECUTE_RESPONSE (§3.3 pre-admission refusal)")); berr == nil {
				_ = c.SendEnvelope(respEnv)
			}
			continue
		}

		// EXTENSION-NETWORK §5.0 (1.16, PROPOSAL-THE-ACCEPTING-END-WAITS-FOR-A-PING):
		// the accepting end opens its §5.4 keepalive gate only once the initiator
		// has shown it serves inbound requests on this connection — by sending a
		// connect:ping of its own. An inbound ping is that one admissible evidence
		// ("every end that implements this extension serves pings"). Until it
		// arrives, this end detects loss by transport failure alone, and it sends a
		// client-style initiator (one that handshakes and never pings) NO frame —
		// the unsolicited-request hazard core §4.1 names. startKeepalive is
		// idempotent, so a dialer we both dialed and accepted (loop already up via
		// remote.go) is unaffected. The earlier unconditional start at
		// initServerSessionLocked was the struck reading: it gated on a registration
		// made for every accepted connection, so the gate was always open.
		if protocol.IsConnectPing(env) && c.peer != nil && c.connState != nil && c.connState.RemotePeerID != "" {
			c.peer.startKeepalive(c.connState.RemotePeerID)
		}

		// §4.0 Close (core post-0.8.3.25 S-1): a draining peer admits
		// nothing new — an EXECUTE is refused 503 session_closing (not
		// admitted; its sender resends it elsewhere) — and after its CLOSE it
		// reads and discards every EXECUTE without admitting or recording it.
		// §4.0 Close (core post-0.8.3.25 S-1): a draining peer admits nothing
		// new, and what it admits is counted so the drain waits for its
		// answer. Only an EXECUTE reaches here (the refusal above).
		if c.refuseWhileDraining(env) {
			continue
		}

		// Post-handshake: dispatch concurrently. Acquire a slot or abort on
		// shutdown rather than queueing more reads behind a saturated pool.
		select {
		case sem <- struct{}{}:
		case <-ctx.Done():
			c.inflight.Add(-1)
			return
		}
		wg.Add(1)
		go func(env entity.Envelope) {
			defer wg.Done()
			defer func() { <-sem }()
			defer c.inflight.Add(-1)

			respEnv, err := c.peer.dispatcher.DispatchEnvelope(ctx, env, c.connState)
			if err != nil {
				c.debugf("[%s] dispatch error: %v", c.conn.RemoteAddr(), err)
				return
			}
			c.debugf("[%s] -> response root_type=%s", c.conn.RemoteAddr(), respEnv.Root.Type)
			if err := c.SendEnvelope(respEnv); err != nil {
				c.debugf("[%s] send error: %v", c.conn.RemoteAddr(), err)
				// Don't tear down the connection here — the read loop will
				// surface a recv error if the link is actually broken.
				return
			}
			// EXTENSION-NETWORK §5.0/§5.4 adaptive suppression: an inbound
			// request we answered on this connection — INCLUDING a keepalive
			// ping — is a successful exchange, so it is activity for the §5.4
			// loop watching this peer. The loop then stays silent while the far
			// end keeps pinging (the loop's OWN pings are not activity), which is
			// how two both-ends loops desynchronize to ~one ping per interval.
			if c.peer != nil && c.connState != nil && c.connState.RemotePeerID != "" {
				c.peer.markPeerActivity(c.connState.RemotePeerID)
			}
		}(env)
	}
}

// acceptReciprocalGrant validates an inbound §6.5 (b) reciprocal grant and
// installs it as this connection's originating authority. Acceptor side only.
//
// The granter is checked against the peer we AUTHENTICATED on this connection,
// not against anything the frame claims — a grant from any other granter is
// both useless (the far side roots the chain at its own identity) and
// dishonest to store.
func (c *Connection) acceptReciprocalGrant(env entity.Envelope) {
	if c.connState == nil || c.connState.RemotePeerID == "" {
		c.debugf("[%s] §6.5 reentry-grant before authentication — dropped", c.conn.RemoteAddr())
		return
	}
	remoteIdentityHash, err := protocol.ResolveRemoteIdentityHash(c.connState.RemotePeerID, nil)
	if err != nil {
		c.debugf("[%s] §6.5 reentry-grant: remote identity hash underivable: %v", c.conn.RemoteAddr(), err)
		return
	}
	cap, supporting, err := protocol.AcceptReentryGrant(env, remoteIdentityHash)
	if err != nil {
		c.debugf("[%s] §6.5 reentry-grant dropped: %v", c.conn.RemoteAddr(), err)
		return
	}
	c.SetOriginatingCapability(cap, supporting)
	c.debugf("[%s] §6.5 accepted reciprocal reentry grant — we may now originate to %s",
		c.conn.RemoteAddr(), c.connState.RemotePeerID)
}

// initServerSessionLocked initializes c.session on the server side once
// the handshake completes. It mirrors the client-side initialization at
// the end of PerformConnect, using state populated by the connect
// dispatcher (cs.RemotePeerID / cs.GrantedCapability) on the same
// connection. Also registers the connection in the outbound endpoint
// pool keyed by remote peer-id so V7 §6.11 reentry-from-this-connection
// reuses it for outbound dispatch (GUIDE-CONFORMANCE §7a.2a — the
// substantive surface §10.2 verifies).
//
// Called at most once per server-side connection by the serve loop after
// the handshake-complete check fires.
func (c *Connection) initServerSessionLocked() {
	cs := c.connState
	if cs == nil || !cs.Completed {
		return
	}
	// EXTENSION-NETWORK §6.7.1: record the transport-layer source of this
	// accepted connection — the remote's public NAT mapping as observed from
	// here — so the observe-address / check-reachability handlers can reflect
	// and prove it. Responder-side only (this is the accept path) and read
	// straight off the socket, never body-supplied. Not persisted anywhere
	// durable (§6.7.1 MUST 2).
	if c.conn != nil {
		if addr := c.conn.RemoteAddr(); addr != nil {
			cs.ObservedAddress = addr.String()
		}
	}
	sess := &Session{
		RemotePeerID: cs.RemotePeerID,
	}
	if cs.GrantedCapability != nil {
		capCopy := *cs.GrantedCapability
		sess.Capability = &capCopy
	}
	c.setSession(sess)
	if c.peer != nil {
		c.peer.registerInboundForReentry(cs.RemotePeerID, c)
		// EXTENSION-NETWORK §5.0 (1.16): the §5.4 keepalive loop on an ACCEPTED
		// connection is NOT started here. Registering for §6.11 reentry happens for
		// every accepted connection and says nothing about whether the initiator
		// serves inbound requests — gating keepalive on it is gating on nothing (the
		// vacuous-gate defect the proposal strikes). The accepting-end loop is opened
		// in the serve loop when an inbound connect:ping arrives (the one admissible
		// §5.0 evidence); until then this end relies on transport-failure detection,
		// and a client-style initiator receives no unsolicited frame.
	}
}

// routeServerResponse delivers an inbound EXECUTE_RESPONSE on the
// server-side connection to a pending Connection.Execute waiter (the
// §6.11 reentry path: this connection sent an outbound EXECUTE and is
// now receiving its response on the same wire). Orphans drop quietly.
func (c *Connection) routeServerResponse(env entity.Envelope) {
	c.deliverResponse("serve", env)
}

// PerformConnect initiates the connection handshake as a client.
func (c *Connection) PerformConnect(ctx context.Context) error {
	// PerformConnect runs only on the DIALER — a server-side connection never
	// calls it (see the pending/readerDone field comments). Recording it here
	// is the single, authoritative point at which a connection's direction is
	// known. Row 13: exposes IsOutbound()/Direction() so an application can ask
	// "did I originate this?" — which Connections() otherwise loses when it
	// merges the inbound and pooled-outbound lists, and IsConnected conflates.
	c.mu.Lock()
	c.outbound = true
	c.mu.Unlock()
	if c.connState != nil {
		c.connState.Initiator = true
	}

	kp := c.peer.keypair
	addr := c.conn.RemoteAddr()

	// The dial is bounded end to end (dialEstablishDeadline), and ctx ends it
	// sooner: a cancel moves the deadline to the past, which wakes a blocked
	// read on TCP and on WebSocket alike. Neither was read here before, so a
	// counterpart that accepted and went silent held the dial, and every
	// dispatch queued on its gate, forever (rust -30-b, K-73's shape).
	by := c.establishBy
	if by.IsZero() {
		by = establishDeadline(ctx)
	} else if d, ok := ctx.Deadline(); ok && d.Before(by) {
		by = d
	}
	_ = c.conn.SetDeadline(by)
	stop := context.AfterFunc(ctx, func() { _ = c.conn.SetDeadline(time.Unix(1, 0)) })

	var remotePeerID crypto.PeerID
	var authenticateResp entity.Envelope
	var err error
	if c.connState.SessionBinding != nil {
		remotePeerID, authenticateResp, err = c.sessionConnect(kp, addr)
	} else {
		remotePeerID, authenticateResp, err = c.legacyConnect(kp, addr)
	}
	if !stop() {
		// ctx ended: its deadline may already be on the transport, so the
		// connection is not usable whatever the exchange returned.
		if err == nil {
			err = fmt.Errorf("connect: %w", context.Cause(ctx))
		}
		return err
	}
	if err != nil {
		return err
	}
	_ = c.conn.SetDeadline(time.Time{})

	c.connState.Completed = true
	c.connState.Phase = "completed"
	c.connState.RemotePeerID = remotePeerID

	// Extract capability from authenticate response.
	sess := &Session{
		RemotePeerID: remotePeerID,
		Envelope:     authenticateResp,
	}
	capEntity, err := extractCapabilityFromResponse(authenticateResp)
	if err == nil {
		sess.Capability = &capEntity
	}
	c.setSession(sess)

	// V7 §6.5 envelope-included signature ingestion: persist the
	// AUTHENTICATE_RESPONSE envelope's signatures + granter identities
	// into the local content store + invariant-pointer-path index. The
	// connect handshake bypasses the dispatch entry point (which is the
	// other ingest call site), so without this step the conferred cap
	// sits in `Session.Capability` while its signature + granter identity
	// remain unpersisted. Any subsequent code that chain-walks the cap
	// (e.g. `core/capability.CollectChainBundle` for re-attenuated
	// continuations) then hits `chain_unreachable` until the next
	// dispatched op happens to populate them via the dispatch path's
	// own ingest.
	//
	// Idempotent on already-persisted entries; conflicts only surface for
	// genuinely malformed envelopes. Soft-fail with a debug log so the
	// connection still completes — the conflict's downstream surface
	// (chain-walk failure) will then be diagnosable at the call site
	// rather than masking the handshake itself.
	if c.peer != nil {
		if ingestErr := protocol.IngestEnvelopeSignatures(c.peer.Store(), c.peer.LocationIndex(), authenticateResp.Included, authenticateResp.Root.ContentHash); ingestErr != nil {
			c.debugf("[%s] envelope ingest after handshake: %v", addr, ingestErr)
		}
	}

	// R6 §9 (Architecture rulings, commit 523cdc5): persist the held side
	// of the per-peer session entity to the local tree at
	// /{local}/system/peer/session/{remote}. This is the durable record of
	// the cap remote granted us — the authoritative source for outbound
	// dispatch's cap selection (Connection.Execute reads it via
	// ReadHeldCapability). The in-memory c.session.Capability above remains
	// as a fast-path fallback when the tree read misses (e.g. legacy peers).
	//
	// WriteHeldSession is read-modify-write: any minted_capability already
	// at this path (from a prior server-side handshake where we were
	// granter) is preserved (§9.1 R6-a). One entity per peer, two cap
	// fields — no bidirectional collision.
	//
	// Soft-fail with a debug log on cap absence or write error: a missing
	// cap is already a non-fatal path above (older test peers); a write
	// error would only surface as a session-read miss on later Execute
	// calls (which falls back to the in-memory cap). Diagnosable downstream.
	if c.peer != nil && err == nil {
		grantedAt := uint64(time.Now().UnixMilli())
		capData, capErr := types.CapabilityTokenDataFromEntity(capEntity)
		var expiresAt uint64
		if capErr == nil && capData.ExpiresAt != nil {
			expiresAt = *capData.ExpiresAt
		}
		// V7.64: derive the remote's canonical identity hash before writing
		// the session entity (path key under v7.64 path-encoding alignment).
		// For identity-form remotes (v7.64 default) this is a pure local
		// computation; for SHA-256-form remotes we'd need the remote's
		// public_key which isn't directly in this dialer scope yet —
		// gracefully skip the held-session write in that case and fall
		// back to the in-memory cap (legacy peers, transitional).
		remoteIdentityHash, hashErr := protocol.ResolveRemoteIdentityHash(remotePeerID, nil)
		if hashErr != nil {
			c.debugf("[%s] R6 session entity skipped: %v", addr, hashErr)
		} else {
			if _, writeErr := protocol.WriteHeldSession(
				c.peer.Store(),
				c.peer.LocationIndex(),
				string(c.peer.PeerID()),
				string(remotePeerID),
				[]byte(nil),
				remoteIdentityHash,
				capEntity,
				grantedAt,
				expiresAt,
			); writeErr != nil {
				c.debugf("[%s] R6 session entity write: %v", addr, writeErr)
			}

			// §3.13 establish transition (ruling C, full-conformance
			// surface): record how we are attached — transport + address,
			// status "active". Write-on-transition only; the close/failure
			// transition fires at the demotion seam (liveness.go). Soft-fail
			// like every operational-state write here. Keyed by a fresh
			// session identifier (0.8.3.26 §3.13).
			session := types.NewConnectionSession()
			if _, connErr := protocol.WriteConnectionState(
				c.peer.Store(),
				c.peer.LocationIndex(),
				string(c.peer.PeerID()),
				remoteIdentityHash,
				session,
				types.ConnectionData{
					PeerID:        string(remotePeerID),
					Transport:     addr.Network(),
					Address:       addr.String(),
					Status:        types.ConnectionStatusActive,
					EstablishedAt: grantedAt,
					Parameters:    c.channelParameters(),
				},
			); connErr != nil {
				c.debugf("[%s] connection-state active write: %v", addr, connErr)
			}

			// Amendment 12 §A1/§A3: write the connected liveness entity now
			// that the handshake completed (§6.2). Reuses the identity hash
			// derived above for the session write. Ordinary tree entity →
			// fires any system/subscription on the status path (no poll).
			// Soft-fail: a liveness-write miss is observability-only and must
			// never fail an otherwise-good connection. Carries the §3.13
			// `connection` path ref to the entity written above.
			if _, statusErr := protocol.WritePeerStatus(
				c.peer.Store(),
				c.peer.LocationIndex(),
				string(c.peer.PeerID()),
				remoteIdentityHash,
				types.PeerStatusData{
					PeerID:      string(remotePeerID),
					Status:      types.PeerStatusConnected,
					ConnectedAt: grantedAt,
					Connection:  types.ConnectionPath(string(c.peer.PeerID()), remoteIdentityHash, session),
				},
			); statusErr != nil {
				c.debugf("[%s] peer-status connected write: %v", addr, statusErr)
			}
		}
	}

	c.debugf("[%s] connect complete remote_peer=%s", addr, remotePeerID)

	// EXTENSION-SIGNALING §6.5 (b): on a SYMMETRIC establishment — one reached
	// by meeting at a §3 rendezvous key — the dialer mints the acceptor's
	// mirror of the §6.6 connection cap and sends it over the connection we
	// just opened. That single reciprocal grant is what makes the pair
	// symmetric: the handshake already gave us authority to originate to them,
	// and this gives them authority to originate to us.
	//
	// Gated on the local classification, which is the whole of the §7
	// narrowing: a dial-by-address is asymmetric — one party requested
	// service — and §6.6's one-directional mint stands alone there. The flag
	// is set by whoever drove the establishment, before PerformConnect runs.
	//
	// Sent AFTER the handshake because the grantee we must name is the
	// acceptor's identity-entity content hash, which we only learn from the
	// authenticate-response. Fire-and-forget: no EXECUTE_RESPONSE is expected
	// and none is awaited, so this cannot stall the handshake. Best-effort —
	// a failure here leaves the counterpart without originating authority,
	// which is the pre-adoption state and fails closed.
	if c.EstablishedViaRendezvousKey() {
		c.sendReciprocalGrant(addr, remotePeerID)
	}

	// Class G fix: start the multiplexed reader now that handshake is
	// complete. From this point on, all incoming frames on this client
	// connection are EXECUTE_RESPONSEs and the reader demuxes them by
	// request_id into per-request response channels. Handshake frames
	// (HELLO, AUTHENTICATE) were strictly ordered and read synchronously
	// above — they do not flow through the reader.
	c.startReader()
	return nil
}

// legacyConnect is the plaintext nonce handshake (landed §4.6): hello, its
// response, authenticate echoing the nonce, its response.
func (c *Connection) legacyConnect(kp crypto.Keypair, addr net.Addr) (crypto.PeerID, entity.Envelope, error) {
	// 1. Send hello.
	helloEnv, ourNonce, err := protocol.CreateHelloExecute(kp, nil)
	if err != nil {
		return "", entity.Envelope{}, fmt.Errorf("create hello: %w", err)
	}
	c.debugf("[%s] -> HELLO", addr)
	if err := c.SendEnvelope(helloEnv); err != nil {
		return "", entity.Envelope{}, fmt.Errorf("send hello: %w", err)
	}

	// 2. Receive their hello response.
	theirHelloResp, err := c.RecvEnvelope()
	if err != nil {
		return "", entity.Envelope{}, fmt.Errorf("recv hello response: %w", err)
	}
	c.debugf("[%s] <- envelope root_type=%s included=%d", addr, theirHelloResp.Root.Type, len(theirHelloResp.Included))
	if err := c.validateRecv("hello_response", theirHelloResp); err != nil {
		return "", entity.Envelope{}, fmt.Errorf("hello response: %w", err)
	}

	// Extract their nonce, peer ID, and advertised hash_formats from the
	// hello response.
	theirNonce, remotePeerID, theirHashFormats, err := extractHelloResponse(theirHelloResp)
	if err != nil {
		return "", entity.Envelope{}, fmt.Errorf("extract hello response: %w", err)
	}
	c.debugf("[%s] <- HELLO_RESPONSE peer_id=%s hash_formats=%v", addr, remotePeerID, theirHashFormats)

	// V7 v7.69 §4.5 — derive the connection's active content_hash_format.
	// First match in our preference order that is also in the responder's
	// advertised set. Empty intersection fails the connection.
	activeFormat, activeFormatString, ok := protocol.NegotiateActiveHashFormat(
		protocol.DefaultAdvertisedHashFormats(),
		theirHashFormats,
	)
	if !ok {
		return "", entity.Envelope{}, fmt.Errorf("hash_formats negotiation failed: ours=%v theirs=%v (V7 v7.69 §4.5 — incompatible_hash_format)",
			protocol.DefaultAdvertisedHashFormats(), theirHashFormats)
	}
	c.debugf("[%s] negotiated active content_hash_format=%s", addr, activeFormatString)
	c.connState.OurNonce = ourNonce
	c.connState.TheirNonce = theirNonce
	c.connState.Phase = "awaiting_authenticate"
	c.connState.ActiveHashFormat = activeFormat

	// 3. Send authenticate with their nonce, authored under the
	//    negotiated active content_hash_format (V7 v7.69 §4.5a).
	authenticateEnv, err := protocol.CreateAuthenticateExecuteFormat(kp, theirNonce, activeFormat)
	if err != nil {
		return "", entity.Envelope{}, fmt.Errorf("create authenticate: %w", err)
	}
	c.debugf("[%s] -> AUTHENTICATE", addr)
	if err := c.SendEnvelope(authenticateEnv); err != nil {
		return "", entity.Envelope{}, fmt.Errorf("send authenticate: %w", err)
	}

	// 4. Receive authenticate response (contains capability grant).
	authenticateResp, err := c.RecvEnvelope()
	if err != nil {
		return "", entity.Envelope{}, fmt.Errorf("recv authenticate response: %w", err)
	}
	c.debugf("[%s] <- envelope root_type=%s included=%d", addr, authenticateResp.Root.Type, len(authenticateResp.Included))
	if err := c.validateRecv("authenticate_response", authenticateResp); err != nil {
		return "", entity.Envelope{}, fmt.Errorf("authenticate response: %w", err)
	}
	c.debugf("[%s] <- AUTHENTICATE_RESPONSE", addr)
	return remotePeerID, authenticateResp, nil
}

// sendReciprocalGrant mints the §6.5 (b) reciprocal capability for the peer we
// just authenticated and puts it on the wire. Dialer side only.
//
// Every failure here is a debug log, never an error: the grant is an authority
// the counterpart does not yet have, so failing to send it leaves them exactly
// where a non-adopting peer sits — one-directional, fail-closed. Breaking a
// working connection over it would trade a degradation for an outage.
func (c *Connection) sendReciprocalGrant(addr net.Addr, remotePeerID crypto.PeerID) {
	if c.peer == nil {
		return
	}
	granteeHash, err := protocol.ResolveRemoteIdentityHash(remotePeerID, nil)
	if err != nil {
		// SHA-256-form remote without a threaded public_key: we cannot name
		// the grantee the way verify compares it, and naming it any other way
		// mints a cap that fails `grantee_mismatch` at the far side.
		c.debugf("[%s] §6.5 reciprocal grant skipped: grantee hash underivable: %v", addr, err)
		return
	}
	// The contents are the grant we would issue this peer as an INBOUND
	// dialer — the same §6.6 assembly (floor ∪ policy, advertisement-
	// filtered), keyed on the counterpart, not the flat §4.4 floor
	// (§6.5 (b) Contents; arch f8f736a Q2). Running the assembly rather
	// than copying our §6.6 cap is the point: the mirror is symmetric
	// construction, and this peer's policy table is what governs what it
	// hands out, in both directions.
	if c.peer.connectHandler == nil {
		c.debugf("[%s] §6.5 reciprocal grant skipped: no connect handler to assemble grants", addr)
		return
	}
	grants := c.peer.connectHandler.AssembleInboundGrants(
		c.peer.store,
		c.peer.locationIndex,
		remotePeerID,
		granteeHash,
	)
	lifetime := c.peer.connectHandler.HandshakeLifetime(c.peer.store, c.peer.locationIndex, remotePeerID, granteeHash)
	// Reused from the per-remote slot, or minted and recorded (-K K3); a
	// mint revokes nothing (-F F1). On any failure it is not sent.
	caveats := c.peer.connectHandler.HandshakeCaveats(c.peer.store, c.peer.locationIndex, remotePeerID, granteeHash) // core -N §4.4
	grantEnv, _, err := c.peer.handshakeGrantFor(remotePeerID, granteeHash, grants, lifetime, caveats, c.connState.ActiveHashFormat)
	if err != nil {
		c.debugf("[%s] §6.5 reciprocal grant not sent: %v", addr, err)
		return
	}
	if err := c.SendEnvelope(grantEnv); err != nil {
		c.debugf("[%s] §6.5 reciprocal grant not sent (best-effort): %v", addr, err)
		return
	}
	c.debugf("[%s] §6.5 sent reciprocal reentry grant — %s may now originate to us", addr, remotePeerID)
}

// extractHelloResponse decodes the hello response to get the remote peer's nonce and peer ID.
func extractHelloResponse(env entity.Envelope) (nonce []byte, peerID crypto.PeerID, hashFormats []string, err error) {
	// The response is an EXECUTE_RESPONSE with a hello entity as result.
	respData, e := types.ExecuteResponseDataFromEntity(env.Root)
	if e != nil {
		return nil, "", nil, fmt.Errorf("decode response: %w", e)
	}
	if respData.Status != 200 {
		return nil, "", nil, fmt.Errorf("hello response status %d", respData.Status)
	}

	var helloResultEntity entity.Entity
	if e := ecf.Decode(respData.Result, &helloResultEntity); e != nil {
		return nil, "", nil, fmt.Errorf("decode hello result: %w", e)
	}

	helloData, e := types.HelloDataFromEntity(helloResultEntity)
	if e != nil {
		return nil, "", nil, fmt.Errorf("decode hello data: %w", e)
	}

	// P-4 (PROPOSAL-POST-0.8.3.23 §1 P-4 / go R2): §3.8 declares `timestamp` on
	// system/protocol/connect/hello without optional:true, and BOTH legs are hello
	// entities, so the responder's hello is bound to carry it. The initiator MUST
	// check — a rule only one end of a handshake enforces lets two permissive peers
	// agree on a defect (rust↔rust passed in both directions while both omitted the
	// member; the gap was invisible until a stricter impl dialled in — rust §1.1).
	// `timestamp` is a non-pointer uint64 that decodes to 0 when omitted, so this
	// tests KEY PRESENCE in the raw hello map, not the value. A response hello
	// failing §3.8 fails the handshake; no coded frame is owed — the dialer is
	// answering no request, so PerformConnect's error simply closes the connection.
	if err := requireHelloDeclarations(helloResultEntity, &helloData); err != nil {
		return nil, "", nil, err
	}

	return helloData.Nonce, crypto.PeerID(helloData.PeerID), helloData.HashFormats, nil
}

// requireHelloDeclarations enforces §3.8's declarations on a RECEIVED hello —
// the initiator's check of the response leg (P-4, §4.7 step 4: "an initiator
// that receives a hello response failing §3.8's declarations MUST treat the
// handshake as failed and close").
//
// Membership is read from the raw data map, because a typed read cannot see an
// omission (a missing uint64 decodes to 0, a missing slice to nil). Every member
// §3.8 declares without optional:true — peer_id, nonce, protocols, timestamp —
// must be present and non-null; member TYPES are enforced by the typed decode
// the caller has already run (HelloDataFromEntity fails on a mistyped member).
// peer_id is a `peer_id` field, so §1.5's form rule binds it: it must be a
// canonical peer-id (PROPOSAL-POST-0.8.3.24 X-4) — decoding is not enough. A
// decodable value in another form (the SHA-256 form of an Ed25519 key, a wrong
// digest length) names no peer, and every later identity comparison against it
// would be undefined.
//
// Until 2026-10-05 this checked `timestamp` presence alone, so a response hello
// with no peer_id completed the handshake with an empty remote identity, and the
// session / reciprocal-grant writes were skipped behind a debug log.
func requireHelloDeclarations(helloEnt entity.Entity, hd *types.HelloData) error {
	var m map[string]cbor.RawMessage
	if err := ecf.Decode(helloEnt.Data, &m); err != nil {
		return fmt.Errorf("hello data is not a map (§3.8): %w", err)
	}
	for _, member := range []string{"peer_id", "nonce", "protocols", "timestamp"} {
		raw, ok := m[member]
		if !ok || (len(raw) == 1 && raw[0] == 0xf6) {
			return fmt.Errorf("response hello omits the §3.8-required %q member (P-4): handshake failed", member)
		}
	}
	if !crypto.IsCanonicalPeerID(crypto.PeerID(hd.PeerID)) {
		return fmt.Errorf("response hello peer_id is not a canonical peer-id (§1.5, §4.7, X-4): handshake failed")
	}
	return nil
}

// extractCapabilityFromResponse extracts the capability entity from an authenticate response.
func extractCapabilityFromResponse(env entity.Envelope) (entity.Entity, error) {
	respData, err := types.ExecuteResponseDataFromEntity(env.Root)
	if err != nil {
		return entity.Entity{}, err
	}

	var grantResultEntity entity.Entity
	if err := ecf.Decode(respData.Result, &grantResultEntity); err != nil {
		return entity.Entity{}, err
	}

	var grantData types.CapabilityGrantData
	if err := ecf.Decode(grantResultEntity.Data, &grantData); err != nil {
		return entity.Entity{}, err
	}

	capEntity, ok := env.FindIncluded(grantData.Token)
	if !ok {
		return entity.Entity{}, fmt.Errorf("capability token not in included")
	}

	return capEntity, nil
}

// Session holds per-connection state after the connect handshake.
//
// It keeps no request counter. A request_id is 16 random bytes per request
// (protocol.NewRequestID), because a counter restarts with the connection:
// the ordinary resend after a lost connection then mints the same id, and
// an EXECUTE without expires_at (every one on a secure binding) is
// byte-identical to the first, so a kept answer to the first verifies
// against the resend (carried-request DRAFT 4 §4.2a, F108).
type Session struct {
	RemotePeerID crypto.PeerID
	Envelope     entity.Envelope
	Capability   *entity.Entity
}

// selectOutboundCapability picks the capability that authorizes an EXECUTE we
// originate on this connection, and returns any supporting entities that must
// ride with it. Two distinct authority slots, consulted in this order
// (PROPOSAL-SYMMETRIC-REENTRY §9 Q2 precedence pin, §11.2 "Where the grant
// lives"):
//
//  1. **Connection-scoped originating authority** — a reciprocal grant the
//     counterpart minted for this live establishment. Establishment-scoped and
//     never persisted, so it is invisible to the tree read below; consulting
//     only the durable entity would make it unreachable. It is preferred when
//     present because it is the authority for *this* establishment, whereas a
//     durable cap may predate it.
//  2. **Durable `held_capability`** on the R6-a session entity at
//     /{local}/system/peer/session/{remote} — the reconnect-skip authority for
//     dial-by-address (V7 §9.0: "the session entity is THE answer to 'do I
//     already hold a valid cap?'").
//  3. The in-memory session cap — fast-path fallback when the tree read misses.
//
// The two slots MUST NOT be conflated: (1) is live-establishment authority,
// (2) is durable dial authority. Nothing here writes (1) into (2).
//
// Note the shape of slot 3 on a SERVER-side connection: the in-memory session
// cap there is the cap we MINTED FOR THEM (grantee = the counterpart), which
// cannot authorize anything we author — the far side compares
// `grantee == author`. Slot 1 fills that hole when the initiator delivered a
// grant. When it did not, this peer holds no capability from the counterpart,
// and ok is false: the request is never sent. Sending the counterpart's own
// token back put a capability on the wire that this peer does not hold, and an
// authored request carries one this peer holds from its target (core -C Am. 9
// row 68; §1.4 PD-2, §4.4).
//
// Every slot travels fully inlined, the reciprocal grant included
// (EXTENSION-SIGNALING §6.5 carriage, step 1 of 2: an acceptor carries the
// grant, its signature and the granter identity when it wields).
//
// V7 §4.5a item 5: a chain does not cross a format boundary. Slots 1 and 2
// are read only when the cap's own content_hash format is this connection's
// active format; a durable cap minted on an earlier connection that agreed
// another format is skipped, never transmitted (item 2). Slot 3 was minted
// for this connection's authenticate, under its active format.
func (c *Connection) selectOutboundCapability() (entity.Entity, map[hash.Hash]entity.Entity, bool) {
	active := c.activeFormat()
	if cap, supporting, ok := c.OriginatingCapability(); ok && cap.ContentHash.Algorithm == active {
		return cap, supporting, true
	}
	if c.peer != nil {
		// V7.64: derive the canonical remote identity hash for the session
		// path lookup. Failure (SHA-256-form remote without public_key
		// threading) falls through to the in-memory cap.
		if remoteHash, hashErr := protocol.ResolveRemoteIdentityHash(c.session.RemotePeerID, nil); hashErr == nil {
			if heldCap, heldOK := protocol.ReadHeldCapability(
				c.peer.Store(),
				c.peer.LocationIndex(),
				string(c.peer.PeerID()),
				remoteHash,
			); heldOK && heldCap.ContentHash.Algorithm == active && grantedTo(heldCap, c.peer.identity.ContentHash) {
				return heldCap, nil, true
			}
		}
	}
	if c.peer == nil || !grantedTo(*c.session.Capability, c.peer.identity.ContentHash) {
		return entity.Entity{}, nil, false
	}
	return *c.session.Capability, nil, true
}

// grantedTo reports whether cap names grantee as its grantee: a capability
// this peer may carry is one granted to it.
func grantedTo(cap entity.Entity, grantee hash.Hash) bool {
	d, err := types.CapabilityTokenDataFromEntity(cap)
	return err == nil && d.Grantee == grantee
}

// errNoHeldCapability is an authored request this peer cannot send: it holds
// no capability from the connection's counterpart (core -C Am. 9 row 68).
var errNoHeldCapability = errors.New("this peer holds no capability from the remote peer, and an authored request carries one (§1.4 PD-2, §4.4): not sent")

// requestExpiry is the expires_at a request authored on this connection signs
// (carried-request DRAFT 2 §3): a deadline when the session's binding is not
// secure, so the request protects itself; nil on a secure binding, where the
// channel protects it and the receiver needs no clock.
func (c *Connection) requestExpiry() *uint64 {
	if c.connState == nil || c.connState.SessionBinding == nil || c.connState.SessionSecure {
		return nil
	}
	return protocol.RequestDeadline(capability.FreshnessNow())
}

// Execute sends an authenticated EXECUTE to the remote peer and returns the
// response envelope. The connection must be established first.
func (c *Connection) Execute(ctx context.Context, uri, operation string, params entity.Entity, resource *types.ResourceTarget, async ...*protocol.AsyncDelivery) (entity.Envelope, error) {
	if c.session == nil || c.session.Capability == nil {
		return entity.Envelope{}, fmt.Errorf("connection not established")
	}

	requestID := protocol.NewRequestID() // carried-request §4.2a (F108): never a counter

	// EXTENSION-CONTINUATION §4.2 case 3 / §8.1 + V7 §6.8 (no silent
	// escalation): the cross-peer EXECUTE is authorized by the
	// installer-provided scoped dispatch_capability
	// (async[0].CapabilityOverride), NOT by a silent fallback to the broad
	// connection session cap. Per v1.11 §4.2 case 3 (iii) that cap is
	// B-rooted (i), installer in-chain as leaf granter (ii), and granted to
	// THIS host peer (iii) — which is exactly the identity signing here
	// (c.peer.keypair / c.peer.identity), so B's `grantee == author` check
	// (V7 §5.2) passes. Authoring as the host peer is not an escalation:
	// authority is bounded by the scoped, B-rooted, installer-attenuated
	// chain, not by the signing identity. The cap's full chain travels in
	// `async` Extras (CollectChainBundle, §4.3). Nil override = ordinary
	// connection-authorized EXECUTE — authoritative cap source is the R6
	// session entity's held_capability at /{local}/system/peer/session/
	// {remote} per §9.0 ("session entity is THE answer to 'do I already
	// hold a valid cap?'"). The in-memory c.session.Capability is the
	// fast-path fallback when the tree read misses (legacy peers) — and
	// ahead of both sits the connection-scoped originating authority, per
	// the §9 Q2 precedence pin (see selectOutboundCapability).
	// A connect operation is the session's own: it carries no author, no
	// capability and no signature (§4.2a; amendment PROPOSAL-POST-0.8.3.28
	// D-6, leaning (c), which a peer now refuses 400). It is sent bare, as
	// the keepalive ping always was (sendConnectPing).
	var env entity.Envelope
	if isConnectURI(uri) {
		var err error
		if env, err = bareConnectExecute(c.activeFormat(), requestID, uri, operation, params, resource); err != nil {
			return entity.Envelope{}, fmt.Errorf("create execute: %w", err)
		}
	} else {
		effectiveCap, capSupporting, held := c.selectOutboundCapability()
		if len(async) > 0 && async[0] != nil && async[0].CapabilityOverride != nil {
			effectiveCap, capSupporting, held = *async[0].CapabilityOverride, nil, true
		}
		if !held {
			return entity.Envelope{}, fmt.Errorf("execute %s: %w", operation, errNoHeldCapability)
		}
		var err error
		env, err = protocol.CreateAuthenticatedExecuteFormat(
			c.activeFormat(),
			c.peer.keypair,
			c.peer.identity,
			effectiveCap,
			requestID,
			uri,
			operation,
			params,
			resource,
			protocol.WithExpiry(async, c.requestExpiry())...,
		)
		if err != nil {
			return entity.Envelope{}, fmt.Errorf("create execute: %w", err)
		}

		// Include entities from the authenticate response (granter identity, capability
		// signatures, etc.) — required for capability chain verification on the server.
		// Pass each unchanged; Include re-keys by recomputed content hash (§1.8), so
		// the wire key h is never trusted as an address (forgery fix).
		for _, ent := range c.session.Envelope.Included {
			env.Include(ent)
		}
		// A connection-scoped grant's granter identity and signature are NOT in
		// our handshake auth_included — the counterpart authored them — so they
		// ride here or the far side cannot walk the chain it just authorized.
		// SIGNALING §6.5 carriage, step 1 of 2 (ext DRAFT 3 Am. 1 §13.1):
		// the reciprocal grant travels with its chain too. Receivers still
		// resolve by reference until rust and py ship this step.
		for _, ent := range capSupporting {
			env.Include(ent)
		}
	}

	// Multiplexed dispatch (Class G fix): register a response channel for
	// this request_id BEFORE sending so the reader can route the response
	// back to us. Multiple Execute calls may be in flight concurrently;
	// the reader demuxes by request_id. Per-request deadline is enforced
	// at the select below — net.Conn.SetDeadline would race across
	// concurrent Execute callers and is no longer used.
	if c.IsClosed() {
		return entity.Envelope{}, fmt.Errorf("execute: %w", ErrConnClosed)
	}
	respCh, err := c.registerPending(requestID, env)
	if err != nil {
		return entity.Envelope{}, err
	}
	cleanup := func() {
		// Only deletes if still present — if the reader already
		// LoadAndDelete'd, this is a no-op.
		c.pending.Delete(requestID)
	}

	if err := c.SendEnvelope(env); err != nil {
		cleanup()
		return entity.Envelope{}, fmt.Errorf("send execute: %w", err)
	}

	deadline, hasDeadline := ctx.Deadline()
	if !hasDeadline {
		deadline = time.Now().Add(15 * time.Second)
	}
	timer := time.NewTimer(time.Until(deadline))
	defer timer.Stop()

	var resp entity.Envelope
	select {
	case r := <-respCh:
		if r.err != nil {
			return entity.Envelope{}, r.err
		}
		resp = r.env
	case <-timer.C:
		cleanup()
		return entity.Envelope{}, fmt.Errorf("recv response: %w", errRecvTimeout)
	case <-ctx.Done():
		cleanup()
		return entity.Envelope{}, fmt.Errorf("recv response: %w", ctx.Err())
	case <-c.readerDone:
		// Reader exited; closeErr was set before readerDone closed.
		err := c.closeErr
		if err == nil {
			err = ErrConnClosed
		}
		return entity.Envelope{}, fmt.Errorf("recv response: %w", err)
	}

	return resp, nil
}

// sendConnectPing performs one §5.1 keepalive ping as a BARE connect EXECUTE —
// no author, no capability, no signature — and awaits the pong over the SAME
// connection's multiplex machinery (the dialer's reader() and the acceptor's
// serve() both route an EXECUTE_RESPONSE back to c.pending by request_id). It
// deliberately bypasses Execute: the ping needs no authority (§4.2 pre-
// authorizes connect; handlePing is a pure function of the params), and Execute
// would refuse an ACCEPTED connection whose only session cap is the one minted
// FOR the dialer. One shape for both roles — the pingServedOnceEstablished
// control and entity-core-{rust,py} send exactly this.
//
// Return contract matches the old authored path: nil on ANY decodable pong
// (even an error status proves the handler loop is dispatching, §5.1); a
// transport failure, a validation error on the response, a ctx timeout, or the
// connection closing is a miss.
func (c *Connection) sendConnectPing(ctx context.Context, uri string, sequence uint64) error {
	pingEnt, err := types.PingData{
		Timestamp: uint64(time.Now().UnixMilli()),
		Sequence:  sequence,
	}.ToEntity()
	if err != nil {
		return fmt.Errorf("build ping params: %w", err)
	}
	pingParamsRaw, err := ecf.Encode(pingEnt)
	if err != nil {
		return fmt.Errorf("encode ping params: %w", err)
	}
	requestID := fmt.Sprintf("ka-%d", sequence)
	pingExec, err := types.ExecuteData{
		RequestID: requestID,
		URI:       uri,
		Operation: "ping",
		Params:    cbor.RawMessage(pingParamsRaw),
	}.ToEntity()
	if err != nil {
		return fmt.Errorf("build ping execute: %w", err)
	}
	env := entity.NewEnvelope(pingExec, nil)

	if c.IsClosed() {
		return fmt.Errorf("keepalive ping: %w", ErrConnClosed)
	}
	respCh, err := c.registerPending(requestID, env)
	if err != nil {
		return err
	}
	cleanup := func() { c.pending.Delete(requestID) }

	if err := c.SendEnvelope(env); err != nil {
		cleanup()
		return fmt.Errorf("send keepalive ping: %w", err)
	}

	select {
	case r := <-respCh:
		// A delivered EXECUTE_RESPONSE — even an error status — proves protocol
		// liveness. Only a validation error on the frame (r.err) is a miss.
		if r.err != nil {
			return r.err
		}
		return nil
	case <-ctx.Done():
		cleanup()
		return fmt.Errorf("keepalive ping: %w", ctx.Err())
	case <-c.readerDone:
		// Dialer-side reader exited (closeErr set before readerDone closed). An
		// accepted connection runs serve(), not reader(), so readerDone stays
		// open there and the ctx timeout is the backstop.
		err := c.closeErr
		if err == nil {
			err = ErrConnClosed
		}
		return fmt.Errorf("keepalive ping: %w", err)
	}
}

// isConnectURI reports whether uri's handler path is system/protocol/connect.
func isConnectURI(uri string) bool {
	p := entity.ExtractHandlerPath(uri)
	return p == "system/protocol/connect" || strings.HasPrefix(p, "system/protocol/connect/")
}

// bareConnectExecute is a connect operation's EXECUTE: request_id, uri,
// operation, params and resource, and nothing that names an author, authored
// under format (the connection's active value; the floor before negotiation).
func bareConnectExecute(format byte, requestID, uri, operation string, params entity.Entity, resource *types.ResourceTarget) (entity.Envelope, error) {
	raw, err := ecf.Encode(params)
	if err != nil {
		return entity.Envelope{}, err
	}
	root, err := types.ExecuteData{RequestID: requestID, URI: uri, Operation: operation, Params: cbor.RawMessage(raw), Resource: resource}.ToEntityFormat(format)
	if err != nil {
		return entity.Envelope{}, err
	}
	return entity.NewEnvelope(root, nil), nil
}

// ExecuteWithIncluded behaves like Execute but lets the caller attach
// additional included entities to the outgoing EXECUTE envelope. Used by
// the RELAY OutboundDispatcher to carry the inner envelope (§9 opacity:
// the inner rides verbatim in the included set, keyed by its content hash)
// when forwarding to an intermediate hop.
func (c *Connection) ExecuteWithIncluded(
	ctx context.Context,
	uri, operation string,
	params entity.Entity,
	resource *types.ResourceTarget,
	extras map[hash.Hash]entity.Entity,
	async ...*protocol.AsyncDelivery,
) (entity.Envelope, error) {
	if c.session == nil || c.session.Capability == nil {
		return entity.Envelope{}, fmt.Errorf("connection not established")
	}

	requestID := protocol.NewRequestID() // carried-request §4.2a (F108): never a counter

	effectiveCap, capSupporting, held := c.selectOutboundCapability()
	if len(async) > 0 && async[0] != nil && async[0].CapabilityOverride != nil {
		effectiveCap, capSupporting, held = *async[0].CapabilityOverride, nil, true
	}
	if !held {
		return entity.Envelope{}, fmt.Errorf("execute %s: %w", operation, errNoHeldCapability)
	}
	env, err := protocol.CreateAuthenticatedExecuteFormat(
		c.activeFormat(),
		c.peer.keypair,
		c.peer.identity,
		effectiveCap,
		requestID,
		uri,
		operation,
		params,
		resource,
		protocol.WithExpiry(async, c.requestExpiry())...,
	)
	if err != nil {
		return entity.Envelope{}, fmt.Errorf("create execute: %w", err)
	}

	// Pass each entity unchanged; Include re-keys by recomputed content hash
	// (§1.8), so no wire key h is trusted as an address (forgery fix).
	for _, ent := range c.session.Envelope.Included {
		env.Include(ent)
	}
	for _, ent := range extras {
		env.Include(ent)
	}
	// A connection-scoped grant's supporting chain (see Execute). Included
	// here rather than merged into the caller's `extras` map, which we do
	// not own. The reciprocal grant's chain rides too (SIGNALING §6.5
	// carriage, step 1 of 2).
	for _, ent := range capSupporting {
		env.Include(ent)
	}

	if c.IsClosed() {
		return entity.Envelope{}, fmt.Errorf("execute: %w", ErrConnClosed)
	}
	respCh, err := c.registerPending(requestID, env)
	if err != nil {
		return entity.Envelope{}, err
	}
	cleanup := func() {
		c.pending.Delete(requestID)
	}

	if err := c.SendEnvelope(env); err != nil {
		cleanup()
		return entity.Envelope{}, fmt.Errorf("send execute: %w", err)
	}

	deadline, hasDeadline := ctx.Deadline()
	if !hasDeadline {
		deadline = time.Now().Add(15 * time.Second)
	}
	timer := time.NewTimer(time.Until(deadline))
	defer timer.Stop()

	var resp entity.Envelope
	select {
	case r := <-respCh:
		if r.err != nil {
			return entity.Envelope{}, r.err
		}
		resp = r.env
	case <-timer.C:
		cleanup()
		return entity.Envelope{}, fmt.Errorf("recv response: %w", errRecvTimeout)
	case <-ctx.Done():
		cleanup()
		return entity.Envelope{}, fmt.Errorf("recv response: %w", ctx.Err())
	case <-c.readerDone:
		err := c.closeErr
		if err == nil {
			err = ErrConnClosed
		}
		return entity.Envelope{}, fmt.Errorf("recv response: %w", err)
	}

	return resp, nil
}

// buildDecodeRefusalResponse builds a best-effort 400 hash_mismatch
// EXECUTE_RESPONSE envelope for a frame refused at the decode boundary
// (validateRecv → ValidateAll: a root self-consistency failure or a mis-keyed
// included entry, the §1.8 forgery vector). N4 (ENTITY-CORE-PROTOCOL 0.8.2.24,
// §4.9(c)/§4.10(a)): a peer that refuses at the decode boundary MUST emit the
// coded response correlated by request_id where the id is available, and
// otherwise MUST make a best-effort coded frame before closing — dropping the
// frame with no response and no close is non-conformant, and so is closing with
// no coded frame. F79 pins the hash/key-binding failure to 400 hash_mismatch
// (every §1.8 ValidateAll failure is a hash-binding failure); the §6.3 tag
// failure (0.8.2.26 DR-3) is a distinct 400 non_canonical_ecf — the bytes
// decode and self-verify, so the remedy is "re-encode without the tag", a
// different code the caller can only reach by inspecting the cause. requestID
// is the best-effort id read from the still-decoded root (empty for a handshake
// frame or a root we could not read); the frame is emitted either way. Whether
// the peer closes afterwards remains its own choice (serve()'s deferred Close
// does).
// decodeRefusal is buildDecodeRefusalResponse for a frame refused at the
// receive boundary, signed by this peer (carried-request DRAFT 2 §3a). It
// names no request: the frame did not pass the boundary, so this peer has not
// established the envelope a name would identify (DRAFT 6 §3a). root is read
// only for its request_id.
func (c *Connection) decodeRefusal(root entity.Entity, cause error) (entity.Envelope, error) {
	return c.signRefusal(hash.Hash{})(buildDecodeRefusalResponse(bestEffortRequestID(root), cause))
}

// undecodableRefusal answers a whole frame that did not decode into an
// Envelope: 400 invalid_request (§4.11), except a hash under a format code
// this peer does not run — a content_hash or an included key — which is §1.2's
// ingest-dispatch refusal, 400 unsupported_content_hash_format, not structure
// (§4.7; carried-request DRAFT 6 §9, keystone's code finding). It names no
// request (DRAFT 6 §3a): the envelope was never established.
func (c *Connection) undecodableRefusal(root entity.Entity, cause error) (entity.Envelope, error) {
	if errors.Is(cause, ecerrors.ErrUnknownAlgorithm) || errors.Is(cause, ecerrors.ErrUnsupportedContentHashFormat) {
		return c.decodeRefusal(root, cause)
	}
	return c.signRefusal(hash.Hash{})(buildInvalidRequestResponse(bestEffortRequestID(root),
		"frame is not a decodable ECF envelope (§4.11 pre-admission refusal)"))
}

// signRefusal signs a pre-admission refusal naming request
// (carried-request DRAFT 6 §3a): the envelope's name when the refused frame
// passed the receive boundary whole — canonical, every hash bound — and zero
// otherwise. A refusal of a frame that did not pass it names nothing and ends
// nothing: each such frame can be made from an honest request by anyone on
// the path, and would otherwise carry the honest request's name (F120). It
// is signed all the same, and MAY carry the request_id it read, for the
// caller's record; no caller matches a response by request_id alone.
func (c *Connection) signRefusal(request hash.Hash) func(entity.Envelope, error) (entity.Envelope, error) {
	return func(resp entity.Envelope, err error) (entity.Envelope, error) {
		if err != nil || c.peer == nil || c.peer.dispatcher == nil {
			return resp, err
		}
		return c.peer.dispatcher.SignWireResponse(resp, request, c.activeFormat())
	}
}

// drainRefusal is a draining peer's answer to any EXECUTE it reads before its
// CLOSE: 503 session_closing, signed, naming the envelope, with the request_id
// read best-effort — whether or not the EXECUTE's members decode (§5.2's
// order puts the drain before member types).
func (c *Connection) drainRefusal(env entity.Envelope) (entity.Envelope, error) {
	return c.sessionClosing(env)
}

// sessionClosing is buildSessionClosingResponse signed by this peer and
// naming the request it answers (carried-request DRAFT 3 §3a): a response
// like any other. Unsigned, a caller over a binding that is not secure
// discards it and waits out its deadline, and a §9 F108 row has nothing to
// keep. It names the envelope, but it is judged before member types: it is
// this peer's own refusal, no peer a request's audience names judged
// anything, and core -M M2 does not bind it (-M Am. 2 §10.1). It still
// carries this peer's identity to a request whose author is not the session's
// peer, through SignWireResponseFor like every reply path: harmless (§9.2's
// disclosure), and a caller accepts it under the session's key
// (protocol.VerifyResponseForAudience).
func (c *Connection) sessionClosing(env entity.Envelope) (entity.Envelope, error) {
	resp, err := buildSessionClosingResponse(bestEffortRequestID(env.Root))
	if err != nil || c.peer == nil || c.peer.dispatcher == nil {
		return resp, err
	}
	return c.peer.dispatcher.SignWireResponseFor(resp, env, c.connState)
}

// activeFormat is the content_hash_format this connection's wire surface is
// authored under (§4.5a item 1): the negotiated active value, and the floor
// before negotiation (item 1b) — the zero value of ActiveHashFormat.
func (c *Connection) activeFormat() byte {
	if c.connState == nil {
		return hash.AlgorithmSHA256
	}
	return c.connState.ActiveHashFormat
}

func buildDecodeRefusalResponse(requestID string, cause error) (entity.Envelope, error) {
	// The landed codes (carried-request DRAFT 6 §9 restates them): a
	// format code this peer does not run is §1.2's ingest refusal; a hash
	// that does not bind, root or included key, is hash_mismatch; a value
	// that is not an entity — no type, no data, no content_hash (§6.3 put
	// step 1's test) — is invalid_request, since nothing was hashed (§4.11).
	// The order matters: a mis-keyed entry is both ErrHashMismatch and
	// ErrInvalidEntity, and is a hash that does not bind.
	code := "hash_mismatch"
	msg := "envelope failed receive-boundary hash/key-binding validation (§1.8)"
	switch {
	case errors.Is(cause, ecerrors.ErrNonCanonicalECF):
		code = "non_canonical_ecf"
		msg = "received frame is not canonical ECF — re-encode it (ENTITY-CBOR-ENCODING §5.2, §6.3)"
	case errors.Is(cause, ecerrors.ErrUnknownAlgorithm), errors.Is(cause, ecerrors.ErrUnsupportedContentHashFormat):
		code = "unsupported_content_hash_format"
		msg = "a content_hash or included key names a format code this peer does not run (§1.2)"
	case errors.Is(cause, ecerrors.ErrHashMismatch):
	case errors.Is(cause, ecerrors.ErrInvalidEntity):
		code = "invalid_request"
		msg = "an entity in the envelope is not an entity: it has no type, no data, or no content_hash (§6.3 put step 1; §4.11)"
	}
	errData := types.ErrorData{
		Code:    code,
		Message: msg,
	}
	errEntity, err := errData.ToEntity()
	if err != nil {
		return entity.Envelope{}, err
	}
	resultRaw, err := ecf.Encode(errEntity)
	if err != nil {
		return entity.Envelope{}, err
	}
	respData := types.ExecuteResponseData{
		RequestID: requestID,
		Status:    400,
		Result:    resultRaw,
	}
	respEntity, err := respData.ToEntity()
	if err != nil {
		return entity.Envelope{}, err
	}
	return entity.NewEnvelope(respEntity, map[hash.Hash]entity.Entity{
		errEntity.ContentHash: errEntity,
	}), nil
}

// recvDisposition is the §4.11 (0.8.2.25) pre-admission refusal disposition for
// a RecvEnvelope error. It exists as the return of a PURE function
// (classifyRecvError) so the transport-break arm — which is hard to drive
// deterministically over a real socket — carries teeth.
type recvDisposition int

const (
	// dispSilentClose: a clean io.EOF at a frame boundary (an ordinary
	// disconnect) OR a genuine transport break (connection reset, broken pipe,
	// read deadline, context cancel). Neither is the caller's bytes at fault, so
	// no coded frame is owed — emitting a 400 at a socket that is already gone
	// blames the caller for the network's failure (rust ROUTING-2026-09-15-d §1:
	// keep the transport-error arm ahead of the refusal arm).
	dispSilentClose recvDisposition = iota
	// dispOversizeClose: the length prefix exceeded the maximum (§4.10(a)),
	// detected at the prefix with the body never read. 413 payload_too_large
	// best-effort; then the body is skipped unbuffered and the connection
	// continues (§4.11: the prefix completed). Only a stream that ends inside
	// the body closes.
	dispOversizeClose
	// dispUndecodableContinue: a WHOLE frame was read (stream synchronized on the
	// next boundary) that will not decode into an Envelope. 400 invalid_request,
	// KEEP the connection (§4.9(c) — one bad frame must not destroy admitted
	// in-flight work). This is SA-PY-62's arm (a1), the satisfiable half.
	dispUndecodableContinue
	// dispTruncatedClose: the peer declared a length and sent fewer bytes, then
	// EOF (io.ReadFull reports io.ErrUnexpectedEOF for a partial read). The
	// framing population of §4.11, but there is no next boundary to find, so the
	// close is FORCED, not chosen — SA-PY-62's arm (a2). go and rust converged on
	// this split from the impl side; both siblings routed it. 400 invalid_request
	// best-effort, then close.
	dispTruncatedClose
	// dispNonCanonicalContinue: a WHOLE frame was read and is well-formed CBOR but
	// is NOT canonical ECF — a CBOR tag at any position (§6.3; 0.8.3.23), or a
	// non-minimal/indefinite/mis-ordered/duplicate/non-shortest encoding (§1.11,
	// §9.2). 400 non_canonical_ecf (distinct from invalid_request: the remedy is
	// "re-encode canonically", a different caller action), KEEP the connection —
	// the stream is synchronized on the next boundary, so §4.9(c) forbids
	// destroying admitted in-flight work over one bad frame.
	dispNonCanonicalContinue
)

// classifyRecvError maps a RecvEnvelope / ReadFrame error to its §4.11
// disposition. The arms are mutually exclusive by construction: ErrFrameTooLarge
// returns at the length check before any body read; ErrEnvelopeDecode is tagged
// only after ReadFrame consumed a whole frame; io.ErrUnexpectedEOF is a partial
// read inside ReadFrame (never tagged ErrEnvelopeDecode). Everything else — a
// clean io.EOF and every transport error — is dispSilentClose.
func classifyRecvError(err error) recvDisposition {
	switch {
	case errors.Is(err, ecerrors.ErrFrameTooLarge):
		return dispOversizeClose
	case errors.Is(err, ecerrors.ErrNonCanonicalECF):
		// Checked before ErrEnvelopeDecode: a non-canonical frame is well-formed
		// CBOR (a whole frame was read) and carries its own code. 0.8.3.23.
		return dispNonCanonicalContinue
	case errors.Is(err, ecerrors.ErrEnvelopeDecode):
		return dispUndecodableContinue
	case errors.Is(err, io.ErrUnexpectedEOF):
		return dispTruncatedClose
	default:
		return dispSilentClose
	}
}

// buildInvalidRequestResponse builds a best-effort 400 invalid_request
// EXECUTE_RESPONSE envelope for the framing / un-parseable / wrong-root-type
// population of ENTITY-CORE-PROTOCOL §4.11 (0.8.2.25) — the pre-admission
// refusal class. The code is the CAUSE's, not the class's: framing/un-parseable/
// truncated CBOR and a third-typed root both carry 400 invalid_request (distinct
// from the resolution-integrity arm's 400 hash_mismatch and the oversize arm's
// 413). requestID is the best-effort id from a still-decoded root (empty when the
// frame never became an Envelope). A coded frame is mandatory here; whether the
// caller closes afterwards is its own choice — and for the framing/wrong-type
// arms the frame decoded whole, so serve() keeps the connection (§4.9(c)).
func buildInvalidRequestResponse(requestID, message string) (entity.Envelope, error) {
	errData := types.ErrorData{
		Code:    "invalid_request",
		Message: message,
	}
	errEntity, err := errData.ToEntity()
	if err != nil {
		return entity.Envelope{}, err
	}
	resultRaw, err := ecf.Encode(errEntity)
	if err != nil {
		return entity.Envelope{}, err
	}
	respData := types.ExecuteResponseData{
		RequestID: requestID,
		Status:    400,
		Result:    resultRaw,
	}
	respEntity, err := respData.ToEntity()
	if err != nil {
		return entity.Envelope{}, err
	}
	return entity.NewEnvelope(respEntity, map[hash.Hash]entity.Entity{
		errEntity.ContentHash: errEntity,
	}), nil
}

// buildPayloadTooLargeResponse builds a best-effort 413 payload_too_large
// EXECUTE_RESPONSE envelope, used by the serve loop when wire.ReadFrame
// rejects an oversize length prefix. The body was never buffered (per V7
// §4.10(a) v7.75), so we cannot correlate by request_id — emit an empty
// request_id and close the connection after writing.
func buildPayloadTooLargeResponse() (entity.Envelope, error) {
	errData := types.ErrorData{
		Code:    "payload_too_large",
		Message: fmt.Sprintf("inbound frame exceeds max payload (%d bytes)", wire.MaxFrameSize),
	}
	errEntity, err := errData.ToEntity()
	if err != nil {
		return entity.Envelope{}, err
	}
	resultRaw, err := ecf.Encode(errEntity)
	if err != nil {
		return entity.Envelope{}, err
	}
	respData := types.ExecuteResponseData{
		RequestID: "",
		Status:    413,
		Result:    resultRaw,
	}
	respEntity, err := respData.ToEntity()
	if err != nil {
		return entity.Envelope{}, err
	}
	return entity.NewEnvelope(respEntity, map[hash.Hash]entity.Entity{
		errEntity.ContentHash: errEntity,
	}), nil
}

// isSessionAuthenticate reports whether env is an EXECUTE of
// system/protocol/connect:authenticate.
//
// It reads uri and operation alone (amendment PROPOSAL-POST-0.8.3.28 D-1,
// leaning (a)): a frame whose uri or operation is not text is anything else
// and ends the session, and an authenticate with any other member mistyped
// is still an authenticate, refused 400 by member types.
// silentBeforeEstablishment reports that a frame refused at the receive
// boundary gets no byte (-41-B G1, DRAFT 5): on a session not yet
// established only an `authenticate` is answered (§4.11's scope sentence; §4.7
// step 1's coded refusal), and every other frame ends the session with no
// byte — including one whose uri and operation cannot be read. A frame is an
// `authenticate` when its uri and operation say so (§4.7 step 1a), read from
// CBOR that decodes, canonical or not.
func (c *Connection) silentBeforeEstablishment(env entity.Envelope) bool {
	if readsAsAuthenticate(env) {
		return false
	}
	return c.endBeforeEstablishment()
}

// endBeforeEstablishment ends a session not yet established with no byte,
// and reports whether it did; on an established session it does nothing.
func (c *Connection) endBeforeEstablishment() bool {
	if c.connState == nil || c.connState.Completed || c.connState.SessionBinding == nil {
		return false
	}
	c.endNoByte()
	return true
}

// endNoByte ends a session with no byte: no CLOSE either (-41-B G1). The
// serve loop's return then closes a transport that sends nothing more.
func (c *Connection) endNoByte() {
	if sc, ok := c.conn.(*session.Conn); ok {
		sc.Abort()
	}
}

// refusedFirstAuthenticate ends a responder's session not yet established
// whose authenticate was just refused at the receive boundary (§4.11): §4.2
// answers one frame before establishment, the session's first authenticate,
// so what follows is discarded and the session drains and closes. A refusal
// that kept reading would answer a second authenticate. It reports whether
// it ended the session.
func (c *Connection) refusedFirstAuthenticate() bool {
	if c.preAuth == nil || c.connState == nil || c.connState.Completed {
		return false
	}
	c.drainRefused()
	return true
}

// drainRefused ends a session whose authenticate was refused: CLOSE, then
// what is still arriving is read and discarded until the initiator closes or
// refusedDrainFor passes, before the transport closes. The drain holds
// nothing, so §4.10(g) does not end it (-42-A DRAFT 5, K-02b-4).
func (c *Connection) drainRefused() {
	sc, ok := c.conn.(*session.Conn)
	if !ok {
		return
	}
	if c.preAuth != nil {
		c.preAuth.released.Store(true)
	}
	c.drained = true
	sc.Drain(refusedDrainFor)
}

// readsAsAuthenticate is isSessionAuthenticate over a root whose data need
// not be canonical: a frame refused for non-canonical ECF is still an
// authenticate when its uri and operation say so.
func readsAsAuthenticate(env entity.Envelope) bool {
	if env.Root.Type != types.TypeExecute {
		return false
	}
	var ed struct {
		URI       string `cbor:"uri"`
		Operation string `cbor:"operation"`
	}
	err := cbor.Unmarshal(env.Root.Data, &ed)
	return err == nil && ed.Operation == "authenticate" && entity.ExtractHandlerPath(ed.URI) == "system/protocol/connect"
}

func isSessionAuthenticate(env entity.Envelope) bool {
	if env.Root.Type != types.TypeExecute {
		return false
	}
	var ed struct {
		URI       string `cbor:"uri"`
		Operation string `cbor:"operation"`
	}
	err := ecf.Decode(env.Root.Data, &ed)
	return err == nil && ed.Operation == "authenticate" && entity.ExtractHandlerPath(ed.URI) == "system/protocol/connect"
}

// channelParameters is system/connection.parameters' record of the binding
// (channel DRAFT 3 §4.3): channel is required on every record, ecs included,
// and suite is the binding's own. A connection with no session has neither.
func (c *Connection) channelParameters() map[string]any {
	if c.connState.SessionChannel == "" {
		return nil
	}
	params := map[string]any{"channel": c.connState.SessionChannel}
	if c.connState.SessionSuite != "" {
		params["suite"] = c.connState.SessionSuite
	}
	return params
}
