package peer

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/protocol"
	"go.entitychurch.org/entity-core-go/core/session"
	"go.entitychurch.org/entity-core-go/core/types"
)

// Pre-authentication bounds for a session-mode responder (core post-0.8.3.25
// §4.10(e)–(g)). Past any of them the transport is closed with no byte.

// sessionHandshakeDeadline is §4.10(f): time from accept to the session's
// first authenticate. Go stops it at its decision on that authenticate, not
// at its receipt; -42-A DRAFT 8 §3 leaves that choice to the implementation. A refused
// one's drain replaces it with refusedDrainFor for reads; an accepted one clears it once
// its response is written (Connection.serve). On a refusal the write deadline
// it sets at accept is never cleared, so the refusal's write and the CLOSE's
// are inside it: 0.8.4 §4.2's required end of a refused session, counted from
// accept, is (f) + refusedDrainFor. A var only so a test can shorten
// it; nothing else assigns it.
var sessionHandshakeDeadline = 10 * time.Second

const (
	// maxUnestablished is §4.10(e): session handshakes in progress at once.
	maxUnestablished = 256
	// maxPreEstablishment is §4.10(g): the bytes received before
	// establishment, the binding's own exchange included, counted to the end
	// of the first authenticate and the protection that follows it in the unit
	// its binding reads whole (RECOMMENDED 64 KiB). What that unit carries
	// past the authenticate, and what is pipelined behind it, is not counted;
	// it is judged after the authenticate is decided (-42-A DRAFT 6 P4).
	maxPreEstablishment = 64 << 10
	// maxTransportMessage is the largest transport message any binding
	// delimits (len16 ‖ up to 65,535 bytes): the message that ends a first
	// frame within (g) can reach this far past it, and must be read whole.
	maxTransportMessage = 2 + 65535
	// refusedDrainFor bounds how long a refused authenticate's session reads
	// and discards what is still arriving before it closes (§4.2).
	refusedDrainFor = 2 * time.Second
	// handshakesPerSecond and handshakesPerSourcePerSecond are §4.10(h):
	// handshakes begun per second in total, and per source address (an IPv6
	// source counts per /64).
	handshakesPerSecond          = 1000
	handshakesPerSourcePerSecond = 200
)

// handshakeRate is §4.10(h)'s counter: a one-second window, in total and per
// source.
type handshakeRate struct {
	mu     sync.Mutex
	window int64
	total  int
	per    map[string]int
}

func (r *handshakeRate) admit(remote net.Addr) bool {
	return r.admitSource(sourceKey(remote))
}

// admitSource counts one handshake — or one connect:renew, which S-6 says
// counts too — against src, an address string as sourceKey reads it ("" when
// the session has no observed source: the total still applies).
func (r *handshakeRate) admitSource(src string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if now := time.Now().Unix(); now != r.window {
		r.window, r.total, r.per = now, 0, map[string]int{}
	}
	if r.total >= handshakesPerSecond || r.per[src] >= handshakesPerSourcePerSecond {
		return false
	}
	r.total++
	r.per[src]++
	return true
}

// sourceKey is the address a handshake counts against: the IP, and for IPv6
// its /64.
func sourceKey(a net.Addr) string {
	return sourceKeyOf(a.String())
}

// sourceKeyOf is sourceKey over an "ip:port" string, which is how a session's
// observed source is carried (ConnectionState.ObservedAddress).
func sourceKeyOf(addr string) string {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return addr
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return host
	}
	if ip.To4() == nil {
		return ip.Mask(net.CIDRMask(64, 128)).String()
	}
	return ip.String()
}

// preAuthConn counts the bytes read from a responder's transport until the
// session is established. §4.10(g) itself is judged when the first frame has
// been read (Connection.firstFramePastG), because the transport message that
// ends it may carry bytes past it that (g) does not count. This cap is the
// backstop: a read past (g) by more than one transport message cannot be
// finishing a first frame that ended within (g), so it fails, and the session
// ends with no byte.
type preAuthConn struct {
	net.Conn
	read     atomic.Int64
	released atomic.Bool
}

func (c *preAuthConn) Read(p []byte) (int, error) {
	if !c.released.Load() {
		if room := maxPreEstablishment + maxTransportMessage - c.read.Load(); room <= 0 {
			return 0, fmt.Errorf("session: §4.10(g) pre-establishment size bound (%d bytes) reached", maxPreEstablishment)
		} else if int64(len(p)) > room {
			p = p[:room]
		}
	}
	n, err := c.Conn.Read(p)
	c.read.Add(int64(n))
	return n, err
}

// acceptSession runs the responder's side of a session over raw — the
// handshake, then its hello as the first frame — and returns the connection
// ready to serve, or nil when the transport was closed (a malformed flight,
// a failed handshake, a bound reached). The handshake deadline stays armed
// until authenticate succeeds (Connection.serve clears it).
func (p *Peer) acceptSession(raw net.Conn) *Connection {
	if !p.handshakes.admit(raw.RemoteAddr()) {
		p.debugf("session: §4.10(h) handshake rate reached; closing %s with no byte", raw.RemoteAddr())
		raw.Close()
		return nil
	}
	if p.unestablished.Add(1) > maxUnestablished {
		p.unestablished.Add(-1)
		p.debugf("session: §4.10(e) unestablished bound reached; closing %s with no byte", raw.RemoteAddr())
		raw.Close()
		return nil
	}
	_ = raw.SetDeadline(time.Now().Add(sessionHandshakeDeadline))
	counted := &preAuthConn{Conn: raw}
	sc, err := session.Accept(counted, session.Accepting{Plain: p.acceptPlain, TLS13: p.acceptTLS13})
	if err != nil {
		p.unestablished.Add(-1)
		p.debugf("session: handshake from %s failed: %v", raw.RemoteAddr(), err)
		return nil
	}
	c := newConnection(p, sc)
	b := sc.Binding()
	c.connState.SessionBinding, c.connState.SessionChannel, c.connState.SessionSuite = b[:], sc.Channel(), sc.Suite()
	c.connState.SessionSecure = session.Secure(sc.Channel())
	c.sessionPending = true
	c.preAuth = counted
	c.scheduleReplacement()
	hello, err := p.connectHandler.SessionHelloEnvelope(sc.Channel(), b[:])
	if err == nil {
		err = c.SendEnvelope(hello)
	}
	if err != nil {
		p.debugf("session: hello to %s: %v", raw.RemoteAddr(), err)
		c.establishedOrGone()
		sc.Close()
		return nil
	}
	return c
}

// dialEstablishDeadline is this peer's declared bound on its own dials: from
// starting a dial to a verified authenticate response — the transport connect,
// the channel handshake, the responder's first frame and the authenticate
// exchange, under one deadline. It is the dialer's mirror of §4.10(f), at its
// recommended 10 s. The text does not yet bound the dialer (rust -30-b §5,
// A-30b-1, owed by arch); the value is this peer's choice. A var so a test
// can shorten it.
var dialEstablishDeadline = 10 * time.Second

// establishDeadline is when a dial starting now must be established: the
// declared bound, or the caller's own deadline when that is sooner.
func establishDeadline(ctx context.Context) time.Time {
	by := time.Now().Add(dialEstablishDeadline)
	if d, ok := ctx.Deadline(); ok && d.Before(by) {
		by = d
	}
	return by
}

// newOutbound wraps a dialed transport as a Connection over ecs, the floor.
func (p *Peer) newOutbound(raw net.Conn) (*Connection, error) {
	return p.newOutboundOn(raw, session.ChannelECS)
}

// newOutboundOn wraps a dialed transport as a Connection: in session mode it
// runs the named binding's initiator first, bounded by the handshake
// deadline. A failed dial is never redialed over another binding (§4.4 rule
// 2): the error is the caller's.
func (p *Peer) newOutboundOn(raw net.Conn, channel string) (*Connection, error) {
	return p.newOutboundBy(context.Background(), raw, channel, time.Now().Add(dialEstablishDeadline))
}

// newOutboundBy is newOutboundOn with the establishment deadline the dial
// started under, so PerformConnect finishes inside the same bound.
// ctx ends the channel handshake sooner, as PerformConnect's does.
func (p *Peer) newOutboundBy(ctx context.Context, raw net.Conn, channel string, by time.Time) (*Connection, error) {
	if !p.session {
		c := newConnection(p, raw)
		c.establishBy = by
		return c, nil
	}
	_ = raw.SetDeadline(by)
	stop := context.AfterFunc(ctx, func() { _ = raw.SetDeadline(time.Unix(1, 0)) })
	defer stop()
	var sc *session.Conn
	var err error
	switch channel {
	case session.ChannelECS:
		sc, err = session.Client(raw)
	case session.ChannelPlain:
		sc, err = session.PlainClient(raw)
	case session.ChannelTLS13:
		sc, err = session.TLS13Client(raw)
	default:
		raw.Close()
		return nil, fmt.Errorf("session: channel %q is not a binding this peer dials", channel)
	}
	if err != nil {
		raw.Close()
		return nil, fmt.Errorf("session handshake: %w", err)
	}
	c := newConnection(p, sc)
	c.establishBy = by
	b := sc.Binding()
	c.connState.SessionBinding, c.connState.SessionChannel, c.connState.SessionSuite = b[:], sc.Channel(), sc.Suite()
	c.connState.SessionSecure = session.Secure(sc.Channel())
	c.scheduleReplacement()
	return c, nil
}

// firstFramePastG reports, for a session responder not yet established that
// has just read a frame, whether the bytes up to that frame's end pass
// §4.10(g): every byte read from the transport, less the plaintext read past
// the frame and not yet consumed (-42-A DRAFT 3 P4: (g) counts to the end of
// the first authenticate). Over tls13, bytes crypto/tls has read ahead of
// the record are counted; they are bounded by the cap above.
func (c *Connection) firstFramePastG() bool {
	if c.preAuth == nil || c.preAuth.released.Load() {
		return false
	}
	n := c.preAuth.read.Load()
	if sc, ok := c.conn.(*session.Conn); ok {
		n -= int64(sc.Buffered())
	}
	return n > maxPreEstablishment
}

// establishedOrGone releases this connection's place in the §4.10(e) count,
// once: when authenticate succeeds, or when it closes first.
func (c *Connection) establishedOrGone() {
	if c.preAuth != nil {
		c.preAuth.released.Store(true)
	}
	if c.sessionPending && c.peer != nil {
		c.sessionPending = false
		c.peer.unestablished.Add(-1)
	}
}

// ExpectPeer names the peer this dial is for. On a session, the responder's
// proof MUST name it (§4.7 as amended by S-2: dialing names the peer); a dial
// with no expected peer is a discovery dial, which must be asked for with
// AllowDiscovery.
func (c *Connection) ExpectPeer(pid crypto.PeerID) { c.expectPeer = pid }

// DiscoveryDecision decides a discovery dial on the peer_id the responder
// proved (core rev 6 #6, SA-PY-76: sequential). It runs after §4.7's checks
// pass — the responder's proof verified over this session — and before this
// peer sends anything: refusing ends the session with no frame, so the
// responder learns nothing of the initiator.
type DiscoveryDecision func(crypto.PeerID) bool

// AcceptAnyPeer is the accept-all decision. It is permitted, and it has a
// cost: an active party on the path that answers the dial learns the
// initiator's identity, because authenticate follows whatever key answered.
func AcceptAnyPeer(crypto.PeerID) bool { return true }

// AllowDiscovery makes this dial an explicit discovery dial, decided by
// decide on the received peer_id (§4.7 as amended by S-2; core rev 6 #6). A
// nil decision refuses every identity.
func (c *Connection) AllowDiscovery(decide DiscoveryDecision) {
	if decide == nil {
		decide = func(crypto.PeerID) bool { return false }
	}
	c.discovery = decide
}

// ErrDiscoveryRefused is a discovery dial whose decision refused the
// responder's peer_id; the session ended with no frame sent.
var ErrDiscoveryRefused = fmt.Errorf("discovery dial: the caller's decision refused the responder's peer_id; the session ended with no frame (S-2)")

// sessionConnect is the initiator's connect exchange on a session (S-2): it
// authenticates the responder from its first frame before identifying
// itself, then sends authenticate with its own proof.
func (c *Connection) sessionConnect(kp crypto.Keypair, addr net.Addr) (crypto.PeerID, entity.Envelope, error) {
	if c.expectPeer == "" && c.discovery == nil {
		return "", entity.Envelope{}, fmt.Errorf("session: a dial names its peer (ExpectPeer); a discovery dial is asked for explicitly (§4.7)")
	}
	first, err := c.RecvEnvelope()
	if err != nil {
		return "", entity.Envelope{}, fmt.Errorf("recv session hello: %w", err)
	}
	if err := c.validateRecv("session_hello", first); err != nil {
		return "", entity.Envelope{}, fmt.Errorf("session hello: %w", err)
	}
	sh, err := protocol.VerifySessionHello(first, c.expectPeer, c.connState.SessionChannel, c.connState.SessionBinding)
	if err != nil {
		return "", entity.Envelope{}, err
	}
	c.debugf("[%s] <- SESSION HELLO peer_id=%s (proof verified over h)", addr, sh.PeerID)
	// Core rev 6 #6: a discovery dial decides on the peer_id it received,
	// after the proof verified and before anything identifies this peer.
	if c.expectPeer == "" && !c.discovery(sh.PeerID) {
		c.debugf("[%s] discovery dial refused peer_id=%s; ending the session with no frame", addr, sh.PeerID)
		_ = c.Close()
		return sh.PeerID, entity.Envelope{}, ErrDiscoveryRefused
	}
	active, activeName, ok := protocol.NegotiateActiveHashFormat(protocol.DefaultAdvertisedHashFormats(), sh.Hello.HashFormats)
	if !ok {
		return "", entity.Envelope{}, fmt.Errorf("hash_formats negotiation failed: ours=%v theirs=%v (§4.5)", protocol.DefaultAdvertisedHashFormats(), sh.Hello.HashFormats)
	}
	c.debugf("[%s] negotiated active content_hash_format=%s", addr, activeName)
	c.connState.ActiveHashFormat = active
	c.connState.RemoteIdentityHash = sh.Identity.ContentHash
	if st := c.peer.Store(); st != nil {
		_, _ = st.Put(sh.Identity)
	}
	grant, grantInc := c.sessionGrantFor(sh)
	auth, err := protocol.CreateSessionAuthenticate(kp, sh.PeerID, c.connState.SessionChannel, c.connState.SessionBinding,
		protocol.DefaultAdvertisedHashFormats(), protocol.DefaultAdvertisedKeyTypes(), grant, grantInc)
	if err != nil {
		return "", entity.Envelope{}, fmt.Errorf("create authenticate: %w", err)
	}
	c.debugf("[%s] -> SESSION AUTHENTICATE", addr)
	if err := c.SendEnvelope(auth); err != nil {
		return "", entity.Envelope{}, fmt.Errorf("send authenticate: %w", err)
	}
	resp, err := c.RecvEnvelope()
	if err != nil {
		return "", entity.Envelope{}, fmt.Errorf("recv authenticate response: %w", err)
	}
	if err := c.validateRecv("authenticate_response", resp); err != nil {
		return "", entity.Envelope{}, fmt.Errorf("authenticate response: %w", err)
	}
	// §3a: the authenticate response is signed by the responder whose proof
	// just verified, and names the authenticate it answers.
	if err := protocol.VerifyResponse(resp, sh.Identity, protocol.RequestName(auth)); err != nil {
		return "", entity.Envelope{}, fmt.Errorf("authenticate response: %w", err)
	}
	rd, err := types.ExecuteResponseDataFromEntity(resp.Root)
	if err != nil {
		return "", entity.Envelope{}, fmt.Errorf("authenticate response: %w", err)
	}
	if rd.Status != 200 {
		return "", entity.Envelope{}, fmt.Errorf("authenticate refused: status %d", rd.Status)
	}
	_ = c.conn.SetDeadline(time.Time{})
	c.debugf("[%s] <- SESSION AUTHENTICATE_RESPONSE", addr)
	return sh.PeerID, resp, nil
}

// sessionGrantFor is S-4's initiator half: a peer that dials grants by the
// same rule it grants when dialed — floor ∪ its policy entry for that
// identity — so the session is symmetric whichever end dialed. A peer whose
// assembly is empty (it serves nothing to this identity) sends no grant. The
// grant is recorded as one this peer authored, so the responder may wield it
// by reference.
func (c *Connection) sessionGrantFor(sh protocol.SessionHello) (*types.CapabilityGrantData, map[hash.Hash]entity.Entity) {
	if c.peer == nil || c.peer.connectHandler == nil {
		return nil, nil
	}
	grants := c.peer.connectHandler.AssembleInboundGrants(c.peer.store, c.peer.locationIndex, sh.PeerID, sh.Identity.ContentHash)
	lifetime := c.peer.connectHandler.HandshakeLifetime(c.peer.store, c.peer.locationIndex, sh.PeerID, sh.Identity.ContentHash)
	// Reused from the per-remote slot, or minted and recorded (-K K3); a
	// mint revokes nothing (-F F1). On any failure no grant is sent.
	caveats := c.peer.connectHandler.HandshakeCaveats(c.peer.store, c.peer.locationIndex, sh.PeerID, sh.Identity.ContentHash) // core -N §4.4
	env, capEnt, err := c.peer.handshakeGrantFor(sh.PeerID, sh.Identity.ContentHash, grants, lifetime, caveats, c.connState.ActiveHashFormat)
	if err != nil {
		c.debugf("session: no grant for %s: %v", sh.PeerID, err)
		return nil, nil
	}
	return &types.CapabilityGrantData{Token: capEnt.ContentHash}, env.Included
}

// drainDeadline is §4.0's declared drain bound (RECOMMENDED 30 s): past it
// the transport ends with requests still outstanding at the other end, which
// then sees truncation.
const drainDeadline = 30 * time.Second

// ErrNotAdmitted is the outcome of a request outstanding when the other end's
// CLOSE arrived (§4.0 Close step 3): it was not admitted, and may be resent on
// another session — as a new request under a new request_id (§4.2a, F108).
var ErrNotAdmitted = errors.New("session closed by the other end: the request was not admitted and may be resent as a new request")

// BeginDrain starts §4.0's two-phase close on a session connection: it stops
// admitting (new EXECUTEs are refused 503 session_closing), answers what it
// admitted, then sends CLOSE and keeps reading until the other end's CLOSE —
// or the drain deadline — ends the transport.
func (c *Connection) BeginDrain() {
	sc, ok := c.conn.(*session.Conn)
	if !ok || !c.draining.CompareAndSwap(false, true) {
		return
	}
	go func() {
		deadline := time.Now().Add(drainDeadline)
		for c.inflight.Load() > 0 && time.Now().Before(deadline) {
			time.Sleep(20 * time.Millisecond)
		}
		c.closeSent.Store(true)
		_ = sc.CloseWrite()
		time.AfterFunc(time.Until(deadline), func() { _ = c.Close() })
	}()
}

// Drain is §4.0's two-phase close of every session this peer holds, the
// shutdown that lets a caller learn *not admitted* rather than *outcome
// unknown*: each stops admitting (a new EXECUTE is refused 503
// session_closing), answers what it admitted, sends CLOSE, and ends at the
// other end's CLOSE or the drain deadline. Drain returns when every one has
// ended, at the drain deadline, or when ctx is done, whichever is first; it
// closes nothing else, so Close follows it. A connection with no session has
// no drain and is not waited for.
func (p *Peer) Drain(ctx context.Context) {
	var draining []*Connection
	for _, c := range p.Connections() {
		if _, ok := c.conn.(*session.Conn); ok {
			c.BeginDrain()
			draining = append(draining, c)
		}
	}
	ctx, cancel := context.WithTimeout(ctx, drainDeadline)
	defer cancel()
	tick := time.NewTicker(20 * time.Millisecond)
	defer tick.Stop()
	for {
		open := 0
		for _, c := range draining {
			if !c.IsClosed() {
				open++
			}
		}
		if open == 0 {
			return
		}
		select {
		case <-ctx.Done():
			p.debugf("drain: %d session(s) still open at the deadline", open)
			return
		case <-tick.C:
		}
	}
}

// refuseWhileDraining is §4.0 Close's admission rule for an arriving EXECUTE,
// on either end of a session. It counts the request as admitted, then reads
// whether the session is draining: counting first means BeginDrain, which sets
// draining and then reads the count, either sees this request or this request
// sees the drain, never neither. Draining, the count is taken back and the
// request is refused 503 session_closing (not admitted), or after CLOSE read
// and discarded; true means the caller does nothing more with it. Otherwise
// the caller owns the count and takes it back when the request is answered.
//
// §5.2's order puts 503 session_closing before member types, so an EXECUTE
// whose members do not decode is answered too, with the request_id read
// best-effort (§4.11).
func (c *Connection) refuseWhileDraining(env entity.Envelope) bool {
	c.inflight.Add(1)
	if !c.draining.Load() {
		return false
	}
	c.inflight.Add(-1)
	if c.closeSent.Load() {
		return true
	}
	if resp, err := c.drainRefusal(env); err == nil {
		_ = c.SendEnvelope(resp)
	}
	return true
}

// EndedByClose reports a session the other end ended by §4.0's CLOSE, as
// opposed to one still open or truncated (step 4). A connection with no
// session reports false.
func (c *Connection) EndedByClose() bool {
	sc, ok := c.conn.(*session.Conn)
	return ok && sc.PeerClosed()
}

// CloseRemote closes the session this peer holds to peerID by §4.0's
// two-phase close: the connection leaves the pool, so nothing new is sent on
// it, then stops admitting, answers what it admitted, sends CLOSE, and ends at
// the other end's CLOSE or the drain deadline. It returns at once; the drain
// runs on. A pooled endpoint with no session has no CLOSE and is closed. No
// connection held is a no-op. This is EXTENSION-NETWORK close (N-16: core
// §4.0 *Close*, never a `connect` `close` EXECUTE).
func (p *Peer) CloseRemote(peerID crypto.PeerID) {
	p.remote.mu.Lock()
	ep, ok := p.remote.conns[peerID]
	delete(p.remote.conns, peerID)
	p.remote.mu.Unlock()
	if !ok {
		return
	}
	if c, isConn := ep.(*Connection); isConn {
		if _, isSession := c.conn.(*session.Conn); isSession {
			c.BeginDrain()
			return
		}
	}
	ep.Close()
}

// scheduleReplacement drains a session before MaxSessionAge, so it is
// replaced by a fresh exchange rather than cut (§4.0).
func (c *Connection) scheduleReplacement() {
	time.AfterFunc(session.MaxSessionAge-drainDeadline-time.Minute, c.BeginDrain)
}

// buildSessionClosingResponse is the 503 session_closing a draining peer
// answers a new EXECUTE with, before it is signed (sessionClosing).
//
// The text is §4.2a (F108): a resend is a new request under a new
// request_id. A response names the bytes it answers, not which arrival of
// them, so a kept copy of this 503 written onto a resend of the same bytes
// would verify; a new request_id gives the resend a hash no kept answer names.
func buildSessionClosingResponse(requestID string) (entity.Envelope, error) {
	errEnt, err := types.ErrorData{Code: "session_closing", Message: "this session is closing; the request was not admitted — resend it as a new request, under a new request_id (§4.0, §4.2a)"}.ToEntity()
	if err != nil {
		return entity.Envelope{}, err
	}
	raw, err := ecf.Encode(errEnt)
	if err != nil {
		return entity.Envelope{}, err
	}
	root, err := types.ExecuteResponseData{RequestID: requestID, Status: 503, Result: raw}.ToEntity()
	if err != nil {
		return entity.Envelope{}, err
	}
	return entity.NewEnvelope(root, nil), nil
}

// DiscoveryDial makes one discovery dial to address (core rev 6 #6),
// decided by decide on the peer_id the responder proves. It reports that
// peer_id and whether the dial was accepted; a refused dial ended the session
// with no frame. An accepted one is closed once connected. The conformance
// seam system/validate/discovery-dial drives it (K-17).
func (p *Peer) DiscoveryDial(ctx context.Context, address string, decide func(crypto.PeerID) bool) (crypto.PeerID, bool, error) {
	// The dial-only option (nodial.go): a discovery dial is a dial.
	if handler.OpenConnectionOnlyFrom(ctx) {
		return "", false, ErrNoOpenConnection
	}
	var d net.Dialer
	raw, err := d.DialContext(ctx, "tcp", address)
	if err != nil {
		return "", false, err
	}
	conn := p.ConnectVia(raw)
	defer conn.Close()
	var seen crypto.PeerID
	conn.AllowDiscovery(func(pid crypto.PeerID) bool { seen = pid; return decide(pid) })
	err = conn.PerformConnect(ctx)
	if errors.Is(err, ErrDiscoveryRefused) {
		return seen, false, nil
	}
	if err != nil {
		return seen, false, err
	}
	return seen, true, nil
}
