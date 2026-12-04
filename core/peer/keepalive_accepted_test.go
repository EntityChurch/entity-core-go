package peer

import (
	"context"
	"fmt"
	"net"
	"testing"
	"time"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/protocol"
	"go.entitychurch.org/entity-core-go/core/types"
)

// keepaliveLoopRunning reports whether a §5.4 keepalive goroutine is registered
// for peerID. White-box: the loop registry is unexported and per-peer-id.
func keepaliveLoopRunning(p *Peer, peerID crypto.PeerID) bool {
	p.keepalive.mu.Lock()
	defer p.keepalive.mu.Unlock()
	return p.keepalive.loops[peerID]
}

// sendClientConnectPing sends one §5.1 connect:ping from the client side of conn
// to serverID — the initiator's "I serve inbound requests" evidence that opens
// the accepting end's §5.0 (1.16) keepalive gate. The response routes back through
// the client connection's own multiplex reader.
func sendClientConnectPing(t *testing.T, conn *Connection, serverID crypto.PeerID) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	uri := fmt.Sprintf("entity://%s/system/protocol/connect", serverID)
	if err := conn.sendConnectPing(ctx, uri, 1); err != nil {
		t.Fatalf("client connect:ping: %v", err)
	}
}

// seedConnectedStatus writes the connected baseline the demotion paths demote
// FROM, mirroring the establish write (TestLivenessConnectedOnEstablish).
func seedConnectedStatus(t *testing.T, p *Peer, peerID crypto.PeerID) hash.Hash {
	t.Helper()
	remoteHash, err := protocol.ResolveRemoteIdentityHash(peerID, nil)
	if err != nil {
		t.Fatalf("resolve remote hash: %v", err)
	}
	if _, err := protocol.WritePeerStatus(p.Store(), p.LocationIndex(),
		string(p.PeerID()), remoteHash,
		types.PeerStatusData{PeerID: string(peerID), Status: types.PeerStatusConnected}); err != nil {
		t.Fatalf("seed connected: %v", err)
	}
	return remoteHash
}

// TestKeepaliveAcceptedGateOpensOnInboundPing is the EXTENSION-NETWORK §5.0
// (1.16) anchor: the ACCEPTING end opens its §5.4 loop toward an initiator ONLY
// once it receives the initiator's own connect:ping — the one signal that the
// initiator serves inbound requests ("every end that implements this extension
// serves pings"). Here the client runs a fast keepalive, so its ping reaches the
// server quickly and the server's gate opens.
//
// Mutation (teeth): delete the `IsConnectPing` gate in the serve loop
// (connection.go) and this fails — the server never starts a loop for the dialer,
// because the struck unconditional start at initServerSessionLocked is gone.
func TestKeepaliveAcceptedGateOpensOnInboundPing(t *testing.T) {
	server := startPeer(t, WithKeepaliveConfig(fastKeepalive(40, 120, 3)))
	client := startPeer(t, WithKeepaliveConfig(fastKeepalive(40, 120, 3)))

	conn := connectClient(t, client, server)
	defer conn.Close()

	// The gate stays shut until the initiator shows it serves — send one
	// connect:ping of our own (§5.0's one admissible evidence).
	if keepaliveLoopRunning(server, client.PeerID()) {
		t.Fatalf("§5.0 (1.16): server opened a loop before receiving any inbound ping")
	}
	sendClientConnectPing(t, conn, server.PeerID())

	deadline := time.Now().Add(2 * time.Second)
	for !keepaliveLoopRunning(server, client.PeerID()) {
		if time.Now().After(deadline) {
			t.Fatalf("§5.0 (1.16): accepting end never opened a keepalive loop after the dialer's connect:ping (%s)", client.PeerID())
		}
		time.Sleep(10 * time.Millisecond)
	}
	if server.inboundForReentry(client.PeerID()) == nil {
		t.Fatalf("precondition: server holds no accepted inbound binding for the dialer")
	}
}

// TestKeepaliveAcceptedStaysClosedForClientStyleInitiator is the §5.0 (1.16)
// negative — the EXTENSION-NETWORK §4 conformance requirement of
// PROPOSAL-THE-ACCEPTING-END-WAITS-FOR-A-PING: a client-style initiator (one that
// completes the handshake and never sends a connect:ping of its own) held idle
// MUST receive no frame from the accepting end. The struck unconditional start
// would have pinged it — the unsolicited-request hazard core §4.1 names. The
// client here is given a very long interval so it never pings within the window;
// the server's loop for it must never appear (the loop is the only thing that
// sends accepting-end pings), so a vacuous gate fails this.
//
// Mutation (teeth): restore an unconditional startKeepalive at
// initServerSessionLocked and this fails — the loop appears with no ping received.
func TestKeepaliveAcceptedStaysClosedForClientStyleInitiator(t *testing.T) {
	server := startPeer(t, WithKeepaliveConfig(fastKeepalive(40, 120, 3)))
	// A client that never pings within the test window: a one-hour interval.
	client := startPeer(t, WithKeepaliveConfig(fastKeepalive(3_600_000, 10_000, 3)))

	conn := connectClient(t, client, server)
	defer conn.Close()

	// Precondition: the server holds the accepted binding (handshake completed) —
	// the registration that the struck reading mistook for "the initiator serves".
	deadline := time.Now().Add(1 * time.Second)
	for server.inboundForReentry(client.PeerID()) == nil {
		if time.Now().After(deadline) {
			t.Fatalf("precondition: server never registered the accepted inbound binding")
		}
		time.Sleep(10 * time.Millisecond)
	}

	// Across several server intervals (§4: > 2 × interval_ms), the gate must stay
	// shut — the client sent no ping, so it is client-style and owed no frame.
	time.Sleep(300 * time.Millisecond) // > 2 × 40ms server interval, with slack
	if keepaliveLoopRunning(server, client.PeerID()) {
		t.Fatalf("§5.0 (1.16): accepting end opened a loop for a client-style initiator that never pinged — unsolicited-frame hazard")
	}
}

// TestKeepaliveAcceptedConnStaysConnectedWhileDialerAlive is the positive
// control for §5.0: the accepting end's loop pings the dialer over the accepted
// connection and, while the dialer answers, MUST NOT false-demote it. This
// proves the loop actually exchanges over the reentry binding (not just that a
// goroutine exists) and that adaptive suppression / a live pong keeps the peer
// connected across several intervals.
func TestKeepaliveAcceptedConnStaysConnectedWhileDialerAlive(t *testing.T) {
	server := startPeer(t, WithKeepaliveConfig(fastKeepalive(30, 100, 3)))
	client := startPeer(t, WithKeepaliveConfig(fastKeepalive(30, 100, 3)))

	conn := connectClient(t, client, server)
	defer conn.Close()

	// Open the §5.0 (1.16) gate: the initiator sends a connect:ping, so the
	// accepting end starts its loop. Without this the loop never runs and the
	// assertion below would pass vacuously.
	sendClientConnectPing(t, conn, server.PeerID())
	deadline := time.Now().Add(2 * time.Second)
	for !keepaliveLoopRunning(server, client.PeerID()) {
		if time.Now().After(deadline) {
			t.Fatalf("gate never opened after the initiator's connect:ping")
		}
		time.Sleep(10 * time.Millisecond)
	}

	// Server writes connected for the dialer as it grants the capability.
	waitLivenessStatus(t, server, client, types.PeerStatusConnected)

	// Many keepalive intervals: a live dialer answers every ping, so the
	// accepting end's loop observes activity and never demotes.
	time.Sleep(400 * time.Millisecond)

	d, ok := livenessStatusOf(t, server, client)
	if !ok {
		t.Fatalf("server lost status entity for the dialer")
	}
	if d.Status != types.PeerStatusConnected {
		t.Fatalf("§5.0 false-demotion: accepting end flipped a LIVE dialer to %q/%q", d.Status, d.Reason)
	}
}

// TestKeepaliveAcceptedConnDemotesSilentDialer is the §5.0 negative, driven
// HONESTLY: the accepting end's loop, pinging over a §6.11 accepted reentry
// binding whose dialer holds the socket OPEN but answers NOTHING, escalates the
// peer to disconnected (reason keepalive-miss) and evicts the binding — the
// silent-but-alive counterpart §5.0 exists for, which an end relying on
// transport errors can never notice.
//
// The counterpart is a REAL full-duplex socket (net.Pipe) whose far end drains
// our pings and replies to nothing — NOT a session-less bare *Connection whose
// Execute fails at a LOCAL established-check (the shape this test carried
// before, which demoted because the ping never left the host and so proved
// nothing about noticing silence; the "two defects cancelled into a pass" trap
// entity-core-rust flagged in ROUTING-2026-10-01-a §3.1a). With the bare
// connect ping (sendConnectPing — no session capability required) the loop
// actually writes the ping on the wire and times out waiting for a pong, which
// is the production path.
//
// Mutation (teeth): have sendConnectPing return nil without awaiting a pong and
// this never demotes; the positive control above (a far end that ANSWERS) stays
// connected.
func TestKeepaliveAcceptedConnDemotesSilentDialer(t *testing.T) {
	server := startPeer(t, WithKeepaliveConfig(fastKeepalive(20, 60, 2)))
	peerID := remoteFixture(t)
	remoteHash := seedConnectedStatus(t, server, peerID)

	// A real socket whose far end stays open, reads our pings, and answers
	// nothing — the silent-but-alive dialer. net.Pipe is synchronous, so the
	// far end must drain continuously or our writes would block.
	cliEnd, srvEnd := net.Pipe()
	drainDone := make(chan struct{})
	go func() {
		defer close(drainDone)
		buf := make([]byte, 4096)
		for {
			if _, err := cliEnd.Read(buf); err != nil {
				return
			}
		}
	}()
	defer func() { _ = cliEnd.Close(); <-drainDone }()

	accepted := newConnection(server, srvEnd)
	server.registerInboundForReentry(peerID, accepted)
	server.startKeepalive(peerID)

	deadline := time.Now().Add(3 * time.Second)
	var d types.PeerStatusData
	for {
		var ok bool
		d, ok = protocol.ReadPeerStatus(server.Store(), server.LocationIndex(), string(server.PeerID()), remoteHash)
		if ok && d.Status == types.PeerStatusDisconnected {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("§5.0: accepted-conn loop never escalated a SILENT (open-but-unanswering) dialer (last: %+v)", d)
		}
		time.Sleep(10 * time.Millisecond)
	}
	if d.Reason != types.PeerStatusReasonKeepaliveMiss {
		t.Fatalf("reason = %q, want %q", d.Reason, types.PeerStatusReasonKeepaliveMiss)
	}
	if server.inboundForReentry(peerID) != nil {
		t.Fatalf("dead accepted binding not evicted on keepalive miss")
	}
}

// TestDemoteKeepsPeerWithLiveOutboundBinding pins the dual-binding safety
// §5.0 introduces: liveness is PER-PEER, but a peer may hold both an outbound
// pooled conn and a §6.11 accepted inbound conn. A keepalive miss on the
// accepted conn MUST NOT demote the peer while the outbound conn is live —
// else a dropped accepted link fires a spurious §4.1 reconnect for a reachable
// peer. The dead accepted binding is still evicted; the live outbound is kept.
//
// Mutation (teeth): remove the `otherPooledLive || otherInboundLive` guard in
// demotePeer and this fails (the peer is demoted to disconnected).
func TestDemoteKeepsPeerWithLiveOutboundBinding(t *testing.T) {
	p := startPeer(t)
	peerID := remoteFixture(t)
	remoteHash := seedConnectedStatus(t, p, peerID)

	liveOutbound := &fakeEndpoint{}
	poolBind(p, peerID, liveOutbound)
	deadAccepted := &Connection{}
	p.registerInboundForReentry(peerID, deadAccepted)

	if fired := p.demotePeerOnKeepaliveMiss(peerID, deadAccepted,
		fmt.Errorf("accepted-conn ping miss")); fired {
		t.Fatalf("demoted a peer that still holds a live outbound binding")
	}

	d, ok := protocol.ReadPeerStatus(p.Store(), p.LocationIndex(), string(p.PeerID()), remoteHash)
	if !ok || d.Status != types.PeerStatusConnected {
		t.Fatalf("status = %q (present=%v), want connected — a live outbound path remained", d.Status, ok)
	}
	if bound, ok := poolBound(p, peerID); !ok || bound != liveOutbound {
		t.Fatalf("the live outbound binding was evicted")
	}
	if liveOutbound.closed {
		t.Fatalf("the live outbound connection was closed")
	}
	if p.inboundForReentry(peerID) != nil {
		t.Fatalf("the dead accepted binding was not evicted")
	}
}

// TestDemoteKeepsPeerWithLiveAcceptedBinding is the mirror: an outbound
// keepalive miss MUST NOT demote the peer while a live accepted inbound conn
// remains. The dead outbound is evicted and closed; the accepted binding is
// kept; the peer stays connected.
func TestDemoteKeepsPeerWithLiveAcceptedBinding(t *testing.T) {
	p := startPeer(t)
	peerID := remoteFixture(t)
	remoteHash := seedConnectedStatus(t, p, peerID)

	deadOutbound := &fakeEndpoint{}
	poolBind(p, peerID, deadOutbound)
	liveAccepted := &Connection{}
	p.registerInboundForReentry(peerID, liveAccepted)

	if fired := p.demotePeerOnKeepaliveMiss(peerID, deadOutbound,
		fmt.Errorf("outbound ping miss")); fired {
		t.Fatalf("demoted a peer that still holds a live accepted binding")
	}

	d, ok := protocol.ReadPeerStatus(p.Store(), p.LocationIndex(), string(p.PeerID()), remoteHash)
	if !ok || d.Status != types.PeerStatusConnected {
		t.Fatalf("status = %q (present=%v), want connected — a live accepted path remained", d.Status, ok)
	}
	if _, ok := poolBound(p, peerID); ok {
		t.Fatalf("the dead outbound binding was not evicted")
	}
	if !deadOutbound.closed {
		t.Fatalf("the dead outbound connection was not closed")
	}
	if p.inboundForReentry(peerID) != liveAccepted {
		t.Fatalf("the live accepted binding was evicted")
	}
}

// TestOwnPingIsNotActivityForTheLoop is the GO-K1 teeth: adaptive suppression
// MUST exclude the loop's OWN last ping, or a jittered sleep (≤ interval) makes
// `Since(ownPing) < interval` true on the very next tick and the loop pings
// every OTHER tick — ~1.75× the §5.4.1 detection bound (found by entity-core-rust
// reading 2e5dff0, ROUTING-2026-10-01-a §3.1b). Row 2 is the state the loop is
// in on every tick after its first successful ping.
//
// Mutation (teeth): drop the `t.After(ownPing)` exclusion in
// activityShouldSuppressPing (suppress on any recent stamp) → row 2 flips to
// true, which is the every-other-tick bug.
func TestOwnPingIsNotActivityForTheLoop(t *testing.T) {
	p := startPeer(t)
	peerID := remoteFixture(t)
	const interval = 100 * time.Millisecond

	// Row 1: no activity at all → do NOT suppress (send the ping).
	if p.activityShouldSuppressPing(peerID, interval, time.Time{}) {
		t.Fatalf("row 1: suppressed with no recorded activity")
	}

	// Row 2 (GO-K1): the only recent activity IS our own last ping — its stamp
	// is exactly ownPing. MUST NOT suppress, or cadence halves under jitter.
	ownPing := p.markPeerActivity(peerID)
	if p.activityShouldSuppressPing(peerID, interval, ownPing) {
		t.Fatalf("row 2 (GO-K1): the loop's own ping suppressed its own next tick")
	}

	// Row 3: real traffic lands AFTER our ping, within the window → suppress.
	time.Sleep(2 * time.Millisecond)
	p.markPeerActivity(peerID) // dispatch traffic, strictly newer than ownPing
	if !p.activityShouldSuppressPing(peerID, interval, ownPing) {
		t.Fatalf("row 3: real traffic newer than our own ping did not suppress")
	}

	// Row 4: the newest activity is older than the window → do NOT suppress.
	if p.activityShouldSuppressPing(peerID, time.Nanosecond, ownPing) {
		t.Fatalf("row 4: suppressed on activity older than the window")
	}
}

// TestLiveEndpointPrefersOutbound pins liveEndpoint's selection: outbound pool
// first (one loop watches one binding for a peer dialed-and-accepted), else the
// §6.11 accepted inbound, else nil.
func TestLiveEndpointPrefersOutbound(t *testing.T) {
	p := startPeer(t)
	peerID := remoteFixture(t)

	if ep := p.liveEndpoint(peerID); ep != nil {
		t.Fatalf("liveEndpoint on an unbound peer = %v, want nil", ep)
	}

	accepted := &Connection{}
	p.registerInboundForReentry(peerID, accepted)
	if ep := p.liveEndpoint(peerID); ep != remoteEndpoint(accepted) {
		t.Fatalf("liveEndpoint with only an accepted binding = %v, want the accepted conn", ep)
	}

	outbound := &fakeEndpoint{}
	poolBind(p, peerID, outbound)
	if ep := p.liveEndpoint(peerID); ep != remoteEndpoint(outbound) {
		t.Fatalf("liveEndpoint with both bindings = %v, want the outbound (preferred)", ep)
	}
}
