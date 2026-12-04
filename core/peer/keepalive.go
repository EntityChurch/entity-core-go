package peer

import (
	"context"
	"fmt"
	"math/rand/v2"
	"sync"
	"time"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/types"
)

// keepaliveState tracks the per-peer §5.4 keepalive loops and the activity
// timestamps that drive adaptive suppression. One loop per remote peer-id,
// started at EITHER seam where a full-duplex connection for that peer begins —
// the outbound pool insert OR the §6.11 accepted-inbound reentry registration.
// The loop watches whatever full-duplex connection is currently held for the
// peer (liveEndpoint: outbound pool first, else the accepted inbound), so a
// redial does not spawn a second loop and a peer we both dialed and accepted is
// watched on a single binding.
type keepaliveState struct {
	mu sync.Mutex
	// loops marks peer-ids with a running keepalive goroutine.
	loops map[crypto.PeerID]bool
	// lastActivity records the last successful outbound exchange per peer
	// (§5.4 adaptive suppression: keepalive only fires during idle periods).
	lastActivity map[crypto.PeerID]time.Time
}

// startKeepalive launches the §5 application-level keepalive loop for peerID
// unless one is already running. Per Amendment 12 rung 2, keepalive is MUST
// (§12.1) and is NOT disabled when the transport carries its own pings (§5.1).
//
// Two seams start it, and they are asymmetric by §5.0 (1.16,
// PROPOSAL-THE-ACCEPTING-END-WAITS-FOR-A-PING):
//
//   - DIALER (initiator): the outbound pool insert (getRemoteConnection dial,
//     AddRemoteConnection). The initiator pings freely — it chose to connect and
//     the acceptor serves it — and that ping is the evidence the acceptor waits
//     for below.
//   - ACCEPTOR: NOT at the §6.11 reentry registration. The accepting end opens
//     its loop toward the initiator only once it RECEIVES an inbound connect:ping
//     (the serve loop, connection.go), because "every end that implements this
//     extension serves pings" — a ping is the one signal that the initiator
//     serves inbound requests. The earlier unconditional start gated on a
//     registration made for every accepted connection, i.e. on nothing: it pinged
//     client-style initiators, the unsolicited-request hazard core §4.1 names.
//     Until a ping arrives the acceptor detects loss by transport failure alone.
//
// The loop watches liveEndpoint, so it follows a later redial; it is idempotent
// per peer-id (a no-op if a loop is already up), so a peer we both dialed and
// accepted is watched on one binding. http accepting-end and http-poll are
// excluded structurally — they are never *Connection and never register for
// reentry, so liveEndpoint never returns one.
func (p *Peer) startKeepalive(peerID crypto.PeerID) {
	if p.isClosed() || peerID == p.peerID {
		return
	}
	p.keepalive.mu.Lock()
	if p.keepalive.loops == nil {
		p.keepalive.loops = make(map[crypto.PeerID]bool)
	}
	if p.keepalive.loops[peerID] {
		p.keepalive.mu.Unlock()
		return
	}
	p.keepalive.loops[peerID] = true
	p.keepalive.mu.Unlock()
	go p.keepaliveLoop(peerID)
}

// markPeerActivity records a successful exchange with peerID and returns the
// timestamp it stored. The keepalive loop reads lastActivity for §5.4 adaptive
// suppression ("skip ping during active message exchange; any successful
// exchange resets the missed counter"), AND captures this return value for its
// OWN ping so the suppression check can exclude it — see activityShouldSuppressPing.
func (p *Peer) markPeerActivity(peerID crypto.PeerID) time.Time {
	now := time.Now()
	p.keepalive.mu.Lock()
	if p.keepalive.lastActivity == nil {
		p.keepalive.lastActivity = make(map[crypto.PeerID]time.Time)
	}
	p.keepalive.lastActivity[peerID] = now
	p.keepalive.mu.Unlock()
	return now
}

// activityShouldSuppressPing reports whether a NON-keepalive exchange with
// peerID happened within the window — real traffic the §5.4 adaptive
// suppression skips a ping for. The loop's OWN ping pong (whose stamp the caller
// passes as ownPing) is EXCLUDED: §5.4 — "a loop's own ping is not activity for
// that loop."
//
// Why the exclusion is load-bearing, not cosmetic (GO-K1, caught by
// entity-core-rust reading 2e5dff0): markPeerActivity stamps lastActivity on a
// successful pong (it is also the `last_seen` demotion evidence). A jittered
// sleep is ≤ interval by construction, so on the very next tick after a
// successful ping `time.Since(lastActivity) < interval` is true for every draw
// but the exact endpoint — so a check that counted our own ping would suppress
// every other tick, pinging at ~1.75×interval and overshooting §5.4.1's
// detection bound (§5.4.1 / NETWORK 1.15 ③: (max_missed+1)×interval +
// max_missed×timeout) by ~75%. The fixed-interval
// version escaped it only because at J == interval the strict `<` was false; the
// [SHOULD] jitter introduced the bug the [MUST] cadence rule forbids. Only
// activity strictly newer than our own last ping (dispatch traffic, or an
// inbound exchange — §5.0 desync) suppresses the next tick.
func (p *Peer) activityShouldSuppressPing(peerID crypto.PeerID, window time.Duration, ownPing time.Time) bool {
	p.keepalive.mu.Lock()
	defer p.keepalive.mu.Unlock()
	t, ok := p.keepalive.lastActivity[peerID]
	if !ok || time.Since(t) >= window {
		return false
	}
	return t.After(ownPing)
}

// pooledEndpoint returns the outbound pool's current binding for peerID, or
// nil. The keepalive loop re-reads this every tick so it always probes the
// live binding, never a stale handle across a redial.
func (p *Peer) pooledEndpoint(peerID crypto.PeerID) remoteEndpoint {
	p.remote.mu.Lock()
	defer p.remote.mu.Unlock()
	return p.remote.conns[peerID]
}

// liveEndpoint returns the full-duplex connection the §5.4 loop should probe
// for peerID this tick: the outbound pooled binding if one exists, else the
// §6.11 accepted inbound-reentry connection, else nil. Preferring the outbound
// pool means a peer we both dialed and accepted is probed on ONE binding, and
// the single per-peer loop watches whichever side is live — so the per-peer
// system/peer/status is never demoted while either binding is up. Re-read every
// tick, so the loop follows a redial or an inbound reentry without respawning.
func (p *Peer) liveEndpoint(peerID crypto.PeerID) remoteEndpoint {
	if ep := p.pooledEndpoint(peerID); ep != nil {
		return ep
	}
	// inboundForReentry returns a concrete *Connection; guard the nil before it
	// is promoted into the interface (a nil *Connection in a non-nil interface).
	if c := p.inboundForReentry(peerID); c != nil {
		return c
	}
	return nil
}

// jitteredInterval draws the next idle sleep uniformly from
// [0.75 × interval, interval] (§5.0 SHOULD). With both ends running a loop
// (§5.0 [MUST]), two loops started together at establishment would otherwise
// ping in lockstep forever; jitter desynchronizes them so each sees the other's
// ping as recent activity and stays silent. Jitter only SHORTENS a sleep, so
// the detection bound (§5.4.1 / NETWORK 1.15 ③) is unchanged.
func jitteredInterval(interval time.Duration) time.Duration {
	if interval <= 0 {
		return interval
	}
	low := interval * 3 / 4
	return low + time.Duration(rand.Int64N(int64(interval-low)+1))
}

// exitKeepaliveIfUnbound deregisters the loop and returns true iff the peer has
// NO full-duplex binding at all — neither an outbound pooled conn nor a §6.11
// accepted inbound-reentry conn. The binding read happens under keepalive.mu —
// the same lock startKeepalive takes after a (pool or reentry) insert — so the
// loop can never deregister itself concurrently with an insert that saw it
// still registered (which would leave a held connection unwatched).
func (p *Peer) exitKeepaliveIfUnbound(peerID crypto.PeerID) bool {
	p.keepalive.mu.Lock()
	defer p.keepalive.mu.Unlock()
	p.remote.mu.Lock()
	_, pooled := p.remote.conns[peerID]
	_, inbound := p.remote.inboundConns[peerID]
	p.remote.mu.Unlock()
	if pooled || inbound {
		return false
	}
	delete(p.keepalive.loops, peerID)
	return true
}

// dropKeepaliveLoop deregisters the loop unconditionally (peer shutdown).
func (p *Peer) dropKeepaliveLoop(peerID crypto.PeerID) {
	p.keepalive.mu.Lock()
	delete(p.keepalive.loops, peerID)
	p.keepalive.mu.Unlock()
}

// keepaliveLoop is the §5.4 failure-detection loop for one remote peer: ping
// at interval_ms while idle, and on max_missed consecutive misses demote the
// peer to disconnected (reason keepalive-miss) and evict the dead connection
// — completing the Amendment 12 §A3 liveness floor's third write. Loop
// lifetime is bounded by serveCtx (Peer.Close) and by the pool binding: when
// the binding disappears and stays gone, the loop exits; the next pool
// insert restarts it.
func (p *Peer) keepaliveLoop(peerID crypto.PeerID) {
	interval := time.Duration(p.keepaliveCfg.EffectiveIntervalMs()) * time.Millisecond
	timeout := time.Duration(p.keepaliveCfg.EffectiveTimeoutMs()) * time.Millisecond
	maxMissed := p.keepaliveCfg.EffectiveMaxMissed()

	uri := fmt.Sprintf("entity://%s/system/protocol/connect", peerID)
	var sequence, missed uint64
	// ownPing holds the lastActivity stamp this loop set with its own last
	// successful ping, so adaptive suppression can exclude it (§5.4 — a loop's
	// own ping is not activity for that loop; GO-K1).
	var ownPing time.Time
	timer := time.NewTimer(jitteredInterval(interval))
	defer timer.Stop()

	for {
		select {
		case <-p.serveCtx.Done():
			p.dropKeepaliveLoop(peerID)
			return
		case <-timer.C:
		}

		conn := p.liveEndpoint(peerID)
		if conn == nil {
			// The binding is gone. It may have been evicted by the §A1
			// transport-error demotion, which wrote `suspect` and left the
			// escalation to us (PROPOSAL-NETWORK-LIVENESS-REACTIVE-BUILDOUT
			// §A1: "the keepalive/grace path (§5.4) is what escalates suspect
			// → disconnected"). Exiting here on sight of a nil binding made
			// that escalation STRUCTURALLY UNREACHABLE — the demotion evicts
			// and the loop that owes the follow-up write dies with it, so the
			// peer stayed `suspect` forever and the disconnect subscription
			// (§5.4: "this tree write fires the disconnect subscription →
			// continuation handles reconnection") never fired.
			//
			// So take §5.4's own grace step — `sleep(timeout_ms); if not
			// reconnected: update_peer_status(disconnected)` — before
			// deciding. Waiting first also closes the race the status read
			// would otherwise have against the demotion's own write: the
			// eviction happens under the pool lock and the status write lands
			// after it, so a check made at eviction time can see `connected`
			// and wrongly conclude there is nothing to escalate.
			select {
			case <-p.serveCtx.Done():
				p.dropKeepaliveLoop(peerID)
				return
			case <-time.After(timeout):
			}
			if p.liveEndpoint(peerID) != nil {
				// Reconnected within the grace — §5.4's `reconnected(peer_id)`
				// branch. Keep watching the new binding.
				missed = 0
				timer.Reset(jitteredInterval(interval))
				continue
			}
			if p.exitKeepaliveIfUnbound(peerID) {
				p.escalateUnboundSuspect(peerID, fmt.Errorf(
					"keepalive: connection gone and no reconnect within the §5.4 grace (%v)", timeout))
				return
			}
			// Rebound concurrently — keep watching the new binding.
			missed = 0
			timer.Reset(jitteredInterval(interval))
			continue
		}

		// §5.4 adaptive suppression (SHOULD, §12.2): skip the ping during
		// active exchange; a successful exchange resets the missed counter. Our
		// OWN last ping is excluded (ownPing) — counting it halves the cadence
		// under jitter (GO-K1).
		if p.activityShouldSuppressPing(peerID, interval, ownPing) {
			missed = 0
			timer.Reset(jitteredInterval(interval))
			continue
		}

		sequence++
		if err := p.sendKeepalivePing(conn, uri, sequence, timeout); err != nil {
			missed++
			p.debugf("keepalive: ping seq=%d to %s missed (%d/%d): %v", sequence, peerID, missed, maxMissed, err)
			if missed >= maxMissed {
				demoted := p.demotePeerOnKeepaliveMiss(peerID, conn,
					fmt.Errorf("keepalive: %d consecutive misses: %w", missed, err))
				if demoted && p.exitKeepaliveIfUnbound(peerID) {
					return
				}
				// Not demoted (a concurrent re-dial owns liveness now) or
				// already rebound — keep watching the current binding.
				missed = 0
			}
		} else {
			missed = 0
			// §A4 (rung-2 ruling 1): the status entity is TRANSITION-written
			// only — a keepalive success is NOT a tree write. Cadence
			// freshness is impl-internal bookkeeping: the pong is a
			// successful exchange, so record it exactly like dispatch
			// traffic. This one timestamp serves both §5.4 uses — the
			// `last_seen` snapshot a later demotion write carries as its
			// evidence, and (via ownPing) the suppression check, which
			// EXCLUDES this stamp so our own ping does not suppress the next
			// tick (GO-K1).
			ownPing = p.markPeerActivity(peerID)
		}
		timer.Reset(jitteredInterval(interval))
	}
}

// sendKeepalivePing performs one §5.1 ping exchange: EXECUTE
// system/protocol/connect op "ping" with a system/network/ping params
// entity, bounded by timeout_ms. Only a transport failure or timeout is a
// miss: ANY decodable EXECUTE_RESPONSE — even an error status — proves
// protocol-level liveness (§5.1's target is "the handler loop is
// dispatching", the thing transport-level pings can't see), and stays
// tolerant of a peer that predates the ping op.
//
// The ping is a BARE connect EXECUTE — no author, no capability, no signature.
// §4.2 pre-authorizes connect in every state and handlePing is a pure function
// of the ping params, so the keepalive ping carries no authority. It MUST NOT
// go through Connection.Execute, which requires an established session
// capability and authors under selectOutboundCapability: on an ACCEPTED
// connection that capability is the one we minted FOR the dialer (grantee = the
// counterpart), which "cannot authorize anything we author"
// (selectOutboundCapability's own doc). An authored keepalive ping over a
// reused inbound connection was answerable only because handlePing ignores the
// cap — a coincidence, not a design — and it broke the moment a connection held
// no such cap. The bare shape is the one pingServedOnceEstablished (the
// conformance control) already proves, and the one entity-core-{rust,py} send:
// one shape for both roles. (Confirmed as a live acceptor-ping gap by
// entity-core-rust, ROUTING-2026-10-01-a §3.1a.)
func (p *Peer) sendKeepalivePing(conn remoteEndpoint, uri string, sequence uint64, timeout time.Duration) error {
	ctx, cancel := context.WithTimeout(p.serveCtx, timeout)
	defer cancel()
	if c, ok := conn.(*Connection); ok {
		return c.sendConnectPing(ctx, uri, sequence)
	}
	// Non-*Connection endpoints are test doubles only — HTTP is excluded from
	// keepalive structurally (liveEndpoint never returns an *HTTPConnection for
	// the §5.0 accepted-side loop, and the http-poll liveness path is separate).
	// Keep the simple authored path for them.
	ping, err := types.PingData{
		Timestamp: uint64(time.Now().UnixMilli()),
		Sequence:  sequence,
	}.ToEntity()
	if err != nil {
		return fmt.Errorf("encode ping: %w", err)
	}
	_, err = conn.Execute(ctx, uri, "ping", ping, nil)
	return err
}

// lastPeerActivity returns the timestamp of the last successful exchange
// with peerID (dispatch traffic or keepalive pong), if any. Demotion writes
// read it to snapshot the §3.13 `last_seen` — per §A4 the field is a
// transition snapshot ("when I last heard from this peer as of this
// transition", the demotion's evidence), never cadence-refreshed to the
// tree. The rung-2 build originally implemented §5.4's update_last_seen as
// a tree write per the spec as then written; arch ruled that a spec defect
// (ARCH-RESPONSE-NETWORK-A12-RUNG2-GO ruling 1 — §6.6's own fan-out
// rationale applied to the status entity) and re-pinned cadence freshness
// as impl-internal.
func (p *Peer) lastPeerActivity(peerID crypto.PeerID) (time.Time, bool) {
	p.keepalive.mu.Lock()
	defer p.keepalive.mu.Unlock()
	t, ok := p.keepalive.lastActivity[peerID]
	return t, ok
}
