package peer

import (
	"context"
	"errors"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/handler"
)

// The dial-only option at the outbound layer. It is go's own SDK-layer
// feature (core/handler's package documentation, "The dial-only option"): not
// a protocol rule, never on the wire. Core 0.8.4.15 (-O) took the mode out of
// the protocol and left it, and its code, to the host; arch's B-505 places it
// among the SDK conventions.
//
// Enforcement is at one funnel, establishRemote, which every road that can
// begin a session passes: a dispatch (remoteExecute, RemoteExecuteWithIncluded,
// the dispatcher's RemoteExecute), the raw-frame relay hop (SendRawFrameTo),
// HeldGrant, and EnsureConnected (system/network maintain-peer and reconnect).
// Under the mark it reaches only openSessionTo and never the pool dial, the
// §10.3 live-establishment seam or the obligation-5 gate. remoteExecute and
// RemoteExecuteWithIncluded answer its refusal before the §10.2 store-and-
// forward seam. The dials themselves (Connect, ConnectWebSocket, DiscoveryDial)
// and the seam (tryEstablishLive) refuse under the mark as a floor beneath it.
// TestEverySessionOpeningCallIsBehindTheDialOnlyFunnel (cmd/internal/hygiene)
// fails on a call to any of them outside this set.

// ErrNoOpenConnection is the dial-only refusal: a dispatch marked with
// handler.ContextOpenConnectionOnly (or WithOpenConnectionOnly) found no open
// session with its target, so nothing was sent and no session was begun.
// Callers answer it 503 no_open_connection (handler.CodeNoOpenConnection), go's
// local code. Only code inside this package sees the sentinel: a dispatch to a
// remote target crosses the dispatch boundary as that 503 response, so a
// caller above it classifies by the code, never by errors.Is. It is not a failure observation: nothing about the target was
// learned, so it writes no peer status.
var ErrNoOpenConnection = errors.New("no_open_connection: no session is open with the target, and a dial-only dispatch begins none")

// noOpenConnection is ErrNoOpenConnection as the caller-side answer.
func noOpenConnection(peerID crypto.PeerID) (*handler.Response, error) {
	return handler.NewErrorResponse(503, handler.CodeNoOpenConnection,
		"no session is open with "+string(peerID)+", and this dispatch may not begin one (dial-only)")
}

// openSessionTo is an open session with peerID, in either direction, that is
// active: not closed and not draining. The pooled outbound one first, else a
// full-duplex session peerID opened to us. The peer's system/peer/status does
// not enter the test. It establishes nothing, and it never waits on an
// establishment another dispatch started.
func (p *Peer) openSessionTo(ctx context.Context, peerID crypto.PeerID) remoteEndpoint {
	if ep := p.pooledRemote(peerID); ep != nil && endpointActive(ep) {
		return ep
	}
	if inbound := p.reentryEndpoint(ctx, peerID); inbound != nil && endpointActive(inbound) {
		return inbound
	}
	return nil
}

// endpointActive reports a session that is active, read from the connection:
// not closed, and not draining (a draining session admits no new request).
func endpointActive(ep remoteEndpoint) bool {
	if ep == nil || ep.IsClosed() {
		return false
	}
	if c, ok := ep.(*Connection); ok && c.draining.Load() {
		return false
	}
	return true
}
