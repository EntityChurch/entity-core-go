package validate

import "go.entitychurch.org/entity-core-go/core/entity"

// Thread H — HTTP transport for the relay-categories cohort gate.
//
// ⛔ RETIRED with the live-http fence (arch ROUTING-2026-11-16-h §2):
// `relay_multi_peer`, `relay_offline_delivery` and
// `relay_offline_delivery_registry` rode HTTP when -http-peers was set.
// Live http now carries no session at any seat, so these categories publish
// TCP or WebSocket profiles only; -http-peers no longer changes their
// substrate. The http arm comes back with NETWORK's redesign.

// transportProfileForPeer returns a transport-profile entity for the
// peer at clients[i]. Selection precedence (Thread F + Thread H):
//
//  1. wsURLs[i] non-empty  → WebSocketProfileData (§6.5.2b)
//  2. fallback              → TCPProfileData (§4.1)
//
// httpURLs is accepted and not read: live http is fenced.
//
// Lex-sort under §6.5 D-1 lands "primary" (TCP) before "primary-http"
// before "primary-ws"; for the per-relay-test profile we publish at
// the chosen substrate, so when the test installs a WS profile the
// relay path resolves WS first. This is the single seam Thread F
// added to Thread H — the three callers below pass the (httpURLs,
// wsURLs) pair straight through.
func transportProfileForPeer(clients []*PeerClient, i int, httpURLs, wsURLs []string) entity.Entity {
	peerID := string(clients[i].RemotePeerID())
	if i < len(wsURLs) && wsURLs[i] != "" {
		return wsProfileEntityFor(peerID, wsURLs[i])
	}
	return tcpProfileEntityFor(peerID, clients[i].addr)
}

// wsURLForPeer returns the WebSocket-live URL for clients[i] when set, "" otherwise.
func wsURLForPeer(i int, wsURLs []string) string {
	if i < len(wsURLs) {
		return wsURLs[i]
	}
	return ""
}
