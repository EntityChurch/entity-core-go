package network

import (
	"crypto/rand"
	"encoding/hex"
	"strings"
	"sync"
	"time"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// session is the in-memory bookkeeping for one maintained peer relationship.
// Per §12.4 session/backoff/concurrency handling is implementation-defined;
// the durable half (the continuation graph, the subscriptions) lives in the
// tree — this struct only carries what the retry loop needs between requests.
type session struct {
	mu sync.Mutex

	peerID     crypto.PeerID
	remoteHash hash.Hash // canonical identity hash — the status-path key
	sessionID  string
	chainID    string

	// params is the maintain-request this session was created with; the
	// backoff continuation re-EXECUTEs maintain-peer with exactly these.
	params types.MaintainRequestData

	// subscriptionIDs are the lifecycle subscriptions (on-disconnect +
	// on-reconnect deliveries); release-peer unsubscribes them.
	subscriptionIDs []string

	// failingSince is a FALLBACK episode start (ms since epoch, 0 = not
	// failing) for the derived §2.2 pacing. The authoritative stamp is the
	// status entity's failing_since, written by the demotion seam and read
	// back from the tree — that is the copy that survives a restart, and the
	// one retryState prefers.
	//
	// This exists because a peer that never connected has no demotion
	// transition to stamp: a failed DIAL writes no status entity (only a
	// transport error on an established connection does). Without a local
	// stamp its pacing would restart from min_ms on every attempt. Whether
	// a failed dial against a MAINTAINED peer should itself write a §3.13
	// demotion is a real cross-impl question, routed to arch 2026-07-16
	// ("failing_since when never connected").
	// Until it is ruled, this keeps the never-connected curve growing without
	// inventing a write site.
	failingSince uint64

	// retryTimer is the pending backoff-advance timer, if any. Guarded by
	// mu; release-peer stops it.
	retryTimer *time.Timer

	// graphInstalled marks that the §4.1 continuations + subscriptions
	// exist in the tree, so re-entries (backoff retries) skip re-creation
	// of the subscriptions (continuation re-puts are content-idempotent).
	graphInstalled bool
}

// isGraphInstalled reports whether this session's §4.1 graph is installed —
// M1's test for "a relationship exists".
func (s *session) isGraphInstalled() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.graphInstalled
}

// result is the §2.1 maintain-result naming this relationship.
func (s *session) result() types.MaintainResultData {
	s.mu.Lock()
	defer s.mu.Unlock()
	return types.MaintainResultData{
		PeerID:        string(s.peerID),
		SessionID:     s.sessionID,
		Subscriptions: append([]string(nil), s.subscriptionIDs...),
		ChainID:       s.chainID,
	}
}

// maintainGate serializes maintain-peer's decide-and-install for one peer
// (M3). Reference-counted so the map holds only peers with a call in flight.
type maintainGate struct {
	mu    sync.Mutex
	users int
}

// lockMaintain takes peerID's gate and returns its release.
func (h *Handler) lockMaintain(peerID crypto.PeerID) func() {
	h.mu.Lock()
	if h.maintainGates == nil {
		h.maintainGates = make(map[crypto.PeerID]*maintainGate)
	}
	g := h.maintainGates[peerID]
	if g == nil {
		g = &maintainGate{}
		h.maintainGates[peerID] = g
	}
	g.users++
	h.mu.Unlock()

	g.mu.Lock()
	return func() {
		g.mu.Unlock()
		h.mu.Lock()
		g.users--
		if g.users == 0 {
			delete(h.maintainGates, peerID)
		}
		h.mu.Unlock()
	}
}

// getSession returns the session for peerID, if any.
func (h *Handler) getSession(peerID crypto.PeerID) *session {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.sessions[peerID]
}

// hasTreeResidentGraph reports whether a durable §4.1 relationship graph for
// peerID survives in the tree — the backoff continuation, the on-disconnect or
// the on-reconnect standing continuation. This is the evidence of a prior
// maintain relationship that outlives the process, so it answers "have I
// maintained this peer before?" without a live connection (workbench-go row 11).
func (h *Handler) hasTreeResidentGraph(li store.LocationIndex, peerID crypto.PeerID) bool {
	if li == nil {
		return false
	}
	for _, path := range []string{backoffPath(peerID), onDisconnectPath(peerID), onReconnectPath(peerID)} {
		if _, ok := li.Get(path); ok {
			return true
		}
	}
	return false
}

// recoverSession returns the in-memory session for peerID, or rebuilds one from
// the tree-resident graph when the map has none but the durable graph survives
// (workbench-go row 11). The Handler.sessions map dies with the process while
// the continuation graph and lifecycle subscriptions are tree-resident and
// restored at open — so after a restart the two 404 sites (handleReconnect,
// handleRestoreSubscriptions) that key on the map would refuse a relationship
// that is fully alive, and the restored subscriptions dispatch into the hole,
// binding one permanent lost marker per peer-status transition, forever. A
// rebuilt session carries a fresh session/chain id (the durable graph paths are
// peer-keyed, so the identities are correlation-only) and is marked
// graphInstalled so no duplicate subscriptions are created. Returns nil only
// when there is genuinely no relationship — in memory or in the tree.
func (h *Handler) recoverSession(peerID crypto.PeerID, li store.LocationIndex) *session {
	if s := h.getSession(peerID); s != nil {
		return s
	}
	if !h.hasTreeResidentGraph(li, peerID) {
		return nil
	}
	remoteHash, err := types.ComputePeerIdentityHashFromPeerID(peerID)
	if err != nil {
		return nil
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	// Re-check under the lock: a concurrent maintain-peer may have created it.
	if s, ok := h.sessions[peerID]; ok {
		return s
	}
	sid := newSessionID()
	s := &session{
		peerID:         peerID,
		remoteHash:     remoteHash,
		sessionID:      sid,
		chainID:        newChainID("network-maintain", sid),
		graphInstalled: true, // the graph is already in the tree
	}
	h.sessions[peerID] = s
	return s
}

// getOrCreateSession returns the existing session for peerID or creates one.
// The bool reports whether it already existed.
func (h *Handler) getOrCreateSession(peerID crypto.PeerID, remoteHash hash.Hash, params types.MaintainRequestData) (*session, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if s, ok := h.sessions[peerID]; ok {
		return s, true
	}
	sid := newSessionID()
	s := &session{
		peerID:     peerID,
		remoteHash: remoteHash,
		sessionID:  sid,
		chainID:    newChainID("network-maintain", sid),
		params:     params,
	}
	h.sessions[peerID] = s
	return s, false
}

// dropSession removes and returns the session for peerID, stopping any
// pending retry timer.
func (h *Handler) dropSession(peerID crypto.PeerID) *session {
	h.mu.Lock()
	s := h.sessions[peerID]
	delete(h.sessions, peerID)
	h.mu.Unlock()
	if s != nil {
		s.mu.Lock()
		if s.retryTimer != nil {
			s.retryTimer.Stop()
			s.retryTimer = nil
		}
		s.mu.Unlock()
	}
	return s
}

// newSessionID generates a random 16-hex-char session identifier.
func newSessionID() string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		// Fallback: time-derived — uniqueness within a peer's lifetime is
		// all the session id carries.
		return hex.EncodeToString([]byte(time.Now().String()))[:16]
	}
	return hex.EncodeToString(b[:])
}

// newChainID builds a §3.11 chain id from a label and a discriminator.
//
// A chain_id MUST be a SINGLE PATH SEGMENT: it is a path segment in the §3.10.6
// marker tree (.../lost/{chain_id}/{step_index}/{reason}/{marker}), so a value
// containing "/" silently forks into extra levels and the nominal shape stops
// being walkable at a fixed depth. Hence "network-maintain-{sid}", not the
// "network/maintain/{sid}" this used to mint. Separators are normalised rather
// than trusted, since the label and discriminator both come from callers.
//
// The value is otherwise OPAQUE — §3.11 gives chain_id no format, and nothing
// parses one. The label is there for a human reading a marker path.
func newChainID(label, discriminator string) string {
	seg := label + "-" + discriminator
	return strings.ReplaceAll(seg, "/", "-")
}

// newSubChainID mints a fresh §3.11 chain id for a sub-chain dispatched under
// parent. The parent edge is carried by bounds.parent_chain_id, NOT by nesting
// it into this string — that is exactly the mistake the single-segment rule
// exists to prevent.
func newSubChainID(label string) string {
	return newChainID(label, newSessionID())
}

// retryState derives the §2.2 pacing for the session's current failure
// episode as of nowMs, and reports the episode start it used.
//
// Nothing counts attempts. The episode start is the only state, and the
// TREE's failing_since wins when present: it is durable, so a process that
// restarts beside a long-dead peer re-derives a large attempt count and a
// max-length wait instead of redialing in min_ms. sess.failingSince is only
// the fallback for a peer that never connected (see the field's comment).
//
// A caller that has just observed a failure and finds no episode anywhere is
// starting one — hence stamp, below.
func (h *Handler) retryState(sess *session, nowMs uint64) (types.RetryState, uint64) {
	failingSince := uint64(0)
	if st, ok := h.readPeerStatus(sess); ok {
		failingSince = st.FailingSince
	}
	if failingSince == 0 {
		sess.mu.Lock()
		failingSince = sess.failingSince
		sess.mu.Unlock()
	}
	if failingSince == 0 {
		return types.RetryState{}, 0
	}
	sess.mu.Lock()
	cfg := sess.params.EffectiveBackoff()
	sess.mu.Unlock()
	return cfg.DeriveRetryState(failingSince, nowMs), failingSince
}

// Path scheme for the §4.1 graph. The two inbox residents are
// subscription-delivery targets (delivery EXECUTEs `receive`, which is the
// inbox handler's advance seam); the backoff continuation lives in the §11
// managed namespace and is advanced directly by the handler — never via
// system/inbox/* (marker-proposal §5 discipline).
func onDisconnectPath(peerID crypto.PeerID) string {
	return "system/inbox/network/" + string(peerID) + "/on-disconnect"
}

func onReconnectPath(peerID crypto.PeerID) string {
	return "system/inbox/network/" + string(peerID) + "/on-reconnect"
}

func backoffPath(peerID crypto.PeerID) string {
	return "system/network/peers/" + string(peerID) + "/on-reconnect-backoff"
}

// peerPath is the managed-namespace path naming one peer: the resource the
// on-disconnect continuation's on_error delivers to.
func peerPath(peerID crypto.PeerID) string {
	return "system/network/peers/" + string(peerID)
}

// peerFromPath is the peer a system/network/peers/{peer}[/...] path names,
// qualified or not, or "" when it names none.
func peerFromPath(p string) crypto.PeerID {
	const seg = "system/network/peers/"
	i := strings.Index(p, seg)
	if i < 0 || (i > 0 && p[i-1] != '/') {
		return ""
	}
	rest := p[i+len(seg):]
	if j := strings.IndexByte(rest, '/'); j >= 0 {
		rest = rest[:j]
	}
	return crypto.PeerID(rest)
}

func inboxPrefix(peerID crypto.PeerID) string {
	return "system/inbox/network/" + string(peerID) + "/"
}

func managedPrefix(peerID crypto.PeerID) string {
	return "system/network/peers/" + string(peerID) + "/"
}
