package identity

import (
	"fmt"
	"strings"

	"go.entitychurch.org/entity-core-go/core/capability"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// IDENTITY repair set §7.6 item 4 (ruled 2026-11-09): when peer_config's
// minted_under is revoked, the controller caps minted from that record are
// revoked with it, by §6.4's cascade — a marker at each cap's revocation
// path. A caller with no expires_at gives the record and its caps none, so
// time cannot bound them and revocation must. The presented chain is rooted
// at this peer, so every marker that ends the link is bound here, and a
// marker binding is the one event that can end it; expiry needs no cascade,
// since every cap expires no later than the record (rule 2).
//
// onRevocationMarker reports whether evt is a revocation marker in this
// peer's namespace, and if one was bound, re-reads the record. A marker in a
// multi-binding write is judged after the write's last binding.
func (h *Handler) onRevocationMarker(evt store.TreeChangeEvent) bool {
	ns, bare := store.SplitNamespace(evt.Path)
	if !strings.HasPrefix(bare, capability.RevocationsRoot+"/") {
		return false
	}
	h.mu.RLock()
	local := string(h.peerID)
	h.mu.RUnlock()
	if ns != local || evt.ChangeType == store.ChangeDeleted {
		return true
	}
	if evt.Context != nil && evt.Context.Scope != nil {
		evt.Context.Scope.Defer("identity/peer-config-cascade", h.cascadePeerConfigLink)
		return true
	}
	h.cascadePeerConfigLink()
	return true
}

// cascadePeerConfigLink is §7.6 item 4's cascade as repair set §7.9 rule 2
// rules it: every controller cap this peer granted under a link that no
// longer holds is marked, whichever record is bound now — read from the
// index, never by recomputing the current record's caps (which missed every
// cap a replaced record minted: py A-PY-09a-1's escape, at all three seats).
// A record the peer wrote as its own act has no link and is never cascaded.
//
// The markers it writes re-enter through onRevocationMarker. cascadeLinks
// already runs to a fixed point, so a re-entry while one is running only asks
// it to go round once more.
func (h *Handler) cascadePeerConfigLink() {
	if !h.cascading.CompareAndSwap(false, true) {
		h.cascadeAgain.Store(true)
		return
	}
	defer h.cascading.Store(false)
	h.mu.RLock()
	cs, li, peerID := h.cs, h.li, h.peerID
	h.mu.RUnlock()
	if cs == nil || li == nil {
		return
	}
	hctx := handler.OwnCodeContext(cs, li, peerID, h.identityHash(), handlerPattern) // core -C Am. 8 §14: the handler's grant, never the peer's own act
	for {
		h.cascadeAgain.Store(false)
		if failed := cascadeLinks(hctx); failed > 0 {
			_, _, _ = emitControllerEvent(hctx, types.EventSubkindRecoverySignal, HandlerIDRevokeLocalCaps,
				hash.Hash{}, types.KindRevocation, "cap_revoke_failed", fmt.Sprintf("%d controller caps under an ended link were not marked", failed))
		}
		if !h.cascadeAgain.Load() {
			return
		}
	}
}
