package protocol

import (
	"fmt"

	"go.entitychurch.org/entity-core-go/core/capability"
	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
)

// authorizeOutboundSubdispatch implements the §6.8 / §5.2 dispatch gate for a
// locally-originated sub-dispatch, as corrected by 0.8.2.19 (Delta E1, the
// confused-deputy fix F67). It runs before the sub-dispatch leaves the peer and
// returns ("", "", true) when authorized; otherwise a (code, message) for a 403.
//
// ONE GATE, ONE EXEMPTION (ENTITY-CORE-PROTOCOL §1.4 line 315):
//
//	The executing handler's grant is the gate, on all four dimensions (§6.8
//	Level 1). A valid credential minted BY the target peer relaxes Dimension 4
//	(peers) — and only Dimension 4 — to the target. What the credential
//	covers is the target's to decide, on arrival (core
//	PROPOSAL-POST-0.8.3.33-I, which drops the sender-side "own four
//	dimensions" clause). The target answers WHERE; the handler's grant still
//	answers WHAT.
//
// So the three authority states are:
//
//   - HANDLER GRANT ALONE (no valid credential) — Dimensions 1-4 all decided by
//     the executing handler's grant. A handler whose grant carries no peers
//     scope covering the target cannot reach a foreign peer. This is the
//     escalation Dimension 4 exists to close — the bootstrap grant is a ceiling
//     a caller must not steer past.
//   - HANDLER GRANT + TARGET-MINTED CREDENTIAL — Dimensions 1-3 still decided by
//     the handler grant; Dimension 4 (peers) relaxed to the target the
//     credential was minted by. The credential answers only WHERE it may go;
//     the handler's grant still answers WHAT it may do there.
//   - ABSENT — no handler grant at all. MUST deny (403). A target-minted
//     credential relaxes ONE dimension of a grant; it is NOT a grant, so it
//     cannot supply Dimensions 1-3 on its own. This is the heart of F67: a
//     credential is never a standalone authorizer.
//
// Why this is the confused-deputy fix. The presented credential arrives as a
// caller-supplied parameter (execOpts.Capability, from the scaffold's dispatch
// params). Before E1 a valid credential authorized the sub-dispatch on its own
// four dimensions, with the handler's grant never consulted — so a caller
// holding any target→this-peer capability could steer ANY handler past its own
// grant, using this peer as a deputy. E1 makes the handler grant the
// unconditional gate on what the dispatch may do, so the credential can only
// widen WHERE, never WHAT (§6.8; EXTENSION-CONTINUATION §3.6b Level-1/Level-2).
//
// It is disjoint from §6.2's confused-deputy rule on the caller_capability: the
// presented credential's chain ROOT must be the target (verifyRootGranter), so
// a propagated caller_capability rooted elsewhere does not relax Dimension 4 and
// the handler grant gates unrelaxed.
func (d *Dispatcher) authorizeOutboundSubdispatch(uri, operation string, resource *types.ResourceTarget, presentedCap entity.Entity, includedChain []entity.Entity, ambientGrant entity.Entity) (string, string, bool) {
	targetPeer := capability.ExtractPeer(uri, d.LocalPeerID)
	handlerPattern := entity.ExtractHandlerPath(uri)
	execData := types.ExecuteData{URI: uri, Operation: operation, Resource: resource}

	// Did the target mint this credential for this peer? If so it relaxes
	// Dimension 4 (peers) ONLY — it does NOT short-circuit the gate and does
	// NOT supply Dimensions 1-3. A credential failing a provenance check (not
	// target-rooted, wrong grantee, chain does not verify) does not relax
	// anything; the handler grant then gates unrelaxed. Its coverage, expiry
	// and revocation are the target's, on arrival (-I I1).
	relaxPeers := presentedCap.Type != "" &&
		d.presentedAuthorizes(presentedCap, includedChain, targetPeer)

	// The gate is the executing handler's grant. With no handler grant there is
	// nothing to authorize Dimensions 1-3, so even a valid credential cannot
	// authorize the sub-dispatch (§5.2 absent authority — a credential relaxes
	// one dimension of a grant, it is not a grant).
	if ambientGrant.Type == "" {
		return "capability_denied", fmt.Sprintf(
			"outbound sub-dispatch to peer %s refused: the executing handler holds no grant to authorize it (§6.8 Level 1 — the handler's grant is the dispatch gate; a target-minted credential relaxes only Dimension 4, it cannot supply the handler grant)",
			targetPeer), false
	}

	capData, err := types.CapabilityTokenDataFromEntity(ambientGrant)
	if err != nil {
		return "capability_denied", "outbound sub-dispatch: decode handler grant: " + err.Error(), false
	}
	granterPeerID, gerr := capability.ResolveGranterPeerID(capData.Granter, d.Store, d.LocalPeerID)
	if gerr != nil {
		return "capability_denied", "outbound sub-dispatch: handler-grant granter unresolvable: " + gerr.Error(), false
	}

	// The handler grant gates all four dimensions; Dimension 4 is relaxed iff a
	// valid target-minted credential covers the target (relaxPeers).
	// -41-C F8: the target handler is on another peer and declares nothing
	// here, so a grant entry carrying `constraints` is unreadable for it and
	// the pre-flight fails closed; the target judges the constraint itself.
	if !capability.CheckPermissionRelaxPeersForHandler(execData, capData, handlerPattern, d.LocalPeerID, granterPeerID, relaxPeers, nil) {
		if relaxPeers {
			// The credential relaxed WHERE, but the handler's own grant does not
			// authorize WHAT. This is exactly the confused-deputy case E1 closes:
			// before E1 the credential alone authorized it.
			return "capability_denied", fmt.Sprintf(
				"outbound sub-dispatch to peer %s refused: a valid target-minted credential relaxed the peers dimension, but the executing handler's grant does not authorize this operation/handler/resource (§6.8 — the handler's grant answers WHAT; a credential answers only WHERE, it cannot widen the handler's operations/handlers/resources)",
				targetPeer), false
		}
		return "capability_denied", fmt.Sprintf(
			"outbound sub-dispatch to peer %s not authorized by the executing handler's grant (§5.2/§6.8 — no target-minted credential relaxes Dimension 4, and the handler grant does not scope this operation/handler/resource/peer; a handler with no peers scope covering the target cannot reach a foreign peer)",
			targetPeer), false
	}
	return "", "", true
}

// presentedAuthorizes reports whether presentedCap is a credential the target
// minted for this peer — i.e. whether it relaxes Dimension 4 of the
// handler-grant gate (0.8.2.19 E1). It is NOT a standalone authorizer: its TRUE
// result relaxes only the peers dimension of the executing handler's grant (see
// authorizeOutboundSubdispatch); the handler grant still decides
// operations/handlers/resources.
//
// It checks provenance only (core PROPOSAL-POST-0.8.3.33-I §3): grantee = local
// peer, the chain verifies (signatures, linkage, attenuation), and its ROOT is a
// SINGLE-sig granter == target (E3/F66). It does NOT judge the credential's own
// four dimensions, its expiry or its revocation (-I I1): the target holds the
// handler table, the markers and the clock those read, and decides them on
// arrival. A sender cannot know which handler the target resolves (§6.6), so no
// sender-side reading of Dimension 1 agrees with the target's on a uri that
// carries a suffix — a deliver_token naming system/inbox, for a delivery to
// system/inbox/{name}, was refused here before -I.
func (d *Dispatcher) presentedAuthorizes(capEnt entity.Entity, includedChain []entity.Entity, targetPeer crypto.PeerID) bool {
	// Build the included map: the chain the caller carried in-band (granter
	// identity + signatures), the presented cap itself, and this peer's own
	// identity so the grantee resolves during chain validation.
	included := make(map[hash.Hash]entity.Entity, len(includedChain)+2)
	for _, e := range includedChain {
		included[e.ContentHash] = e
	}
	included[capEnt.ContentHash] = capEnt
	if localIdent, ok := d.Store.Get(d.LocalIdentityHash); ok {
		included[d.LocalIdentityHash] = localIdent
	}

	// grantee = local peer (§5.2); granter = target peer (§3.6) as a property
	// of the chain ROOT, not the leaf — a re-attenuated credential
	// (EXTENSION-CONTINUATION §4.2 case 3, rooted at the target and delegated
	// down to a leaf granted to this peer) is still one the target minted; the
	// chain walk (§5.5), structure only, since each link's validity interval
	// is the target's to judge (-I I1); and a SINGLE-sig root (E3 / F66,
	// 0.8.2.19, fail-closed: a K-of-N root merely including the target is not
	// the target's sole authority, and must not relax Dimension 4). This is
	// also what rejects the confused-deputy caller_capability (§6.2/§6.20): a
	// cap rooted at a peer other than the target falls back to the ambient
	// arm. The predicate is capability.MintedFor, which the subscribe
	// handler's deliver-token provenance check shares.
	if !capability.MintedFor(capEnt, included, targetPeer, d.LocalIdentityHash) {
		d.debugf("outbound sub-dispatch: the presented credential is not one %s minted for this peer", targetPeer)
		return false
	}
	return true
}
