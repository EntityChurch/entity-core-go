package attestation

import (
	"go.entitychurch.org/entity-core-go/core/capability"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
)

// supersede's `previous_hash` is a hash the caller names (arch
// ROUTING-2026-12-09-q §5). ENTITY-CORE-PROTOCOL §6.8, "A hash the request
// names is authority to nothing": supersede reads the entity it names (it
// copies its attesting and attested into a statement it binds where the
// caller can read it), so the entity is admitted only when it is
//
//  1. supplied: its bytes arrived in this request's `included`, under the
//     hash the peer computes; or
//  2. readable: it is bound at a path the request names, and a `get` of that
//     path by the principal passes in system/tree's frame. The one path
//     supersede names is its resource target. The peer never searches for
//     another path at which the hash happens to be bound (§6.8), and that
//     the content store holds it admits it for no one.
//
// An inadmissible hash is answered as a hash not held: the same status, code
// and body, at the same step (§6.8), so supersede is not a probe of which
// attestations the peer holds. The peer's own act (no principal, core -C
// Amendment 1) is not judged by the rule and reads what it holds.

// previousNotHeld is supersede's one answer for a previous_hash that is not
// held or not admitted. The code is undefined in the spec and filed (B-507);
// the message names nothing the two cases could differ by.
func previousNotHeld() (*handler.Response, error) {
	return handler.NewErrorResponse(404, "previous_not_found",
		"supersede: previous_hash names no attestation this request supplied or may read at its resource path")
}

// admitPrevious returns the attestation previous_hash names when it is
// admitted for this request, and false when it is not held or not admitted.
func admitPrevious(hctx *handler.HandlerContext, path string, h hash.Hash) (types.AttestationData, bool, error) {
	if h.IsZero() {
		return types.AttestationData{}, false, nil
	}
	if hctx.PeerOwnAct() {
		return loadHeld(hctx, h)
	}
	// Supplied: keyed by the hash the peer computes, never by the caller's key.
	if e, ok := hctx.Included[h]; ok && e.ContentHash == h && e.Validate() == nil {
		if e.Type != types.TypeAttestation {
			return types.AttestationData{}, false, errString("previous_hash names a " + e.Type + ", not a " + types.TypeAttestation)
		}
		att, err := types.AttestationDataFromEntity(e)
		if err != nil {
			return types.AttestationData{}, false, errString("previous_hash: " + err.Error())
		}
		return att, true, nil
	}
	// Readable: the principal is checked before the binding is looked up, so
	// a refused path is refused whether or not anything is bound there.
	if path == "" || hctx.LocationIndex == nil || !principalMayGet(hctx, path) {
		return types.AttestationData{}, false, nil
	}
	if bound, ok := hctx.LocationIndex.Get(path); !ok || bound != h {
		return types.AttestationData{}, false, nil
	}
	return loadHeld(hctx, h)
}

// loadHeld reads an admitted hash from the store. Bytes that are gone are
// not held; an entity that is held and admitted but is not an attestation is
// the caller's to be told about.
func loadHeld(hctx *handler.HandlerContext, h hash.Hash) (types.AttestationData, bool, error) {
	e, ok := hctx.Store.Get(h)
	if !ok {
		return types.AttestationData{}, false, nil
	}
	if e.Type != types.TypeAttestation {
		return types.AttestationData{}, false, errString("previous_hash names a " + e.Type + ", not a " + types.TypeAttestation)
	}
	att, err := types.AttestationDataFromEntity(e)
	if err != nil {
		return types.AttestationData{}, false, errString("previous_hash: " + err.Error())
	}
	return att, true, nil
}

// principalMayGet reports whether the principal's own capability covers
// system/tree `get` on path, read in its granter frame: what the principal
// could already read (the reading ext/content Readable and ext/revision
// historyReadable take). A principal that does not decode, or whose granter
// frame does not resolve, reads nothing; no principal reads only on the
// peer's own act.
func principalMayGet(hctx *handler.HandlerContext, path string) bool {
	if hctx.CallerCapability.ContentHash.IsZero() {
		return hctx.PeerOwnAct()
	}
	capData, err := capability.DecodeCapability(hctx.CallerCapability)
	if err != nil {
		return false
	}
	frame, err := hctx.CallerGranterFrame()
	if err != nil {
		return false
	}
	return capability.CheckPathPermission("get", path, capData, "system/tree", hctx.LocalPeerID, frame)
}
