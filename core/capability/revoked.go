package capability

import (
	"encoding/hex"

	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// RevocationContext carries the resolvers is_revoked needs to walk the chain
// and read markers (core rev 3 S-7). It maps to the spec's context fields:
//
//   - ContentStore: ctx.content_store — local content store.
//   - LocationIndex: ctx.entity_tree — where the markers live. REQUIRED: with
//     no tree a verifier cannot read a single marker, so IsRevoked fails
//     closed (revoked) rather than report "not revoked" for a check it could
//     not make.
//   - Included: ctx.included — the envelope's `included` map, or nil when no
//     envelope context is active. Callers that have an envelope MUST populate
//     it so cross-peer chain links resolve.
//
// There is no capability-path field: a capability's storage path is an index,
// and a missing or rebound path is not evidence either way (S-7).
type RevocationContext struct {
	ContentStore  store.ContentStore
	LocationIndex store.LocationIndex
	Included      map[hash.Hash]entity.Entity
	// KeyCache is S-9's bounded cache of revocations for keys this peer does
	// not know (core rev 4); nil holds nothing.
	KeyCache *PeerRevocationCache
}

// IsRevoked implements §5.1 `is_revoked(capability, ctx)` as amended by core
// post-0.8.3.25 S-7 (rev 2: every link; rev 3: markers are the sole
// authority). A chain is revoked if ANY link has a marker at
// system/capability/revocations/{hex(link_hash)}. A cycle, an unresolvable
// parent, an undecodable link, or a context with no tree → revoked
// (fail-closed).
//
// Before rev 2 only the ROOT was read, while §6.2 `revoke` writes its marker
// at the revoked token's own hash — so revoking any delegated or intermediate
// token was a no-op (TestIsRevokedChecksEveryLink_K23). Before rev 3 an
// unbound or rebound storage path also counted as revoked, which a renewal
// that rebinds the path turned into the revocation of every delegation through
// the old token, and a re-bind turned into un-revocation
// (TestIsRevokedPathIsAnIndex).
func IsRevoked(capEntity entity.Entity, rctx RevocationContext) bool {
	if rctx.LocationIndex == nil {
		return true
	}
	current := capEntity
	visited := make(map[hash.Hash]struct{}, 4)
	for {
		if _, seen := visited[current.ContentHash]; seen {
			return true
		}
		visited[current.ContentHash] = struct{}{}
		if markerExists(current.ContentHash, rctx) {
			return true
		}
		capData, err := types.CapabilityTokenDataFromEntity(current)
		if err != nil {
			return true
		}
		// S-9: a chain with a link granted or held by a revoked key is
		// revoked.
		if anyKeyRevoked(capData, rctx) {
			return true
		}
		// Rev 4: a multi-granter root is revoked when fewer than `threshold`
		// live, unwithdrawn signatures remain.
		if mg, multi := capData.Granter.Multi(); multi && !multiRootLive(current, mg, capData.CreatedAt, rctx) {
			return true
		}
		if capData.Parent == nil {
			return false
		}
		parent, ok := resolveCapAncestor(*capData.Parent, rctx)
		if !ok {
			return true
		}
		current = parent
	}
}

// markerExists is S-7's `marker_exists(h, ctx)`: a marker at the link's own
// hash (the full 33-byte wire form, hex).
func markerExists(h hash.Hash, rctx RevocationContext) bool {
	_, marked := rctx.LocationIndex.Get(RevocationsRoot + "/" + hex.EncodeToString(h.Bytes()))
	return marked
}

// resolveCapAncestor looks up a parent capability by hash. Tries the local
// content store first, then the envelope's `included` map (the spec is
// store-then-included; the included map carries cross-peer chain links the
// receiver hasn't otherwise persisted).
func resolveCapAncestor(h hash.Hash, rctx RevocationContext) (entity.Entity, bool) {
	if rctx.ContentStore != nil {
		if ent, ok := rctx.ContentStore.Get(h); ok {
			return ent, true
		}
	}
	if rctx.Included != nil {
		if ent, ok := rctx.Included[h]; ok {
			return ent, true
		}
	}
	return entity.Entity{}, false
}

// AuthorGrantedAtOrAbove is §6.2 case (b)'s granter test (core rev 5 S-7):
// author is the single granter of the target or of any link upstream of it,
// walking the chain as carried in `included`. The chain's validity to this
// peer is the caller's (VerifyChainForRevoke); this answers only "did the
// author confer a link at or above the target?". A multi-granter root's
// constituents are NOT granters of anything: alone, one of N conferred
// nothing, and a veto below a K-of-N root is what the threshold denies. A
// constituent's revoke OF THE ROOT is a withdrawal (IsConstituentWithdrawal),
// never a marker.
func AuthorGrantedAtOrAbove(target entity.Entity, author hash.Hash, included map[hash.Hash]entity.Entity) bool {
	if author.IsZero() || included == nil {
		return false
	}
	chain, err := CollectAuthorityChain(target, IncludedResolver(included))
	if err != nil {
		return false
	}
	for _, link := range chain {
		data, err := types.CapabilityTokenDataFromEntity(link)
		if err != nil {
			return false
		}
		if g, single := data.Granter.SingleHash(); single && g == author {
			return true
		}
	}
	return false
}

// IsConstituentWithdrawal reports whether a case-(b) revoke of target by
// author is a multi-granter constituent withdrawing its own signature (core
// rev 5 S-7): target is a multi-granter root, author is one of its signers,
// and author is not the root's `audience` — the audience's own revoke of the
// root is case (a), which writes a marker. The audience is resolved from the
// author's system/peer in `included`; an author whose key cannot be resolved
// is not the audience.
func IsConstituentWithdrawal(target entity.Entity, author hash.Hash, included map[hash.Hash]entity.Entity) bool {
	data, err := types.CapabilityTokenDataFromEntity(target)
	if err != nil || data.Parent != nil {
		return false
	}
	mg, multi := data.Granter.Multi()
	if !multi || !mg.HasSigner(author) {
		return false
	}
	if idEnt, ok := included[author]; ok && idEnt.ContentHash == author {
		if pid, err := peerIDFromPeerEntity(idEnt); err == nil && string(pid) == mg.Audience {
			return false
		}
	}
	return true
}
