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
	revoked, err := Revocation(capEntity, rctx)
	return revoked || err != nil
}

// Revocation is IsRevoked with its store failures kept apart. A marker read
// that fails is (false, err wrapping ErrStorage), never "no marker": core -K
// DRAFT 3 §3.3, Amendment 1 item 3 — "a failure reading a marker fails the
// operation with 500 storage_error; it is never read as a marker that is
// absent" (S-2). A caller that answers on the wire maps err to 500
// storage_error; IsRevoked, which has no error channel, reads it as revoked.
func Revocation(capEntity entity.Entity, rctx RevocationContext) (bool, error) {
	if rctx.LocationIndex == nil {
		return true, nil
	}
	current := capEntity
	visited := make(map[hash.Hash]struct{}, 4)
	for {
		if _, seen := visited[current.ContentHash]; seen {
			return true, nil
		}
		visited[current.ContentHash] = struct{}{}
		marked, err := markerExists(current.ContentHash, rctx)
		if err != nil {
			return false, err
		}
		if marked {
			return true, nil
		}
		capData, err := types.CapabilityTokenDataFromEntity(current)
		if err != nil {
			return true, nil
		}
		if capData.Parent == nil {
			return false, nil
		}
		parent, ok, err := resolveCapAncestor(*capData.Parent, rctx)
		if err != nil {
			return false, err
		}
		if !ok {
			return true, nil
		}
		current = parent
	}
}

// markerExists is S-7's `marker_exists(h, ctx)`: a marker at the link's own
// hash (the full 33-byte wire form, hex). A read that fails is an error,
// never an absent marker (S-2).
func markerExists(h hash.Hash, rctx RevocationContext) (bool, error) {
	_, marked, err := store.GetChecked(rctx.LocationIndex, RevocationsRoot+"/"+hex.EncodeToString(h.Bytes()))
	return marked, err
}

// resolveCapAncestor looks up a parent capability by hash. Tries the local
// content store first, then the envelope's `included` map (the spec is
// store-then-included; the included map carries cross-peer chain links the
// receiver hasn't otherwise persisted).
//
// A content-store read that fails is an error, never "not held" (F-6): it is
// returned before `included` is consulted, so a failed read is not masked by
// a carried copy either.
func resolveCapAncestor(h hash.Hash, rctx RevocationContext) (entity.Entity, bool, error) {
	if rctx.ContentStore != nil {
		ent, ok, err := store.GetEntityChecked(rctx.ContentStore, h)
		if err != nil {
			return entity.Entity{}, false, err
		}
		if ok {
			return ent, true, nil
		}
	}
	if rctx.Included != nil {
		if ent, ok := rctx.Included[h]; ok {
			return ent, true, nil
		}
	}
	return entity.Entity{}, false, nil
}
