package capability

import (
	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// multiRootLive is the revocation half of a multi-granter root's validity
// (core rev 4 S-7, §5.5 M6): the root is valid while at least `threshold` of
// its constituent signatures verify, belong to keys that are not revoked
// (S-9), and have not been withdrawn. So a root signed by exactly `threshold`
// constituents dies when one withdraws; one signed by more survives until the
// count falls below `threshold`; and losing one key does not kill a grant with
// slack — which is what K-of-N exists for.
//
// Signatures resolve from `included`, then from the signer's invariant-pointer
// slot in the tree (§3.5). Each one is verified here, never counted on
// presence.
func multiRootLive(root entity.Entity, mg types.MultiGranter, at uint64, rctx RevocationContext) bool {
	seen := make(map[hash.Hash]struct{}, len(mg.Signers))
	var live uint64
	for _, signer := range mg.Signers {
		if _, dup := seen[signer]; dup {
			continue
		}
		seen[signer] = struct{}{}
		if _, withdrawn := rctx.LocationIndex.Get(WithdrawalPathFor(root.ContentHash, signer)); withdrawn {
			continue
		}
		if KeyRevoked(rctx.ContentStore, rctx.LocationIndex, rctx.KeyCache, signer, &at) {
			continue
		}
		if constituentSigned(root.ContentHash, signer, rctx) {
			live++
		}
	}
	return live >= mg.Threshold
}

func constituentSigned(target, signer hash.Hash, rctx RevocationContext) bool {
	idEnt, ok := resolveCapAncestor(signer, rctx)
	if !ok {
		return false
	}
	idData, err := types.PeerDataFromEntity(idEnt)
	if err != nil {
		return false
	}
	ktByte, ok := idData.KeyTypeByte()
	if !ok {
		return false
	}
	verifies := func(sigEnt entity.Entity) bool {
		sd, err := types.SignatureDataFromEntity(sigEnt)
		return err == nil && sd.Signer == signer && sd.Target == target &&
			crypto.Verify(ktByte, idData.PublicKey, target.Bytes(), sd.Signature)
	}
	if sigEnt, ok := findSignatureBySigner(target, signer, rctx.Included); ok && verifies(sigEnt) {
		return true
	}
	pid, err := crypto.PeerIDFromPublicKey(idData.PublicKey, ktByte)
	if err != nil || rctx.ContentStore == nil {
		return false
	}
	for _, p := range []string{types.InvariantSignaturePath(string(pid), target), types.LocalSignaturePath(target)} {
		if h, ok := rctx.LocationIndex.Get(p); ok {
			if sigEnt, ok := rctx.ContentStore.Get(h); ok && verifies(sigEnt) {
				return true
			}
		}
	}
	return false
}

// GroupHeld reports whether the local peer holds mg's group (core rev 6 S-7,
// "A group the local peer holds"; rev 7 "The group lookup re-checks what it
// found"): the group entity — mg's signers sorted bytewise, its threshold,
// hashed under this peer's own format — is bound at
// system/capability/multi-granters/{hex(h)}, the bound hash IS h, and the
// stored entity decodes to a well-formed group (sorted, distinct, M3). One
// lookup, no scan. Anything else is no group.
func GroupHeld(li store.LocationIndex, cs store.ContentStore, mg types.MultiGranter) bool {
	if li == nil || cs == nil {
		return false
	}
	want, err := mg.GroupEntity()
	if err != nil {
		return false
	}
	bound, ok := li.Get(types.GroupPath(want.ContentHash))
	if !ok || bound != want.ContentHash {
		return false
	}
	ent, ok := cs.Get(bound)
	if !ok || ent.Type != types.TypeMultiGranterGroup || ent.Validate() != nil {
		return false
	}
	var got types.MultiGranterGroup
	if err := ecf.Decode(ent.Data, &got); err != nil {
		return false
	}
	return got.Valid()
}

// SignedByLocal reports whether a signature by the local peer (identity
// localID) over target is bound at this peer's own signature slot and
// verifies.
func SignedByLocal(li store.LocationIndex, cs store.ContentStore, target, localID hash.Hash) bool {
	if li == nil || cs == nil {
		return false
	}
	idEnt, ok := cs.Get(localID)
	if !ok {
		return false
	}
	idData, err := types.PeerDataFromEntity(idEnt)
	if err != nil {
		return false
	}
	kt, ok := idData.KeyTypeByte()
	if !ok {
		return false
	}
	pid, err := crypto.PeerIDFromPublicKey(idData.PublicKey, kt)
	if err != nil {
		return false
	}
	for _, p := range []string{types.InvariantSignaturePath(string(pid), target), types.LocalSignaturePath(target)} {
		h, ok := li.Get(p)
		if !ok {
			continue
		}
		sigEnt, ok := cs.Get(h)
		if !ok {
			continue
		}
		sd, err := types.SignatureDataFromEntity(sigEnt)
		if err == nil && sd.Signer == localID && sd.Target == target &&
			crypto.Verify(kt, idData.PublicKey, target.Bytes(), sd.Signature) {
			return true
		}
	}
	return false
}
