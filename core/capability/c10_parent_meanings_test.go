package capability

import (
	"testing"
	"time"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
)

// TestStoredGrantPresentedAsTokenFailsLinkage is the evidence for core
// post-0.8.3.25 B C-10 (`parent` has two meanings). A grant minted at a
// caller's request (register, S-15) records the caller's token as `parent`,
// which S-15 says is not a §5.5 link. Presented as a token, the chain walker
// reads it as one: the caller's token's grantee is the caller, not the stored
// grant's granter, so linkage fails. Today that fails CLOSED. Without a
// `parent` the same grant verifies. If the field is renamed (C-10 reading a),
// the walker no longer sees the link, so the grant would verify with its
// registering token never consulted — rule 3 must then be applied by every
// verifier that admits it, or the rename turns this fail-closed into fail-open.
func TestStoredGrantPresentedAsTokenFailsLinkage(t *testing.T) {
	now := uint64(time.Now().UnixMilli())
	localKP, _ := crypto.Generate()
	callerKP, _ := crypto.Generate()
	localID, _ := localKP.IdentityEntity()
	callerID, _ := callerKP.IdentityEntity()
	scope := []types.GrantEntry{{Handlers: types.CapabilityScope{Include: []string{"system/tree"}}, Resources: types.CapabilityScope{Include: []string{"app/*"}}, Operations: types.CapabilityScope{Include: []string{"get"}}}}
	future := now + 3_600_000

	callerTok, _ := types.CapabilityTokenData{Grants: scope, Granter: types.SingleSigGranter(localID.ContentHash), Grantee: callerID.ContentHash, CreatedAt: now, ExpiresAt: &future}.ToEntity()
	callerSig := signCap(t, localKP, callerTok, localID.ContentHash)

	stored := func(parent *hash.Hash) (entity.Entity, entity.Entity) {
		g, _ := types.CapabilityTokenData{Grants: scope, Granter: types.SingleSigGranter(localID.ContentHash), Grantee: localID.ContentHash, CreatedAt: now, ExpiresAt: &future, Parent: parent}.ToEntity()
		return g, signCap(t, localKP, g, localID.ContentHash)
	}
	included := func(extra ...entity.Entity) map[hash.Hash]entity.Entity {
		m := map[hash.Hash]entity.Entity{localID.ContentHash: localID, callerID.ContentHash: callerID, callerTok.ContentHash: callerTok, callerSig.ContentHash: callerSig}
		for _, e := range extra {
			m[e.ContentHash] = e
		}
		return m
	}

	parent := callerTok.ContentHash
	g, gs := stored(&parent)
	if err := VerifyChain(g, included(g, gs), localKP.PeerID()); err == nil {
		t.Fatal("a stored grant with an S-15 parent verified as a presented token; C-10's premise (it fails linkage) no longer holds")
	}
	g0, gs0 := stored(nil)
	if err := VerifyChain(g0, included(g0, gs0), localKP.PeerID()); err != nil {
		t.Fatalf("control: the same grant without parent does not verify (%v), so the failure above is not about parent", err)
	}
}
