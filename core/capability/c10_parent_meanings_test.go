package capability

import (
	"errors"
	"testing"
	"time"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/entity"
	ecerrors "go.entitychurch.org/entity-core-go/core/errors"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
)

// TestStoredGrantPresentedAsTokenIsRefused is core post-0.8.3.25 B C-10 as
// ruled (DRAFT 3): S-15's link is `minted_under`, never §5.5's `parent`, and a
// presented capability that carries it is refused 403 capability_denied.
//
// It began as the evidence for the ruling. Under the shared `parent`, a stored
// grant presented as a token was chain-walked across the S-15 link and failed
// linkage: closed. Renamed, the walker no longer sees a link, and the same
// grant — signed by its peer — verifies as a root token with its registering
// token never consulted: open. The refusal is what keeps it closed.
// Mutation: drop the MintedUnder refusal in verifyChain → the stored grant
// verifies and this test fails.
func TestStoredGrantPresentedAsTokenIsRefused(t *testing.T) {
	now := uint64(time.Now().UnixMilli())
	localKP, _ := crypto.Generate()
	callerKP, _ := crypto.Generate()
	localID, _ := localKP.IdentityEntity()
	callerID, _ := callerKP.IdentityEntity()
	scope := []types.GrantEntry{{Handlers: types.CapabilityScope{Include: []string{"system/tree"}}, Resources: types.CapabilityScope{Include: []string{"app/*"}}, Operations: types.CapabilityScope{Include: []string{"get"}}}}
	future := now + 3_600_000

	callerTok, _ := types.CapabilityTokenData{Grants: scope, Granter: types.SingleSigGranter(localID.ContentHash), Grantee: callerID.ContentHash, CreatedAt: now, ExpiresAt: &future}.ToEntity()
	callerSig := signCap(t, localKP, callerTok, localID.ContentHash)

	stored := func(mintedUnder *hash.Hash) (entity.Entity, entity.Entity) {
		g, _ := types.CapabilityTokenData{Grants: scope, Granter: types.SingleSigGranter(localID.ContentHash), Grantee: localID.ContentHash, CreatedAt: now, ExpiresAt: &future, MintedUnder: mintedUnder}.ToEntity()
		return g, signCap(t, localKP, g, localID.ContentHash)
	}
	included := func(extra ...entity.Entity) map[hash.Hash]entity.Entity {
		m := map[hash.Hash]entity.Entity{localID.ContentHash: localID, callerID.ContentHash: callerID, callerTok.ContentHash: callerTok, callerSig.ContentHash: callerSig}
		for _, e := range extra {
			m[e.ContentHash] = e
		}
		return m
	}

	under := callerTok.ContentHash
	g, gs := stored(&under)
	err := VerifyChain(g, included(g, gs), localKP.PeerID())
	if !errors.Is(err, ecerrors.ErrCapabilityDenied) {
		t.Fatalf("a stored grant carrying minted_under, presented as a token: got %v, want ErrCapabilityDenied (C-10)", err)
	}
	g0, gs0 := stored(nil)
	if err := VerifyChain(g0, included(g0, gs0), localKP.PeerID()); err != nil {
		t.Fatalf("control: the same grant without minted_under does not verify (%v), so the refusal above is not about minted_under", err)
	}
}
