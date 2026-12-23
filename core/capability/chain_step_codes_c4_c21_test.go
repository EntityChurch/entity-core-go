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

// TestChainLinkSignatureCodes is post-0.8.4 -C rows 4 and 21 at the chain
// step: a link whose granter's key_type this peer does not verify is 400
// unsupported_key_type (§7.3), and a link with no verifying signature by its
// granter is the walker's unannotated DENY, 403 capability_denied. Both were
// ErrAuthenticationFailed (401) until 2026-12-06. Mutation: map either back
// to ErrAuthenticationFailed → its arm fails.
func TestChainLinkSignatureCodes(t *testing.T) {
	now := uint64(time.Now().UnixMilli())
	exp := now + 3_600_000
	grant := []types.GrantEntry{{Handlers: types.CapabilityScope{Include: []string{"system/tree"}},
		Resources: types.CapabilityScope{Include: []string{"/*/*"}}, Operations: types.CapabilityScope{Include: []string{"get"}}}}
	localKP, _ := crypto.Generate()
	localID, _ := localKP.IdentityEntity()
	leafKP, _ := crypto.Generate()
	leafID, _ := leafKP.IdentityEntity()

	chain := func(mid entity.Entity, midSig []byte) (entity.Entity, map[hash.Hash]entity.Entity) {
		root, err := types.CapabilityTokenData{Grants: grant, Granter: types.SingleSigGranter(localID.ContentHash),
			Grantee: mid.ContentHash, CreatedAt: now, ExpiresAt: &exp}.ToEntity()
		if err != nil {
			t.Fatal(err)
		}
		rootSig := signCap(t, localKP, root, localID.ContentHash)
		p := root.ContentHash
		child, err := types.CapabilityTokenData{Grants: grant, Granter: types.SingleSigGranter(mid.ContentHash),
			Grantee: leafID.ContentHash, Parent: &p, CreatedAt: now, ExpiresAt: &exp}.ToEntity()
		if err != nil {
			t.Fatal(err)
		}
		childSig, err := types.SignatureData{Target: child.ContentHash, Signer: mid.ContentHash, Signature: midSig}.ToEntity()
		if err != nil {
			t.Fatal(err)
		}
		inc := map[hash.Hash]entity.Entity{}
		for _, e := range []entity.Entity{localID, mid, leafID, root, rootSig, child, childSig} {
			inc[e.ContentHash] = e
		}
		return child, inc
	}

	unverifiable, err := types.PeerData{PublicKey: make([]byte, 64), KeyType: crypto.KeyTypeStringExperimentalTest}.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	child, inc := chain(unverifiable, make([]byte, 64))
	if err := VerifyChain(child, inc, localKP.PeerID()); !errors.Is(err, ecerrors.ErrUnsupportedKeyType) {
		t.Errorf("a link granted by a key_type this peer does not verify: %v, want ErrUnsupportedKeyType (400)", err)
	}

	midKP, _ := crypto.Generate()
	midID, _ := midKP.IdentityEntity()
	child, inc = chain(midID, make([]byte, 64))
	if err := VerifyChain(child, inc, localKP.PeerID()); !errors.Is(err, ecerrors.ErrCapabilityDenied) || errors.Is(err, ecerrors.ErrAuthenticationFailed) {
		t.Errorf("a link whose granter's signature does not verify: %v, want ErrCapabilityDenied (403)", err)
	}

	// Control: the same chain, signed, verifies.
	child, inc = chain(midID, nil)
	good := signCap(t, midKP, child, midID.ContentHash)
	inc[good.ContentHash] = good
	for h, e := range inc {
		if e.Type == types.TypeSignature {
			if sd, _ := types.SignatureDataFromEntity(e); sd.Target == child.ContentHash && h != good.ContentHash {
				delete(inc, h)
			}
		}
	}
	if err := VerifyChain(child, inc, localKP.PeerID()); err != nil {
		t.Errorf("control: the signed chain was refused: %v", err)
	}
}
