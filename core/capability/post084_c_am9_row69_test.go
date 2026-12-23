package capability

import (
	"errors"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	ecerrors "go.entitychurch.org/entity-core-go/core/errors"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
)

// TestPost084CAm9Row69_AGranterNamingNoKeyTypeIsDeniedNotUnsupported is core
// -C Am. 9 row 69 at §5.5's single-sig signature: a granter whose system/peer
// names no key_type string verifies nothing, so the link is 403
// capability_denied, never 400 unsupported_key_type. The control is a key_type
// string this peer does not verify, which stays 400 (-C row 4).
// Mutation: drop the NamesKeyType guard in verifyLinkSignature's single-sig arm
// → the absent and null arms read ErrUnsupportedKeyType, red.
func TestPost084CAm9Row69_AGranterNamingNoKeyTypeIsDeniedNotUnsupported(t *testing.T) {
	now := uint64(time.Now().UnixMilli())
	exp := now + 3_600_000
	grant := []types.GrantEntry{{Handlers: types.CapabilityScope{Include: []string{"system/tree"}},
		Resources: types.CapabilityScope{Include: []string{"/*/*"}}, Operations: types.CapabilityScope{Include: []string{"get"}}}}
	localKP, _ := crypto.Generate()
	localID, _ := localKP.IdentityEntity()
	leafKP, _ := crypto.Generate()
	leafID, _ := leafKP.IdentityEntity()

	chain := func(mid entity.Entity) (entity.Entity, map[hash.Hash]entity.Entity) {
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
		childSig, err := types.SignatureData{Target: child.ContentHash, Signer: mid.ContentHash, Signature: make([]byte, 64)}.ToEntity()
		if err != nil {
			t.Fatal(err)
		}
		inc := map[hash.Hash]entity.Entity{}
		for _, e := range []entity.Entity{localID, mid, leafID, root, rootSig, child, childSig} {
			inc[e.ContentHash] = e
		}
		return child, inc
	}
	peerWith := func(data map[string]any) entity.Entity {
		raw, err := ecf.Encode(data)
		if err != nil {
			t.Fatal(err)
		}
		e, err := entity.NewEntityFormat(hash.AlgorithmSHA256, types.TypePeer, cbor.RawMessage(raw))
		if err != nil {
			t.Fatal(err)
		}
		return e
	}

	for _, tc := range []struct {
		name string
		mid  entity.Entity
	}{
		{"key_type absent", peerWith(map[string]any{"public_key": make([]byte, 32)})},
		{"key_type null", peerWith(map[string]any{"public_key": make([]byte, 32), "key_type": nil})},
	} {
		child, inc := chain(tc.mid)
		err := VerifyChain(child, inc, localKP.PeerID())
		if !errors.Is(err, ecerrors.ErrCapabilityDenied) || errors.Is(err, ecerrors.ErrUnsupportedKeyType) {
			t.Errorf("%s: %v, want ErrCapabilityDenied (403) and never ErrUnsupportedKeyType", tc.name, err)
		}
	}

	// Control: a key_type string this peer does not verify stays 400.
	child, inc := chain(peerWith(map[string]any{"public_key": make([]byte, 32), "key_type": "no-such-algorithm"}))
	if err := VerifyChain(child, inc, localKP.PeerID()); !errors.Is(err, ecerrors.ErrUnsupportedKeyType) {
		t.Errorf("control: a key_type string this peer does not verify: %v, want ErrUnsupportedKeyType (400)", err)
	}
}
