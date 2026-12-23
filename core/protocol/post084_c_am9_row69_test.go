package protocol

import (
	"errors"
	"testing"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	ecerrors "go.entitychurch.org/entity-core-go/core/errors"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"

	"github.com/fxamacker/cbor/v2"
)

// TestPost084CAm9Row69_AnAuthorNamingNoKeyTypeIs401 is core -C Am. 9 row 69 at
// §5.2 step 2: an author whose system/peer names no key_type string verifies
// nothing, so the request has no verified signer: 401, never 400
// unsupported_key_type. The control is a key_type string this peer does not
// verify, which stays 400 (-C row 4).
// Mutation: drop the NamesKeyType guard in authenticateRequest → the absent
// and null arms read ErrUnsupportedKeyType, red.
func TestPost084CAm9Row69_AnAuthorNamingNoKeyTypeIs401(t *testing.T) {
	localKP, _ := crypto.Generate()
	localIdentity, _ := localKP.IdentityEntity()

	envFor := func(author entity.Entity) entity.Envelope {
		capEntity, _ := types.CapabilityTokenData{
			Grants: []types.GrantEntry{{
				Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
				Resources:  types.CapabilityScope{Include: []string{"system/tree/*"}},
				Operations: types.CapabilityScope{Include: []string{"get"}},
			}},
			Granter:   types.SingleSigGranter(localIdentity.ContentHash),
			Grantee:   author.ContentHash,
			CreatedAt: 1000,
		}.ToEntity()
		capSig, _ := types.SignatureData{Target: capEntity.ContentHash, Signer: localIdentity.ContentHash,
			Signature: localKP.Sign(capEntity.ContentHash.Bytes())}.ToEntity()
		paramsRaw, _ := ecf.Encode(map[string]string{"path": "system/tree/test"})
		paramsEntity, _ := entity.NewEntity("system/tree/get-request", cbor.RawMessage(paramsRaw))
		encodedParams, _ := ecf.Encode(paramsEntity)
		execEntity, _ := types.ExecuteData{
			RequestID:  "req-row69",
			URI:        "entity://" + string(localKP.PeerID()) + "/system/tree",
			Operation:  "get",
			Params:     cbor.RawMessage(encodedParams),
			Author:     author.ContentHash,
			Capability: capEntity.ContentHash,
		}.ToEntity()
		sig, _ := types.SignatureData{Target: execEntity.ContentHash, Signer: author.ContentHash,
			Signature: make([]byte, 64)}.ToEntity()
		return entity.NewEnvelope(execEntity, map[hash.Hash]entity.Entity{
			author.ContentHash:        author,
			localIdentity.ContentHash: localIdentity,
			capEntity.ContentHash:     capEntity,
			capSig.ContentHash:        capSig,
			sig.ContentHash:           sig,
		})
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
		name   string
		author entity.Entity
	}{
		{"key_type absent", peerWith(map[string]any{"public_key": make([]byte, 32)})},
		{"key_type null", peerWith(map[string]any{"public_key": make([]byte, 32), "key_type": nil})},
	} {
		err := VerifyRequest(envFor(tc.author), localKP.PeerID())
		if !errors.Is(err, ecerrors.ErrAuthenticationFailed) || errors.Is(err, ecerrors.ErrUnsupportedKeyType) {
			t.Errorf("%s: %v, want ErrAuthenticationFailed (401) and never ErrUnsupportedKeyType", tc.name, err)
		}
	}

	// Control: a key_type string this peer does not verify stays 400.
	err := VerifyRequest(envFor(peerWith(map[string]any{"public_key": make([]byte, 32), "key_type": "no-such-algorithm"})), localKP.PeerID())
	if !errors.Is(err, ecerrors.ErrUnsupportedKeyType) {
		t.Errorf("control: a key_type string this peer does not verify: %v, want ErrUnsupportedKeyType (400)", err)
	}
}
