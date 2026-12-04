package protocol

import (
	"context"
	"encoding/hex"
	"testing"

	"github.com/fxamacker/cbor/v2"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// TestSeamNeedsAnOperatorChosenChain pins core rev 7 R-3 (K-35, mode on): a
// call under system/validate/* on a capability whose root grantee nobody
// chose — the floor's authority, however wide a deployment made it — is 403
// capability_denied; the same capability is admitted once the operator names
// its grantee by an exact-match policy entry with non-empty grants.
func TestSeamNeedsAnOperatorChosenChain(t *testing.T) {
	localKP, _ := crypto.Generate()
	callerKP, _ := crypto.Generate()
	localID, _ := localKP.IdentityEntity()
	callerID, _ := callerKP.IdentityEntity()

	reg := handler.NewRegistry()
	reg.Register("system/validate/echo", &echoHandler{})
	cs := store.NewMemoryContentStore()
	li := store.NewNamespacedIndex(store.NewMemoryLocationIndex(), string(localKP.PeerID()))
	if err := SeedHandlersFromRegistry(cs, li, reg); err != nil {
		t.Fatal(err)
	}
	d := NewDispatcher(reg, cs, li, localKP, nil)
	d.LocalIdentityHash = localID.ContentHash
	_, _ = cs.Put(localID)

	wild := []types.GrantEntry{{
		Handlers:   types.CapabilityScope{Include: []string{"*"}},
		Resources:  types.CapabilityScope{Include: []string{"*"}},
		Operations: types.CapabilityScope{Include: []string{"*"}},
	}}
	capEnt, _ := types.CapabilityTokenData{Grants: wild, Granter: types.SingleSigGranter(localID.ContentHash), Grantee: callerID.ContentHash, CreatedAt: 1000}.ToEntity()
	capSig, _ := types.SignatureData{Target: capEnt.ContentHash, Signer: localID.ContentHash, Algorithm: "ed25519", Signature: localKP.Sign(capEnt.ContentHash.Bytes())}.ToEntity()
	// The handler's own grant, as seeding binds it — a different token,
	// granted to this peer itself.
	hg, _ := types.CapabilityTokenData{Grants: wild, Granter: types.SingleSigGranter(localID.ContentHash), Grantee: localID.ContentHash, CreatedAt: 999}.ToEntity()
	hgSig, _ := types.SignatureData{Target: hg.ContentHash, Signer: localID.ContentHash, Algorithm: "ed25519", Signature: localKP.Sign(hg.ContentHash.Bytes())}.ToEntity()
	_, _ = cs.Put(hg)
	_ = li.Set("system/capability/grants/system/validate/echo", hg.ContentHash)
	_, _ = cs.Put(hgSig)
	_ = li.Set(types.LocalSignaturePath(hg.ContentHash), hgSig.ContentHash)

	send := func(id string) uint {
		raw, _ := ecf.Encode("x")
		p, _ := entity.NewEntity("primitive/any", cbor.RawMessage(raw))
		params, _ := ecf.Encode(p)
		ex, _ := types.ExecuteData{RequestID: id, URI: "entity://" + string(localKP.PeerID()) + "/system/validate/echo", Operation: "echo",
			Params: cbor.RawMessage(params), Author: callerID.ContentHash, Capability: capEnt.ContentHash}.ToEntity()
		sig, _ := types.SignatureData{Target: ex.ContentHash, Signer: callerID.ContentHash, Algorithm: "ed25519", Signature: callerKP.Sign(ex.ContentHash.Bytes())}.ToEntity()
		env := entity.NewEnvelope(ex, map[hash.Hash]entity.Entity{callerID.ContentHash: callerID, localID.ContentHash: localID, capEnt.ContentHash: capEnt, capSig.ContentHash: capSig, sig.ContentHash: sig})
		resp, err := d.DispatchEnvelope(context.Background(), env, nil)
		if err != nil {
			t.Fatal(err)
		}
		rd, _ := types.ExecuteResponseDataFromEntity(resp.Root)
		return rd.Status
	}
	if st := send("floor"); st != 403 {
		t.Fatalf("a seam on a chain rooted at no chosen grantee answered %d, want 403", st)
	}
	pe, _ := types.CapabilityPolicyEntryData{PeerPattern: hex.EncodeToString(callerID.ContentHash.Bytes()), Grants: wild}.ToEntity()
	_, _ = cs.Put(pe)
	_ = li.Set("system/capability/policy/"+hex.EncodeToString(callerID.ContentHash.Bytes()), pe.ContentHash)
	if st := send("chosen"); st != 200 {
		t.Fatalf("the operator named the grantee; the seam answered %d, want 200", st)
	}
}
