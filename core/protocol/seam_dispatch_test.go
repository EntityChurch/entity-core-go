package protocol

import (
	"context"
	"testing"

	"github.com/fxamacker/cbor/v2"

	"go.entitychurch.org/entity-core-go/core/capability"
	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// TestSeamNeedsACapabilityCoveringIt pins core rev 10 §7 (K-35, mode on): a
// seam is authorized like any other operation, by a capability covering
// system/validate/*, which neither the floor nor `default` may be. go reads
// that as a chain whose root names the seams (RootNamesSeams): a wildcard
// root — the open-access floor, however wide — is 403 capability_denied, and
// a root that names system/validate/* is admitted. Revision 8's "a caller the
// operator did not choose" is gone, and nothing is looked up.
func TestSeamNeedsACapabilityCoveringIt(t *testing.T) {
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
	mint := func(grants []types.GrantEntry, created uint64) (entity.Entity, entity.Entity) {
		c, _ := types.CapabilityTokenData{Grants: grants, Granter: types.SingleSigGranter(localID.ContentHash), Grantee: callerID.ContentHash, CreatedAt: created}.ToEntity()
		s, _ := types.SignatureData{Target: c.ContentHash, Signer: localID.ContentHash, Algorithm: "ed25519", Signature: localKP.Sign(c.ContentHash.Bytes())}.ToEntity()
		return c, s
	}
	// The handler's own grant, as seeding binds it — a different token,
	// granted to this peer itself.
	hg, _ := types.CapabilityTokenData{Grants: wild, Granter: types.SingleSigGranter(localID.ContentHash), Grantee: localID.ContentHash, CreatedAt: 999}.ToEntity()
	hgSig, _ := types.SignatureData{Target: hg.ContentHash, Signer: localID.ContentHash, Algorithm: "ed25519", Signature: localKP.Sign(hg.ContentHash.Bytes())}.ToEntity()
	_, _ = cs.Put(hg)
	_ = li.Set("system/capability/grants/system/validate/echo", hg.ContentHash)
	_, _ = cs.Put(hgSig)
	_ = li.Set(types.LocalSignaturePath(hg.ContentHash), hgSig.ContentHash)

	send := func(id string, capEnt, capSig entity.Entity) uint {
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
	floorCap, floorSig := mint(wild, 1000)
	if st := send("floor", floorCap, floorSig); st != 403 {
		t.Fatalf("a seam under a wildcard root that does not name the seams answered %d, want 403", st)
	}
	named := append(append([]types.GrantEntry(nil), wild...), types.GrantEntry{
		Handlers:   types.CapabilityScope{Include: []string{capability.SeamsPrefix + "*"}},
		Resources:  types.CapabilityScope{Include: []string{"*"}},
		Operations: types.CapabilityScope{Include: []string{"*"}},
	})
	opCap, opSig := mint(named, 1001)
	if st := send("operator", opCap, opSig); st != 200 {
		t.Fatalf("a seam under a root that names system/validate/* answered %d, want 200", st)
	}
}

// TestSeamSubDispatchNeedsARootThatNamesIt pins core rev 10 §7 on the
// in-process path. A sub-dispatch is decided on the executing handler's grant
// (§6.8), and every handler declaring no scope holds the default self-grant —
// `*` on every axis. Without the seam gate here, any handler that dispatches a
// URI its caller chose (compute, continuation) reaches system/validate/* for a
// caller the wire path refuses. A grant whose root names the seams is still
// admitted.
func TestSeamSubDispatchNeedsARootThatNamesIt(t *testing.T) {
	localKP, _ := crypto.Generate()
	localID, _ := localKP.IdentityEntity()

	reg := handler.NewRegistry()
	reg.Register("system/validate/echo", &echoHandler{})
	cs := store.NewMemoryContentStore()
	li := store.NewNamespacedIndex(store.NewMemoryLocationIndex(), string(localKP.PeerID()))
	if err := SeedHandlersFromRegistry(cs, li, reg); err != nil {
		t.Fatal(err)
	}
	d := NewDispatcher(reg, cs, li, localKP, nil)
	_, _ = cs.Put(localID)

	wild := []types.GrantEntry{{
		Handlers:   types.CapabilityScope{Include: []string{"*"}},
		Resources:  types.CapabilityScope{Include: []string{"/*/*"}},
		Operations: types.CapabilityScope{Include: []string{"*"}},
	}}
	sub := func(grants []types.GrantEntry) uint {
		g, _ := types.CapabilityTokenData{Grants: grants, Granter: types.SingleSigGranter(localID.ContentHash), Grantee: localID.ContentHash}.ToEntity()
		_, _ = cs.Put(g)
		hctx := &handler.HandlerContext{LocalPeerID: d.LocalPeerID, Store: cs, LocationIndex: li,
			HandlerGrant: g, HandlerPattern: "app/compute-like", AuthorHash: localID.ContentHash}
		raw, _ := ecf.Encode("x")
		p, _ := entity.NewEntity("primitive/any", cbor.RawMessage(raw))
		resp, err := d.makeLocalExecute(context.Background(), hctx)(context.Background(), "system/validate/echo", "echo", p)
		if err != nil {
			t.Fatal(err)
		}
		return resp.Status
	}
	if st := sub(wild); st != 403 {
		t.Fatalf("a sub-dispatch to a seam under the default wildcard self-grant answered %d, want 403", st)
	}
	named := append(append([]types.GrantEntry(nil), wild...), types.GrantEntry{
		Handlers:   types.CapabilityScope{Include: []string{capability.SeamsPrefix + "*"}},
		Resources:  types.CapabilityScope{Include: []string{"/*/*"}},
		Operations: types.CapabilityScope{Include: []string{"*"}},
	})
	if st := sub(named); st != 200 {
		t.Fatalf("a sub-dispatch to a seam under a grant whose root names it answered %d, want 200", st)
	}
}
