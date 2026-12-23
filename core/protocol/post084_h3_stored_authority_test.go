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
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// TestPost084H3_AStoredChainWithALinkOfAnotherTypeRefusesTheHandler is core
// -H DRAFT 1 row H-3 (§6), in process: a handler grant minted at a caller's
// request rests on the chain it persisted (§6.5). With a link of that chain
// an entity of another type carrying a token's fields, the handler is refused
// at dispatch-time grant validation, 403 permission_denied, and does not run.
// Control: the link a system/capability/token → dispatched.
func TestPost084H3_AStoredChainWithALinkOfAnotherTypeRefusesTheHandler(t *testing.T) {
	for _, typ := range []string{types.TypeCapToken, "primitive/any"} {
		t.Run(typ, func(t *testing.T) {
			localKP, _ := crypto.Generate()
			localID, _ := localKP.IdentityEntity()
			remoteKP, _ := crypto.Generate()
			remoteID, _ := remoteKP.IdentityEntity()
			h := &grant813ScopedHandler{}
			reg := handler.NewRegistry()
			reg.Register("test/scoped", h)
			cs := store.NewMemoryContentStore()
			li := store.NewNamespacedIndex(store.NewMemoryLocationIndex(), string(localKP.PeerID()))
			seedHandlerEntityOnly(t, cs, li, "test/scoped")
			d := NewDispatcher(reg, cs, li, localKP, nil)
			d.LocalIdentityHash = localID.ContentHash
			for _, e := range []entity.Entity{localID, remoteID} {
				if _, err := cs.Put(e); err != nil {
					t.Fatal(err)
				}
			}
			now := capability.FreshnessNow()
			exp := now + 3_600_000
			wide := []types.GrantEntry{{
				Handlers:   types.CapabilityScope{Include: []string{"*"}},
				Resources:  types.CapabilityScope{Include: []string{"/*/*"}},
				Operations: types.CapabilityScope{Include: []string{"*"}},
			}}
			put := func(e entity.Entity) entity.Entity {
				t.Helper()
				if _, err := cs.Put(e); err != nil {
					t.Fatal(err)
				}
				return e
			}
			root, _ := types.CapabilityTokenData{Grants: wide, Granter: types.SingleSigGranter(localID.ContentHash), Grantee: remoteID.ContentHash, CreatedAt: now - 3000, ExpiresAt: &exp}.ToEntity()
			put(root)
			raw, err := ecf.Encode(types.CapabilityTokenData{Grants: wide, Granter: types.SingleSigGranter(remoteID.ContentHash), Grantee: remoteID.ContentHash, Parent: &root.ContentHash, CreatedAt: now - 2000, ExpiresAt: &exp})
			if err != nil {
				t.Fatal(err)
			}
			mid, err := entity.NewEntity(typ, cbor.RawMessage(raw))
			if err != nil {
				t.Fatal(err)
			}
			put(mid)
			leaf, _ := types.CapabilityTokenData{Grants: wide, Granter: types.SingleSigGranter(remoteID.ContentHash), Grantee: remoteID.ContentHash, Parent: &mid.ContentHash, CreatedAt: now - 1000, ExpiresAt: &exp}.ToEntity()
			put(leaf)
			lh := leaf.ContentHash
			grant, _ := types.CapabilityTokenData{Grants: wide, Granter: types.SingleSigGranter(localID.ContentHash), Grantee: localID.ContentHash, CreatedAt: now - 500, ExpiresAt: &exp, MintedUnder: &lh}.ToEntity()
			put(grant)
			sig, _ := types.SignatureData{Target: grant.ContentHash, Signer: localID.ContentHash, Signature: localKP.Sign(grant.ContentHash.Bytes())}.ToEntity()
			put(sig)
			if err := li.Set(types.LocalSignaturePath(grant.ContentHash), sig.ContentHash); err != nil {
				t.Fatal(err)
			}
			if err := li.Set("system/capability/grants/test/scoped", grant.ContentHash); err != nil {
				t.Fatal(err)
			}

			resp, err := d.DispatchLocalExecute(context.Background(), LocalExecuteRequest{
				URI:              "test/scoped",
				Operation:        "noop",
				Params:           grant813Params(t),
				CallerCapability: grant813WildcardCap(t, cs, localID.ContentHash),
				Author:           localKP.PeerID(),
				AuthorHash:       localID.ContentHash,
			})
			if err != nil {
				t.Fatal(err)
			}
			if typ == types.TypeCapToken {
				if resp.Status != 200 || !h.ran {
					t.Fatalf("control: every link of the stored chain a token: %d (ran=%v), want dispatched", resp.Status, h.ran)
				}
				return
			}
			if h.ran {
				t.Fatal("the handler ran on a grant whose stored chain has a link of another type (-H H1)")
			}
			ed, _ := types.ErrorDataFromEntity(resp.Result)
			if resp.Status != 403 || ed.Code != "permission_denied" {
				t.Fatalf("a stored chain with a %s link: %d/%q, want 403 permission_denied at dispatch-time grant validation (-H H-3)", typ, resp.Status, ed.Code)
			}
		})
	}
}
