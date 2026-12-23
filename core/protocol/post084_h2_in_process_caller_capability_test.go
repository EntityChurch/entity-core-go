package protocol

import (
	"context"
	"testing"

	"github.com/fxamacker/cbor/v2"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// TestPost084H2_InProcessDispatchRefusesACallerCapabilityOfAnotherType is
// core -H DRAFT 1 H2 at the in-process entry: DispatchLocalExecute's caller
// capability reaches the dispatch check without verify_capability_chain, so
// H1 never reads its type. An entity of type primitive/any carrying a
// wildcard token's fields is refused, 403 capability_denied, and the handler
// does not run. Control: the same fields as a system/capability/token are
// dispatched.
//
// Red before H2 at go: the check decoded the fields and dispatched (200).
func TestPost084H2_InProcessDispatchRefusesACallerCapabilityOfAnotherType(t *testing.T) {
	for _, typ := range []string{types.TypeCapToken, "primitive/any"} {
		t.Run(typ, func(t *testing.T) {
			localKP, _ := crypto.Generate()
			localID, _ := localKP.IdentityEntity()
			h := &grant813CtxHandler{}
			reg := handler.NewRegistry()
			reg.Register("test/noscope", h)
			cs := store.NewMemoryContentStore()
			li := store.NewNamespacedIndex(store.NewMemoryLocationIndex(), string(localKP.PeerID()))
			seedHandlerEntityOnly(t, cs, li, "test/noscope")
			d := NewDispatcher(reg, cs, li, localKP, nil)
			if _, err := cs.Put(localID); err != nil {
				t.Fatal(err)
			}
			raw, err := ecf.Encode(types.CapabilityTokenData{
				Grants: []types.GrantEntry{{
					Handlers:   types.CapabilityScope{Include: []string{"*"}},
					Resources:  types.CapabilityScope{Include: []string{"*"}},
					Operations: types.CapabilityScope{Include: []string{"*"}},
				}},
				Granter:   types.SingleSigGranter(localID.ContentHash),
				Grantee:   localID.ContentHash,
				CreatedAt: 1,
			})
			if err != nil {
				t.Fatal(err)
			}
			caller, err := entity.NewEntity(typ, cbor.RawMessage(raw))
			if err != nil {
				t.Fatal(err)
			}
			resp, err := d.DispatchLocalExecute(context.Background(), LocalExecuteRequest{
				URI:              "test/noscope",
				Operation:        "noop",
				Params:           grant813Params(t),
				CallerCapability: caller,
				Author:           localKP.PeerID(),
				AuthorHash:       localID.ContentHash,
			})
			if err != nil {
				t.Fatal(err)
			}
			if typ == types.TypeCapToken {
				if resp.Status != 200 || h.hctx == nil {
					t.Fatalf("control: a token caller capability answered %d, want dispatched", resp.Status)
				}
				return
			}
			if h.hctx != nil {
				t.Fatal("the handler ran under a caller capability that is not a system/capability/token (-H H2)")
			}
			ed, _ := types.ErrorDataFromEntity(resp.Result)
			if resp.Status != 403 || ed.Code != "capability_denied" {
				t.Fatalf("a %s caller capability: %d/%q, want 403 capability_denied", typ, resp.Status, ed.Code)
			}
		})
	}
}
