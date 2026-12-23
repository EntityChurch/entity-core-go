package protocol

import (
	"context"
	"testing"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// f17ParentHandler sub-dispatches to test/f17child under an explicit
// capability, as a handler acting on its own behalf does.
type f17ParentHandler struct {
	under  entity.Entity
	params entity.Entity
}

func (h *f17ParentHandler) Handle(ctx context.Context, req *handler.Request) (*handler.Response, error) {
	return req.Context.Execute(ctx, "test/f17child", "noop", h.params, handler.WithCapability(h.under))
}
func (h *f17ParentHandler) Name() string { return "f17-parent" }

// TestPost084F17_ASubDispatchHandsTheChildTheAuthorityItWasCheckedAgainst is
// the wiring core -F F17 rests on (§14.4): a register a handler makes on its
// own behalf mints under the authority its access runs under, and on the
// in-process road that is the capability the sub-dispatch's handler-level
// check ran against (§6.8). The child is handed it as SubDispatchGrant. Red
// before: the child saw only the propagated caller capability and its own
// grant, so a register reached this way read a null as the peer's own act.
func TestPost084F17_ASubDispatchHandsTheChildTheAuthorityItWasCheckedAgainst(t *testing.T) {
	localKP, _ := crypto.Generate()
	localID, _ := localKP.IdentityEntity()
	tok := func(created uint64) entity.Entity {
		e, err := types.CapabilityTokenData{
			Grants: []types.GrantEntry{{
				Handlers:   types.CapabilityScope{Include: []string{"*"}},
				Resources:  types.CapabilityScope{Include: []string{"/*/*"}},
				Operations: types.CapabilityScope{Include: []string{"*"}},
			}},
			Granter: types.SingleSigGranter(localID.ContentHash), Grantee: localID.ContentHash, CreatedAt: created,
		}.ToEntity()
		if err != nil {
			t.Fatal(err)
		}
		return e
	}
	caller, under := tok(1), tok(2)
	child := &grant813CtxHandler{}
	parent := &f17ParentHandler{under: under, params: grant813Params(t)}
	reg := handler.NewRegistry()
	reg.Register("test/f17parent", parent)
	reg.Register("test/f17child", child)
	cs := store.NewMemoryContentStore()
	li := store.NewNamespacedIndex(store.NewMemoryLocationIndex(), string(localKP.PeerID()))
	seedHandlerEntityOnly(t, cs, li, "test/f17parent")
	seedHandlerEntityOnly(t, cs, li, "test/f17child")
	if _, err := cs.Put(localID); err != nil {
		t.Fatal(err)
	}
	d := NewDispatcher(reg, cs, li, localKP, nil)
	resp, err := d.DispatchLocalExecute(context.Background(), LocalExecuteRequest{
		URI: "test/f17parent", Operation: "noop", Params: grant813Params(t),
		CallerCapability: caller, Author: localKP.PeerID(), AuthorHash: localID.ContentHash,
	})
	if err != nil {
		t.Fatal(err)
	}
	if resp.Status != 200 || child.hctx == nil {
		t.Fatalf("the sub-dispatch answered %d, want the child dispatched", resp.Status)
	}
	if child.hctx.SubDispatchGrant.ContentHash != under.ContentHash {
		t.Fatalf("the child was handed SubDispatchGrant %s, want the capability its check ran against %s", child.hctx.SubDispatchGrant.ContentHash, under.ContentHash)
	}
	if child.hctx.CallerCapability.ContentHash != caller.ContentHash {
		t.Fatal("the propagated caller capability changed")
	}
}
