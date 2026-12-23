package protocol

import (
	"bytes"
	"context"
	"testing"

	"github.com/fxamacker/cbor/v2"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// TestPost084G4_InProcessDispatchHandsTheHandlerTheEntryItMatched is -G
// Amendment 1 G4 (§10.2) at the core boundary, on the in-process road
// (DispatchLocalExecute, whose closure is also every §6.8 sub-dispatch's):
// when the dispatch check allows a request, the entry it matched — the first
// in grants order that passes every test of the loop — is the one a handler
// is handed, as the wire entry hands it (execute.go). Every handler that
// applies a grant's allowances or constraints reads it from there (query's
// resolveConstraints, compute's initBudget), so a road that drops it leaves
// each of them choosing for itself.
//
// Grants: N (another handler, never matches), A, C (both match). A is the
// entry matched; C must not be. Red before the fix: MatchingGrant was nil.
func TestPost084G4_InProcessDispatchHandsTheHandlerTheEntryItMatched(t *testing.T) {
	mark := func(s string) cbor.RawMessage {
		t.Helper()
		raw, err := ecf.Encode(map[string]string{"mark": s})
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	entry := func(h, m string) types.GrantEntry {
		return types.GrantEntry{
			Handlers:   types.CapabilityScope{Include: []string{h}},
			Resources:  types.CapabilityScope{Include: []string{"/*/*"}},
			Operations: types.CapabilityScope{Include: []string{"*"}},
			Allowances: mark(m),
		}
	}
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
	caller, err := types.CapabilityTokenData{
		Grants:    []types.GrantEntry{entry("test/other", "n"), entry("*", "a"), entry("*", "c")},
		Granter:   types.SingleSigGranter(localID.ContentHash),
		Grantee:   localID.ContentHash,
		CreatedAt: 1,
	}.ToEntity()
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
	if resp.Status != 200 || h.hctx == nil {
		t.Fatalf("dispatch answered %d, want dispatched", resp.Status)
	}
	if h.hctx.MatchingGrant == nil {
		t.Fatal("the in-process road handed the handler no matched entry (G4: the handler applies the entry dispatch matched)")
	}
	if got := h.hctx.MatchingGrant.Allowances; !bytes.Equal(got, mark("a")) {
		t.Fatalf("the handler was handed an entry other than the first that passes the loop (allowances %x, want A's)", []byte(got))
	}
}
