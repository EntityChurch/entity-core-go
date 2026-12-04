package tree

import (
	"context"
	"testing"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// TestNoAuthority_TreeRefusesEveryOperationWithNoPrincipal: core -C
// Amendment 1. Every tree operation read a zero capability as "unscoped" — get
// and put skipped their path check, extract and snapshot served the unfiltered
// trie — so an in-process road that lost its principal read and wrote the
// whole tree. Unmarked, each is refused; as the peer's own act, served.
func TestNoAuthority_TreeRefusesEveryOperationWithNoPrincipal(t *testing.T) {
	kp, _ := crypto.Generate()
	cs := store.NewMemoryContentStore()
	li := store.NewNamespacedIndex(store.NewMemoryLocationIndex(), string(kp.PeerID()))
	h := NewHandler()
	for _, op := range []string{"get", "put", "snapshot", "diff", "merge", "extract"} {
		for _, origin := range []handler.DispatchOrigin{handler.OriginRequest, handler.OriginPeer} {
			resp, err := h.Handle(context.Background(), &handler.Request{
				Path: "system/tree", Operation: op, Params: entity.Entity{},
				Context: &handler.HandlerContext{
					Origin: origin, LocalPeerID: kp.PeerID(), Store: cs, LocationIndex: li,
					HandlerPattern: "system/tree", Resource: &types.ResourceTarget{Targets: []string{""}},
				},
			})
			if err != nil {
				t.Fatalf("%s: %v", op, err)
			}
			refused := resp.Status == 403
			if want := origin == handler.OriginRequest; refused != want {
				t.Errorf("%s, origin %d: status %d, refused=%v want %v", op, origin, resp.Status, refused, want)
			}
		}
	}
}
