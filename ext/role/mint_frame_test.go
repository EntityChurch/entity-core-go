package role

import (
	"testing"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// TestRoleBoundIsJudgedInTheFrameItsGrantWasWrittenIn pins EXTENSION-ROLE
// §4.3 step 5 under proposal POST-0.8.3.31-A E7 at the one helper every ROLE
// site uses (define, assign, re-derive, delegate): the synthetic capability
// is this peer's and reads locally; the caller's capability reads in its
// granter's frame. Framing both at the caller's granter — go's reading before
// X-12 — admitted arms A, E and F (F: a foreign leaf naming its own namespace
// absolutely, a role asking `data/*`) and refused arm C. Measured red.
func TestRoleBoundIsJudgedInTheFrameItsGrantWasWrittenIn(t *testing.T) {
	p, _ := crypto.Generate()
	x, _ := crypto.Generate()
	xID, _ := x.IdentityEntity()
	cs := store.NewMemoryContentStore()
	if _, err := cs.Put(xID); err != nil {
		t.Fatal(err)
	}
	hctx := &handler.HandlerContext{Store: cs, LocalPeerID: p.PeerID(),
		LocationIndex: store.NewNamespacedIndex(store.NewMemoryLocationIndex(), string(p.PeerID()))}
	P, X := string(p.PeerID()), string(x.PeerID())
	grant := func(res string) []types.GrantEntry {
		return []types.GrantEntry{{
			Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
			Resources:  types.CapabilityScope{Include: []string{res}},
			Operations: types.CapabilityScope{Include: []string{"put"}},
		}}
	}
	caller := func(granter entity.Entity, res string) types.CapabilityTokenData {
		return types.CapabilityTokenData{Grants: grant(res), Granter: types.SingleSigGranter(granter.ContentHash)}
	}
	for _, tc := range []struct {
		arm         string
		leaf, asked string
		want        bool
	}{
		{"A relative", "data/*", "data/*", false},
		{"B absolute within", "data/*", "/" + X + "/data/sub/*", true},
		{"C leaf names P", "/" + P + "/data/*", "data/*", true},
		{"E wildcard", "*", "*", false},
		{"F absolute foreign leaf", "/" + X + "/data/*", "data/*", false},
	} {
		t.Run(tc.arm, func(t *testing.T) {
			got := attenuatedUnderGranter(hctx, types.CapabilityTokenData{Grants: grant(tc.asked)}, caller(xID, tc.leaf))
			if got != tc.want {
				t.Fatalf("role grant %q under X's leaf %q: attenuated=%v, want %v", tc.asked, tc.leaf, got, tc.want)
			}
		})
	}
}
