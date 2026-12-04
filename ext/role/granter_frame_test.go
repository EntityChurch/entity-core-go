package role

import (
	"testing"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// An unresolvable granter is refused, never framed at this peer. Under core
// rev 7 R-1 a foreign granter's identity is in no store unless the request
// carries it, and framing its bare `*` at the local peer reads a foreign grant
// as covering this peer's whole namespace (§5.5a; py found the same fallback
// live). The child below is the parent itself, so the only thing that can make
// IsAttenuated false is the refusal.
func TestAttenuationRefusesAnUnresolvableGranter(t *testing.T) {
	kp, err := crypto.Generate()
	if err != nil {
		t.Fatal(err)
	}
	foreign, err := hash.Compute("system/peer", []byte{0xa0})
	if err != nil {
		t.Fatal(err)
	}
	star := types.CapabilityScope{Include: []string{"*"}}
	parent := types.CapabilityTokenData{
		Granter: types.SingleSigGranter(foreign),
		Grants:  []types.GrantEntry{{Handlers: star, Resources: star, Operations: star}},
	}
	hctx := &handler.HandlerContext{
		LocalPeerID:   kp.PeerID(),
		Store:         store.NewMemoryContentStore(),
		LocationIndex: store.NewMemoryLocationIndex(),
	}
	if _, err := resolveGranterOrLocal(hctx, parent); err == nil {
		t.Fatal("a granter in no store resolved; it must be an error")
	}
	if attenuatedUnderGranter(hctx, parent, parent) {
		t.Fatal("an unresolvable granter's capability was treated as attenuated — framed at this peer instead of refused")
	}

	// Control: a synthetic cap (no granter) frames at this peer and passes.
	synthetic := types.CapabilityTokenData{Grants: parent.Grants}
	if !attenuatedUnderGranter(hctx, synthetic, synthetic) {
		t.Fatal("control: a synthetic cap equal to its parent is not attenuated; the refusal above proves nothing")
	}
}
