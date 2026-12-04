package identity

import (
	"testing"
	"time"

	"go.entitychurch.org/entity-core-go/core/capability"
	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
)

// TestGrantController_ReapplyIsIdempotent is the regression guard for the
// identity-bundle re-apply leak reported by workbench-go: every configure /
// ApplyIdentityBundle re-apply minted a fresh cap, leaking a cap entity, an
// invariant-pointer signature and a new signature path per restart. go first
// closed it by fixing created_at at 0, which repair set §7.9 rule 4 rules
// non-conformant (created_at is the mint time) and which made a revoked cap
// impossible to mint again. The leak is closed by the index instead: an
// unmarked cap already granted under the same link with the same terms is
// the grant. The re-apply runs a millisecond after the first issue, so a
// wall-clock created_at would mint a different cap if reuse did not hold.
func TestGrantController_ReapplyIsIdempotent(t *testing.T) {
	f := newIFixture()
	w := &startupWriter{cs: f.cs, li: f.li}

	kp, err := crypto.Generate()
	if err != nil {
		t.Fatalf("crypto.Generate: %v", err)
	}
	localIdentity, err := kp.IdentityEntity()
	if err != nil {
		t.Fatalf("IdentityEntity: %v", err)
	}
	if _, err := f.cs.Put(localIdentity); err != nil {
		t.Fatalf("put local identity: %v", err)
	}

	controllerKey := makeFakeHash(0x42)
	grants := []types.GrantEntry{{
		Handlers:   types.CapabilityScope{Include: []string{"*"}},
		Resources:  types.CapabilityScope{Include: []string{"*"}},
		Operations: types.CapabilityScope{Include: []string{"*"}},
	}}
	grant := func() hash.Hash {
		t.Helper()
		h, err := grantController(w, f.cs, f.li, localIdentity, controllerKey, grants, nil, nil, nil,
			func(cap types.CapabilityTokenData) (hash.Hash, error) {
				return issueLocalPeerToControllerCap(w, kp, localIdentity, cap)
			})
		if err != nil {
			t.Fatalf("grant: %v", err)
		}
		return h
	}

	before := nowMillis()
	cap1 := grant()
	capEnt, ok := f.cs.Get(cap1)
	if !ok {
		t.Fatalf("minted cap %s not in store", cap1)
	}
	capData, err := types.CapabilityTokenDataFromEntity(capEnt)
	if err != nil {
		t.Fatalf("decode minted cap: %v", err)
	}
	if capData.CreatedAt < before {
		t.Errorf("cap created_at = %d, want the mint time (>= %d): repair set §7.9 rule 4", capData.CreatedAt, before)
	}
	if got, ok := f.li.Get(grantedCapPath(nil, cap1)); !ok || got != cap1 {
		t.Errorf("the minted cap is not in the index under own/ (repair set §7.9 rule 1)")
	}
	storeLen := f.cs.Len()
	pathLen := f.li.LenPrefix("")

	time.Sleep(2 * time.Millisecond)
	cap2 := grant()
	if cap1 != cap2 {
		t.Errorf("a re-apply with the same terms minted a new cap:\n  first  = %s\n  second = %s", cap1, cap2)
	}
	if got := f.cs.Len(); got != storeLen {
		t.Errorf("content store grew on re-apply: %d -> %d (Δ%+d) — leaked cap/signature entities", storeLen, got, got-storeLen)
	}
	if got := f.li.LenPrefix(""); got != pathLen {
		t.Errorf("location index grew on re-apply: %d -> %d (Δ%+d) — leaked a new path", pathLen, got, got-pathLen)
	}

	// The lockout control, in process: once the cap is marked, the same terms
	// mint a new cap, and it is not marked (G-09d-1).
	hctx := &handler.HandlerContext{Store: f.cs, LocationIndex: f.li}
	if _, err := hctx.RevokeCapability(cap1, "test"); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	cap3 := grant()
	if cap3 == cap1 {
		t.Fatal("a re-mint after the cap was marked reproduced the marked cap: the controller is locked out (repair set §7.9 rule 4)")
	}
	ent3, _ := f.cs.Get(cap3)
	if capability.IsRevoked(ent3, capability.RevocationContext{ContentStore: f.cs, LocationIndex: f.li}) {
		t.Error("the re-minted cap is marked")
	}
}
