package handlers

import (
	"context"
	"testing"

	corecap "go.entitychurch.org/entity-core-go/core/capability"
	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// TestPost084NRule4_RegisterIsJudgedAsADelegationFromTheLeaf is core -N
// DRAFT 1 rule 4 at `register` (§6.2 register's pseudocode), in process and
// at a delegated leaf (root this peer issued to A, A → B carrying the
// caveat):
//
//   - no_delegation on the leaf, a non-empty grant scope → 403
//     capability_denied, nothing installed; an empty grant scope passes
//     nothing on → installed;
//   - max_delegation_ttl 60000 → the grant's expires_at is exactly
//     created_at + 60000, and it carries no delegation_caveats of its own;
//   - stored authority is bounded through its minted_under: a handler whose
//     grant was minted under a leaf carrying max_delegation_depth 1 sits one
//     hop below the leaf, so its own register (chain [grant, leaf, root]) is
//     refused 403 capability_denied, while the same leaf presented directly
//     registers (the grant would be the leaf's first child).
//
// Red before: register read scope, time and revocation only.
func TestPost084NRule4_RegisterIsJudgedAsADelegationFromTheLeaf(t *testing.T) {
	kp, _ := crypto.Generate()
	identity, _ := kp.IdentityEntity()
	h := NewHandler()
	h.SetupAuthority(kp, identity)
	cs := store.NewMemoryContentStore()
	li := store.NewNamespacedIndex(store.NewMemoryLocationIndex(), string(kp.PeerID()))
	var a, b entity.Entity
	for _, p := range []*entity.Entity{&a, &b} {
		k, _ := crypto.Generate()
		*p, _ = k.IdentityEntity()
	}
	for _, e := range []entity.Entity{identity, a, b} {
		if _, err := cs.Put(e); err != nil {
			t.Fatal(err)
		}
	}
	now := corecap.FreshnessNow()
	wide := []types.GrantEntry{{
		Handlers:   types.CapabilityScope{Include: []string{"*"}},
		Resources:  types.CapabilityScope{Include: []string{"/" + string(kp.PeerID()) + "/*"}},
		Operations: types.CapabilityScope{Include: []string{"*"}},
	}}
	tok := func(d types.CapabilityTokenData) entity.Entity {
		t.Helper()
		d.Nonce = corecap.NewNonce()
		e, err := d.ToEntity()
		if err != nil {
			t.Fatal(err)
		}
		return e
	}
	root := tok(types.CapabilityTokenData{Grants: wide, Granter: types.SingleSigGranter(identity.ContentHash), Grantee: a.ContentHash, CreatedAt: now - 1000})
	rootH := root.ContentHash
	leaf := func(cav *types.DelegationCaveats) entity.Entity {
		return tok(types.CapabilityTokenData{Grants: wide, Granter: types.SingleSigGranter(a.ContentHash), Grantee: b.ContentHash,
			Parent: &rootH, CreatedAt: now - 1000, DelegationCaveats: cav})
	}
	n := 0
	register := func(scope []types.GrantEntry, mutate func(*handler.HandlerContext)) (string, uint, string) {
		t.Helper()
		n++
		pattern := "app/n/h" + string(rune('a'+n))
		reqEnt, err := types.RegisterRequestData{RequestedScope: scope, Manifest: types.HandlerManifestData{
			Pattern: pattern, Name: pattern,
			Operations: map[string]types.HandlerOperationSpec{"go": {InputType: "primitive/any", OutputType: "primitive/any"}},
		}}.ToEntity()
		if err != nil {
			t.Fatal(err)
		}
		hctx := &handler.HandlerContext{Store: cs, LocationIndex: li, LocalPeerID: kp.PeerID(), LocalIdentityHash: identity.ContentHash,
			Resource: &types.ResourceTarget{Targets: []string{"system/handler/" + pattern}}}
		mutate(hctx)
		resp, err := h.Handle(context.Background(), &handler.Request{Operation: "register", Params: reqEnt, Context: hctx})
		if err != nil {
			t.Fatal(err)
		}
		var e types.ErrorData
		_ = ecf.Decode(resp.Result.Data, &e)
		return pattern, uint(resp.Status), e.Code
	}
	presenting := func(l entity.Entity) func(*handler.HandlerContext) {
		return func(c *handler.HandlerContext) {
			c.CallerCapability, c.AuthorHash = l, b.ContentHash
			c.Included = map[hash.Hash]entity.Entity{root.ContentHash: root}
		}
	}
	yes := true
	scope := []types.GrantEntry{treeGet("/" + string(kp.PeerID()) + "/app/*")}

	noDel := leaf(&types.DelegationCaveats{NoDelegation: &yes})
	p, st, code := register(scope, presenting(noDel))
	if st != 403 || code != "capability_denied" {
		t.Errorf("register under a no_delegation leaf: %d %q, want 403 capability_denied", st, code)
	}
	if _, bound := li.Get(p); bound {
		t.Error("a refused register installed the handler")
	}
	if _, st, code = register([]types.GrantEntry{}, presenting(noDel)); st != 200 {
		t.Errorf("control: an empty grant scope under a no_delegation leaf: %d %q, want 200 (it passes nothing on)", st, code)
	}

	ttl := uint64(60_000)
	p, st, code = register(scope, presenting(leaf(&types.DelegationCaveats{MaxDelegationTTL: &ttl})))
	if st != 200 {
		t.Fatalf("register under a ttl leaf: %d %q, want 200 (clamped, never refused)", st, code)
	}
	if _, g := grantTokenFor(t, cs, li, p); g.ExpiresAt == nil || *g.ExpiresAt != g.CreatedAt+ttl || g.DelegationCaveats != nil {
		t.Errorf("the grant expires %v (created %d), caveats %+v; want exactly created_at + 60000 and none of its own", g.ExpiresAt, g.CreatedAt, g.DelegationCaveats)
	}

	// A denial carries its ttl (core 0.8.4.18 register's pseudocode, -N
	// Am. 5; arch -21-c A-21c-1): an empty grant scope is not refused under
	// a denying chain, and is still clamped by the chain's least
	// max_delegation_ttl. Red before: the denial reset the carry, so the
	// grant stored no expires_at.
	p, st, code = register([]types.GrantEntry{}, presenting(leaf(&types.DelegationCaveats{NoDelegation: &yes, MaxDelegationTTL: &ttl})))
	if st != 200 {
		t.Fatalf("an empty grant scope under a denying ttl leaf: %d %q, want 200", st, code)
	}
	if _, g := grantTokenFor(t, cs, li, p); g.ExpiresAt == nil || *g.ExpiresAt != g.CreatedAt+ttl {
		t.Errorf("an empty grant under a denying chain expires %v (created %d), want exactly created_at + 60000", g.ExpiresAt, g.CreatedAt)
	}

	// Stored authority: a grant minted under a depth-1 leaf, the chain held.
	one := uint64(1)
	d1 := leaf(&types.DelegationCaveats{MaxDelegationDepth: &one})
	for _, e := range []entity.Entity{root, d1} {
		if _, err := cs.Put(e); err != nil {
			t.Fatal(err)
		}
	}
	d1H := d1.ContentHash
	grant := tok(types.CapabilityTokenData{Grants: wide, Granter: types.SingleSigGranter(identity.ContentHash), Grantee: identity.ContentHash,
		CreatedAt: now - 500, MintedUnder: &d1H})
	if _, err := cs.Put(grant); err != nil {
		t.Fatal(err)
	}
	if _, st, code = register(scope, presenting(d1)); st != 200 {
		t.Errorf("control: the depth-1 leaf presented directly: %d %q, want 200", st, code)
	}
	if _, st, code = register(scope, func(c *handler.HandlerContext) { c.SubDispatchGrant = grant }); st != 403 || code != "capability_denied" {
		t.Errorf("a handler's own register under its grant minted beneath the depth-1 leaf: %d %q, want 403 capability_denied (read through minted_under)", st, code)
	}
}
