package protocol

import (
	"encoding/hex"
	"testing"

	"go.entitychurch.org/entity-core-go/core/capability"
	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// TestPost084N_AHandshakeMintCarriesWhatItsEntrysChainLeaves is core -N
// DRAFT 1's §4.4 sentence (CAVEAT-MINT-6, in process): a handshake or renew
// mint under a live policy entry is bounded by the caveats of the chain the
// entry was minted under, with the entry as that chain's child. An entry
// minted under a delegated leaf carrying max_delegation_depth 2 gives the
// token 1, and its max_delegation_ttl clamps the lifetime below the entry's
// ttl_ms. An entry with no minted_under imposes none. An empty entry written
// under a no_delegation leaf (the withdrawal form configure admits) gives
// depth 0. A cached token whose caveats differ is not handed back, so a
// carried depth that changed takes effect.
func TestPost084N_AHandshakeMintCarriesWhatItsEntrysChainLeaves(t *testing.T) {
	kp, _ := crypto.Generate()
	identity, _ := kp.IdentityEntity()
	caller, _ := crypto.Generate()
	callerID, _ := caller.IdentityEntity()
	aKP, _ := crypto.Generate()
	a, _ := aKP.IdentityEntity()
	cs := store.NewMemoryContentStore()
	for _, e := range []entity.Entity{identity, callerID, a} {
		if _, err := cs.Put(e); err != nil {
			t.Fatal(err)
		}
	}
	li := store.NewNamespacedIndex(store.NewMemoryLocationIndex(), string(kp.PeerID()))
	now := capability.FreshnessNow()
	put := func(d types.CapabilityTokenData) entity.Entity {
		t.Helper()
		d.Nonce = capability.NewNonce()
		e, err := d.ToEntity()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := cs.Put(e); err != nil {
			t.Fatal(err)
		}
		return e
	}
	wide := []types.GrantEntry{{
		Handlers:   types.CapabilityScope{Include: []string{"*"}},
		Resources:  types.CapabilityScope{Include: []string{"/*/*"}},
		Operations: types.CapabilityScope{Include: []string{"*"}},
	}}
	root := put(types.CapabilityTokenData{Grants: wide, Granter: types.SingleSigGranter(identity.ContentHash), Grantee: a.ContentHash, CreatedAt: now - 1000})
	rootH := root.ContentHash
	leaf := func(cav *types.DelegationCaveats) hash.Hash {
		return put(types.CapabilityTokenData{Grants: wide, Granter: types.SingleSigGranter(a.ContentHash), Grantee: a.ContentHash,
			Parent: &rootH, CreatedAt: now - 1000, DelegationCaveats: cav}).ContentHash
	}
	callerHex := hex.EncodeToString(callerID.ContentHash.Bytes())
	bind := func(e types.CapabilityPolicyEntryData) {
		t.Helper()
		e.PeerPattern = callerHex
		ent, err := e.ToEntity()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := cs.Put(ent); err != nil {
			t.Fatal(err)
		}
		if err := li.Set(handshakePolicyPathPrefix+"/"+callerHex, ent.ContentHash); err != nil {
			t.Fatal(err)
		}
	}
	h := &ConnectHandler{}
	depth := func() *uint64 {
		c := h.HandshakeCaveats(cs, li, caller.PeerID(), callerID.ContentHash)
		if c == nil {
			return nil
		}
		return c.MaxDelegationDepth
	}
	two, hour, ttl := uint64(2), uint64(3_600_000), uint64(60_000)
	yes := true

	// CAVEAT-MINT-6: the entry under a depth-2 leaf → the token 1.
	under := leaf(&types.DelegationCaveats{MaxDelegationDepth: &two})
	bind(types.CapabilityPolicyEntryData{Grants: wide, MintedUnder: &under, TTLMs: &hour})
	if d := depth(); d == nil || *d != 1 {
		t.Fatalf("CAVEAT-MINT-6: the handshake token carries %v, want max_delegation_depth 1", d)
	}
	if l := h.HandshakeLifetime(cs, li, caller.PeerID(), callerID.ContentHash); l == nil || *l != hour {
		t.Fatalf("lifetime %v, want the entry's ttl_ms (no ttl caveat in force)", l)
	}

	// A ttl caveat clamps the lifetime below ttl_ms.
	under = leaf(&types.DelegationCaveats{MaxDelegationTTL: &ttl})
	bind(types.CapabilityPolicyEntryData{Grants: wide, MintedUnder: &under, TTLMs: &hour})
	if l := h.HandshakeLifetime(cs, li, caller.PeerID(), callerID.ContentHash); l == nil || *l != ttl {
		t.Fatalf("lifetime %v under a max_delegation_ttl 60000 chain, want 60000", l)
	}
	if d := depth(); d != nil {
		t.Fatalf("a ttl caveat carried a depth %d", *d)
	}

	// The peer's own entry imposes none.
	bind(types.CapabilityPolicyEntryData{Grants: wide})
	if d := depth(); d != nil {
		t.Fatalf("an entry with no minted_under carried depth %d", *d)
	}

	// The withdrawal form under a no_delegation leaf: depth 0.
	under = leaf(&types.DelegationCaveats{NoDelegation: &yes})
	bind(types.CapabilityPolicyEntryData{Grants: []types.GrantEntry{}, MintedUnder: &under})
	if d := depth(); d == nil || *d != 0 {
		t.Fatalf("an empty entry under a no_delegation leaf carried %v, want max_delegation_depth 0", d)
	}

	// The reuse rule reads the caveats.
	one := uint64(1)
	if caveatsEqual(&types.DelegationCaveats{MaxDelegationDepth: &one}, nil) || !caveatsEqual(nil, nil) ||
		caveatsEqual(&types.DelegationCaveats{MaxDelegationDepth: &one}, &types.DelegationCaveats{MaxDelegationDepth: &two}) ||
		!caveatsEqual(&types.DelegationCaveats{MaxDelegationDepth: &one}, &types.DelegationCaveats{MaxDelegationDepth: &one}) {
		t.Fatal("caveatsEqual does not compare by value")
	}
}
