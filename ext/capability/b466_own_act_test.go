package capability

import (
	"context"
	"testing"
	"time"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// TestConfigureAuthoredByThisPeerIsBoundedByItsAuthority_B466: a configure
// whose author is this peer is not therefore the peer's own act. Core §5.2
// makes the authority explicit, never inferred, and §6.2 makes the own act an
// explicit state of the dispatch. Before B-466 a request authored by this
// peer's identity that presented a capability wrote an entry bounded by
// nothing. Now an entry beyond that capability is 403
// scope_exceeds_authority, and one within it records it as minted_under. A
// dispatch with no capability that is not the peer's own act is 403
// capability_denied (-41-C F2's path check answers it first).
func TestConfigureAuthoredByThisPeerIsBoundedByItsAuthority_B466(t *testing.T) {
	kp, _ := crypto.Generate()
	identity, _ := kp.IdentityEntity()
	g := func(res string) types.GrantEntry {
		return types.GrantEntry{
			Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
			Resources:  types.CapabilityScope{Include: []string{res}},
			Operations: types.CapabilityScope{Include: []string{"get"}},
		}
	}
	exp := uint64(time.Now().UnixMilli()) + 3_600_000
	presented, err := types.CapabilityTokenData{
		Grants:    []types.GrantEntry{g("system/type/*"), configureGrant},
		Granter:   types.SingleSigGranter(identity.ContentHash),
		Grantee:   identity.ContentHash,
		CreatedAt: uint64(time.Now().UnixMilli()) - 1000,
		ExpiresAt: &exp,
	}.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	h := NewHandler()
	h.SetupAuthority(kp, identity)
	cs := store.NewMemoryContentStore()
	if _, err := cs.Put(identity); err != nil {
		t.Fatal(err)
	}
	li := store.NewNamespacedIndex(store.NewMemoryLocationIndex(), string(kp.PeerID()))
	configure := func(grants []types.GrantEntry, presented entity.Entity) (uint, string) {
		t.Helper()
		ent, err := types.CapabilityPolicyEntryData{PeerPattern: "default", Grants: grants}.ToEntity()
		if err != nil {
			t.Fatal(err)
		}
		// Authored by this peer, not marked OriginPeer.
		hctx := &handler.HandlerContext{Store: cs, LocationIndex: li, LocalPeerID: kp.PeerID(), HandlerPattern: "system/capability",
			AuthorHash: identity.ContentHash, LocalIdentityHash: identity.ContentHash, CallerCapability: presented}
		resp, err := h.Handle(context.Background(), &handler.Request{Operation: "configure", Params: ent, Context: hctx})
		if err != nil {
			t.Fatal(err)
		}
		var e types.ErrorData
		if resp.Status != 200 {
			_ = ecf.Decode(resp.Result.Data, &e)
		}
		return resp.Status, e.Code
	}

	if st, code := configure([]types.GrantEntry{g("/*/*")}, entity.Entity{}); st != 403 || code != "capability_denied" {
		t.Fatalf("authored by this peer at no authority: %d %q, want 403 capability_denied", st, code)
	}
	if st, code := configure([]types.GrantEntry{g("/*/*")}, presented); st != 403 || code != "scope_exceeds_authority" {
		t.Fatalf("authored by this peer, an entry beyond the capability it presents: %d %q, want 403 scope_exceeds_authority", st, code)
	}
	if _, bound := li.Get(PolicyPathPrefix + "/default"); bound {
		t.Fatal("a refused configure bound the entry anyway")
	}
	if st, code := configure([]types.GrantEntry{g("system/type/*")}, presented); st != 200 {
		t.Fatalf("an entry within the presented capability: %d %q, want 200", st, code)
	}
	if e := boundEntry(t, cs, li); e.MintedUnder == nil || *e.MintedUnder != presented.ContentHash {
		t.Fatalf("the entry's minted_under is %v, want the capability it ran under", e.MintedUnder)
	}
}
