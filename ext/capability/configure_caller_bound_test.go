package capability

import (
	"context"
	"encoding/hex"
	"testing"
	"time"

	corecap "go.entitychurch.org/entity-core-go/core/capability"
	"go.entitychurch.org/entity-core-go/core/hash"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// TestConfigureIsBoundedByTheCaller pins core post-0.8.3.25 rev 14 S-15 at
// configure (K-37, K-38): at a caller's request a policy entry's grants are
// within the caller's presented capability — beyond it is 403
// scope_exceeds_authority and nothing is bound; within it is written with
// expires_at = the token's and parent = the token, whatever the caller
// supplied for either; revoking the token makes the entry read as absent. The
// peer's own configure (no author) is not bounded by a caller and carries
// neither field.
func TestConfigureIsBoundedByTheCaller(t *testing.T) {
	kp, _ := crypto.Generate()
	identity, _ := kp.IdentityEntity()
	caller, _ := crypto.Generate()
	callerID, _ := caller.IdentityEntity()
	g := func(res string) types.GrantEntry {
		return types.GrantEntry{
			Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
			Resources:  types.CapabilityScope{Include: []string{res}},
			Operations: types.CapabilityScope{Include: []string{"get"}},
		}
	}
	exp := uint64(time.Now().UnixMilli()) + 3_600_000
	callerCap, err := types.CapabilityTokenData{
		Grants:    []types.GrantEntry{g("system/type/*"), configureGrant}, // -41-C F2: configure covers its entry
		Granter:   types.SingleSigGranter(identity.ContentHash),
		Grantee:   callerID.ContentHash,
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
	bogusExp, bogusParent := uint64(1), hash.Hash{Algorithm: 0}
	configure := func(grants []types.GrantEntry, author bool) *handler.Response {
		t.Helper()
		ent, err := types.CapabilityPolicyEntryData{PeerPattern: "default", Grants: grants, ExpiresAt: &bogusExp, MintedUnder: &bogusParent}.ToEntity()
		if err != nil {
			t.Fatal(err)
		}
		hctx := &handler.HandlerContext{Store: cs, LocationIndex: li, LocalPeerID: kp.PeerID(), HandlerPattern: "system/capability"}
		if author {
			hctx.AuthorHash, hctx.CallerCapability = callerID.ContentHash, callerCap
		} else {
			hctx.Origin = handler.OriginPeer // the peer's own act: no caller to bound
		}
		resp, err := h.Handle(context.Background(), &handler.Request{Operation: "configure", Params: ent, Context: hctx})
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}

	resp := configure([]types.GrantEntry{g("/*/*")}, true)
	var e types.ErrorData
	if resp.Status != 403 || ecf.Decode(resp.Result.Data, &e) != nil || e.Code != "scope_exceeds_authority" {
		t.Fatalf("an entry beyond the caller's capability: %d %q, want 403 scope_exceeds_authority", resp.Status, e.Code)
	}
	if _, bound := li.Get(PolicyPathPrefix + "/default"); bound {
		t.Fatal("a refused configure bound the entry anyway")
	}
	if resp := configure([]types.GrantEntry{g("system/type/*")}, true); resp.Status != 200 {
		t.Fatalf("an entry within the caller's capability: %d, want 200", resp.Status)
	}
	stored := boundEntry(t, cs, li)
	if stored.ExpiresAt == nil || *stored.ExpiresAt != exp {
		t.Fatalf("the entry's expires_at is %v, want the token's %d (rule 2)", stored.ExpiresAt, exp)
	}
	if stored.MintedUnder == nil || *stored.MintedUnder != callerCap.ContentHash {
		t.Fatalf("the entry's minted_under is %v, want the caller's token (rule 3)", stored.MintedUnder)
	}
	if !cs.Has(callerCap.ContentHash) {
		t.Fatal("the caller's token was not persisted, so the parent link cannot be read after the request")
	}
	hctx := &handler.HandlerContext{Store: cs, LocationIndex: li, LocalPeerID: kp.PeerID()}
	if _, ok := readPolicyEntry(hctx, "default"); !ok {
		t.Fatal("a live entry read as absent")
	}
	marker, _ := types.CapabilityTokenData{Grants: []types.GrantEntry{}}.ToEntity()
	if err := li.Set(corecap.RevocationsRoot+"/"+hex.EncodeToString(callerCap.ContentHash.Bytes()), marker.ContentHash); err != nil {
		t.Fatal(err)
	}
	if dead, ok := readPolicyEntry(hctx, "default"); !ok || len(dead.Grants) != 0 {
		t.Fatalf("after the caller's token was revoked the entry it configured must still match and grant nothing (F98): ok=%v grants=%d", ok, len(dead.Grants))
	}

	if resp := configure([]types.GrantEntry{g("/*/*")}, false); resp.Status != 200 {
		t.Fatalf("the peer's own configure is not bounded by a caller: %d", resp.Status)
	}
	if own := boundEntry(t, cs, li); own.ExpiresAt != nil || own.MintedUnder != nil {
		t.Fatalf("the peer's own entry carries expires_at %v / minted_under %v; want neither", own.ExpiresAt, own.MintedUnder)
	}
}

func boundEntry(t *testing.T, cs store.ContentStore, li store.LocationIndex) types.CapabilityPolicyEntryData {
	t.Helper()
	h, ok := li.Get(PolicyPathPrefix + "/default")
	if !ok {
		t.Fatal("no entry bound")
	}
	ent, ok := cs.Get(h)
	if !ok {
		t.Fatal("bound entry not in store")
	}
	e, err := types.CapabilityPolicyEntryDataFromEntity(ent)
	if err != nil {
		t.Fatal(err)
	}
	return e
}
