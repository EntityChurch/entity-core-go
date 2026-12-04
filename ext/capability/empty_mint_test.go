package capability

import (
	"context"
	"testing"
	"time"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// TestConfigureRefusesAnAlreadyEmptyMint pins 0.8.3.26 §6.2 *Mints at a
// caller's request* rule 2 (arch revision 15 ruling 5, K-37): a presented
// capability that has passed its expires_at, though still inside the skew
// dispatch allows, would give the entry an empty interval. configure refuses
// it 403 capability_expired and binds nothing.
func TestConfigureRefusesAnAlreadyEmptyMint(t *testing.T) {
	kp, _ := crypto.Generate()
	identity, _ := kp.IdentityEntity()
	caller, _ := crypto.Generate()
	callerID, _ := caller.IdentityEntity()
	grant := types.GrantEntry{
		Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
		Resources:  types.CapabilityScope{Include: []string{"system/type/*"}},
		Operations: types.CapabilityScope{Include: []string{"get"}},
	}
	now := uint64(time.Now().UnixMilli())
	exp := now - 1000 // expired a second ago: inside any skew S, so dispatch admits it
	callerCap, err := types.CapabilityTokenData{
		Grants:    []types.GrantEntry{grant, configureGrant}, // -41-C F2: configure covers its entry
		Granter:   types.SingleSigGranter(identity.ContentHash),
		Grantee:   callerID.ContentHash,
		CreatedAt: now - 60_000,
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
	ent, err := types.CapabilityPolicyEntryData{PeerPattern: "default", Grants: []types.GrantEntry{grant}}.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	hctx := &handler.HandlerContext{Store: cs, LocationIndex: li, LocalPeerID: kp.PeerID(),
		AuthorHash: callerID.ContentHash, CallerCapability: callerCap, HandlerPattern: "system/capability"}
	resp, err := h.Handle(context.Background(), &handler.Request{Operation: "configure", Params: ent, Context: hctx})
	if err != nil {
		t.Fatal(err)
	}
	var e types.ErrorData
	if resp.Status != 403 || ecf.Decode(resp.Result.Data, &e) != nil || e.Code != "capability_expired" {
		t.Fatalf("configure under a token past its expires_at: %d %q, want 403 capability_expired", resp.Status, e.Code)
	}
	if _, bound := li.Get(PolicyPathPrefix + "/default"); bound {
		t.Fatal("an already-empty entry was bound")
	}
}
