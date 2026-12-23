package peer

import (
	"context"
	"testing"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

type remintHandler struct{ scope []types.GrantEntry }

func (s *remintHandler) Handle(context.Context, *handler.Request) (*handler.Response, error) {
	return nil, nil
}
func (s *remintHandler) Name() string { return "scoped" }
func (s *remintHandler) Manifest() types.HandlerManifestData {
	return types.HandlerManifestData{Pattern: "test/scoped", Name: "scoped", InternalScope: s.scope}
}

func putOn(res string) []types.GrantEntry {
	return []types.GrantEntry{{
		Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
		Operations: types.CapabilityScope{Include: []string{"put"}},
		Resources:  types.CapabilityScope{Include: []string{res}},
	}}
}

// TestHandlerGrants_AStoredGrantOtherThanTheDeclaredOneIsMintedAgain — core
// -C Am. 8 §14.4 (rust -10-d §1): a handler's own code writes under its grant,
// so a store installed while the handler declared less would refuse those
// writes for good. The peer's own root self-grant is minted again at start
// when it differs from the declared one; an unchanged one is kept as it is,
// and a grant at the path minted under a caller's capability is never
// replaced.
func TestHandlerGrants_AStoredGrantOtherThanTheDeclaredOneIsMintedAgain(t *testing.T) {
	kp, _ := crypto.Generate()
	id, _ := kp.IdentityEntity()
	cs := store.NewMemoryContentStore()
	li := store.NewNamespacedIndex(store.NewMemoryLocationIndex(), string(kp.PeerID()))
	h := &remintHandler{scope: putOn("system/a/*")}
	reg := handler.NewRegistry()
	reg.Register("test/scoped", h)
	path := handler.GrantPath("test/scoped")

	if err := createHandlerGrants(reg, kp, id, cs, li); err != nil {
		t.Fatal(err)
	}
	first, _ := li.Get(path)
	if err := createHandlerGrants(reg, kp, id, cs, li); err != nil {
		t.Fatal(err)
	}
	if again, _ := li.Get(path); again != first {
		t.Fatal("an unchanged declaration minted a different grant on the next start")
	}

	h.scope = putOn("system/b/*") // the manifest now declares more
	if err := createHandlerGrants(reg, kp, id, cs, li); err != nil {
		t.Fatal(err)
	}
	now, _ := li.Get(path)
	if now == first {
		t.Fatal("a stored grant other than the declared one was kept: the handler's own code would be refused for good")
	}
	ge, _ := cs.Get(now)
	gd, _ := types.CapabilityTokenDataFromEntity(ge)
	if len(gd.Grants) != 1 || gd.Grants[0].Resources.Include[0] != "system/b/*" {
		t.Errorf("the re-minted grant carries %+v, want the declared scope", gd.Grants)
	}
	own := handler.OwnCodeContext(cs, li, kp.PeerID(), id.ContentHash, "test/scoped")
	if _, err := own.TreeSet("system/b/x", now, "test"); err != nil {
		t.Errorf("the re-minted grant does not verify for the handler's own code: %v", err)
	}

	// A grant minted under a caller's capability is the caller's, not the
	// peer's: it is never replaced at start.
	parent := hash.Hash{Digest: hash.ExtendDigest([32]byte{0x07})}
	callers, _ := types.CapabilityTokenData{Grants: putOn("system/c/*"), Granter: types.SingleSigGranter(id.ContentHash), Grantee: id.ContentHash, Parent: &parent}.ToEntity()
	cs.Put(callers)
	li.Set(path, callers.ContentHash)
	if err := createHandlerGrants(reg, kp, id, cs, li); err != nil {
		t.Fatal(err)
	}
	if got, _ := li.Get(path); got != callers.ContentHash {
		t.Error("a grant minted under a caller's capability was replaced at start")
	}
}
