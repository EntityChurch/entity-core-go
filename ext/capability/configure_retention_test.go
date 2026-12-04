package capability

import (
	"context"
	"encoding/hex"
	"testing"
	"time"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// TestConfigureRetentionEndsAtItsEvent is core C DRAFT 10's row *a core
// retention ends at its event*, for configure at one policy key: the chain
// configure stores at a caller's request is held while the entry minted under
// it is bound. configure under a chain containing a delegated link L that
// nothing else holds → L held; the entry's removal (CAP-3: unbinding it, a
// plain tree write) → not held; a configure at the same key with a chain
// without L → not held; one with L → held; and a configure at the same key
// with a chain without L, replacing that → not held. §6.9a.1's
// canonicalization moves the same authority to the hex key, so L stays held
// across it, and is released when the moved entry is removed.
//
// Red before 2026-11-03 at the first step: configure stored the chain and
// retained none of it.
func TestConfigureRetentionEndsAtItsEvent(t *testing.T) {
	kp, _ := crypto.Generate()
	identity, _ := kp.IdentityEntity()
	mid, _ := crypto.Generate()
	midID, _ := mid.IdentityEntity()
	caller, _ := crypto.Generate()
	callerID, _ := caller.IdentityEntity()
	subject, _ := crypto.Generate()
	subjectID, _ := subject.IdentityEntity()
	now := uint64(time.Now().UnixMilli())
	exp := now + 3_600_000
	grants := []types.GrantEntry{{
		Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
		Resources:  types.CapabilityScope{Include: []string{"/" + string(kp.PeerID()) + "/system/type/*"}},
		Operations: types.CapabilityScope{Include: []string{"get"}},
	}}
	// -41-C F2: the chain covers configure at its entries, in this peer's
	// namespace (L's granter is mid, so a relative path would be mid's).
	ownConfigure := types.GrantEntry{
		Handlers:   types.CapabilityScope{Include: []string{"system/capability"}},
		Resources:  types.CapabilityScope{Include: []string{"/" + string(kp.PeerID()) + "/" + PolicyPathPrefix + "/*"}},
		Operations: types.CapabilityScope{Include: []string{"configure"}},
	}
	token := func(granter, grantee hash.Hash, parent *hash.Hash, nonce uint64) entity.Entity {
		e, err := types.CapabilityTokenData{Grants: append(append([]types.GrantEntry{}, grants...), ownConfigure), Granter: types.SingleSigGranter(granter),
			Grantee: grantee, Parent: parent, CreatedAt: now - 1000 - nonce, ExpiresAt: &exp}.ToEntity()
		if err != nil {
			t.Fatal(err)
		}
		return e
	}
	root := token(identity.ContentHash, midID.ContentHash, nil, 0)
	l := token(midID.ContentHash, callerID.ContentHash, &root.ContentHash, 0)  // L
	l2 := token(midID.ContentHash, callerID.ContentHash, &root.ContentHash, 1) // a chain without L

	h := NewHandler()
	h.SetupAuthority(kp, identity)
	cs := store.NewMemoryContentStore()
	cs.Put(identity)
	cs.Put(midID)
	nli := store.NewNotifyingLocationIndex(store.NewMemoryLocationIndex(), make(chan store.TreeChangeEvent, 64), nil)
	nli.AddCommitObserver(handler.RetentionEndObserver(cs))
	li := store.NewNamespacedIndex(nli, string(kp.PeerID()))
	held := func() bool { return noStoreErr(store.Held(cs, li, l.ContentHash)) }
	hctxFor := func(presented entity.Entity) *handler.HandlerContext {
		return &handler.HandlerContext{Store: cs, LocationIndex: li, LocalPeerID: kp.PeerID(),
			AuthorHash: callerID.ContentHash, CallerCapability: presented, HandlerPattern: "system/capability",
			Included: map[hash.Hash]entity.Entity{root.ContentHash: root}}
	}
	configure := func(pattern string, presented entity.Entity) {
		t.Helper()
		ent, err := types.CapabilityPolicyEntryData{PeerPattern: pattern, Grants: grants}.ToEntity()
		if err != nil {
			t.Fatal(err)
		}
		resp, err := h.Handle(context.Background(), &handler.Request{Operation: "configure", Params: ent, Context: hctxFor(presented)})
		if err != nil {
			t.Fatal(err)
		}
		if resp.Status != 200 {
			e, _ := types.ErrorDataFromEntity(resp.Result)
			t.Fatalf("configure %s: %d %s %s, want 200", pattern, resp.Status, e.Code, e.Message)
		}
	}
	remove := func(pattern string) {
		t.Helper()
		if _, ok, _, _ := hctxFor(entity.Entity{}).TreeRemove(PolicyPathPrefix+"/"+pattern, "tree-put"); !ok {
			t.Fatalf("no entry bound at %s to remove", pattern)
		}
	}

	configure("default", l)
	if !held() {
		t.Fatal("after configure under a chain containing L, L is not held")
	}
	remove("default")
	if held() {
		t.Fatal("after the entry's removal, L is still held")
	}
	configure("default", l2)
	if held() {
		t.Fatal("after a configure whose chain does not contain L, L is held")
	}
	configure("default", l)
	if !held() {
		t.Fatal("after a configure at the same key whose chain contains L, L is not held")
	}
	configure("default", l2)
	if held() {
		t.Fatal("a configure at the same key whose chain does not contain L replaced the entry, and L is still held")
	}
	remove("default")

	// §6.9a.1: an entry at a Base58 key moves to the hex key, the same
	// authority, and what it relies on stays held.
	b58 := string(subject.PeerID())
	hexKey := hex.EncodeToString(subjectID.ContentHash.Bytes())
	configure(b58, l)
	entry, ok := readPolicyEntry(hctxFor(l), b58)
	if !ok {
		t.Fatal("the Base58 entry does not read back")
	}
	canonicalizePolicyEntry(hctxFor(l), entry, hexKey, b58)
	if _, still := li.Get(PolicyPathPrefix + "/" + b58); still {
		t.Fatal("canonicalization left the Base58 entry bound")
	}
	if !held() {
		t.Fatal("canonicalization moved the entry to its hex key and L stopped being held")
	}
	remove(hexKey)
	if held() {
		t.Fatal("after the canonical entry's removal, L is still held")
	}
}

// noStoreErr unwraps a (bool, error) store answer in a test; a store error
// fails loudly (these tests run on stores that do not fail).
func noStoreErr(b bool, err error) bool {
	if err != nil {
		panic(err)
	}
	return b
}
