package handler

import (
	"errors"
	"testing"

	"go.entitychurch.org/entity-core-go/core/capability"
	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// ownCodeSeat is a bare store with one handler grant at GrantPath(pattern):
// tree put on system/own/*.
func ownCodeSeat(t *testing.T, signed bool) (store.ContentStore, store.LocationIndex, crypto.PeerID, hash.Hash, entity.Entity) {
	t.Helper()
	return ownCodeSeatWith(t, signed, "system/own/*")
}

// ownCodeSeatWith is ownCodeSeat with the grant's resources named.
func ownCodeSeatWith(t *testing.T, signed bool, resources ...string) (store.ContentStore, store.LocationIndex, crypto.PeerID, hash.Hash, entity.Entity) {
	t.Helper()
	return ownCodeSeatGrants(t, signed, types.GrantEntry{
		Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
		Operations: types.CapabilityScope{Include: []string{"put"}},
		Resources:  types.CapabilityScope{Include: resources},
	})
}

// ownCodeSeatGrants is ownCodeSeat with the grant's entries named.
func ownCodeSeatGrants(t *testing.T, signed bool, grants ...types.GrantEntry) (store.ContentStore, store.LocationIndex, crypto.PeerID, hash.Hash, entity.Entity) {
	t.Helper()
	kp, _ := crypto.Generate()
	id, _ := kp.IdentityEntity()
	cs := store.NewMemoryContentStore()
	li := store.NewNamespacedIndex(store.NewMemoryLocationIndex(), string(kp.PeerID()))
	cs.Put(id)
	grant, err := types.CapabilityTokenData{
		Grants:  grants,
		Granter: types.SingleSigGranter(id.ContentHash),
		Grantee: id.ContentHash,
	}.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	cs.Put(grant)
	if signed {
		sig, _ := types.SignatureData{Target: grant.ContentHash, Signer: id.ContentHash, Signature: kp.Sign(grant.ContentHash.Bytes())}.ToEntity()
		cs.Put(sig)
		li.Set(types.LocalSignaturePath(grant.ContentHash), sig.ContentHash)
	}
	li.Set(GrantPath("system/own"), grant.ContentHash)
	return cs, li, kp.PeerID(), id.ContentHash, grant
}

// TestOwnCodeContext_AWriteItsGrantDoesNotCoverIsRefused — core -C Am. 8
// §14, row 64 arm (d) at the enforcement point: a write the grant covers is
// written and attributed to the grant; one it does not is refused and nothing
// is written. Set, remove and compare-and-swap are all judged.
func TestOwnCodeContext_AWriteItsGrantDoesNotCoverIsRefused(t *testing.T) {
	cs, li, pid, ident, grant := ownCodeSeat(t, true)
	hctx := OwnCodeContext(cs, li, pid, ident, "system/own")
	if hctx.PeerOwnAct() {
		t.Fatal("an own-code context reads as the peer's own act")
	}
	if !IsOwnCodeContext(hctx) {
		t.Fatal("IsOwnCodeContext is false for an OwnCodeContext")
	}
	v, _ := cs.Put(entity.Entity{Type: "test/x"})
	if _, err := hctx.TreeSet("system/own/a", v, "test"); err != nil {
		t.Fatalf("control: a covered write was refused: %v", err)
	}
	if got, ok := li.Get("system/own/a"); !ok || got != v {
		t.Fatal("control: the covered write did not land")
	}
	if got := hctx.mutationContext("system/own/a", "test").CapabilityHash; got != grant.ContentHash {
		t.Errorf("a covered write is attributed to %s, want the handler's grant %s", got, grant.ContentHash)
	}
	if _, err := hctx.TreeSet("system/other/a", v, "test"); !errors.Is(err, ErrOwnCodeWriteDenied) {
		t.Errorf("an uncovered set answered %v, want ErrOwnCodeWriteDenied", err)
	}
	if _, ok := li.Get("system/other/a"); ok {
		t.Error("an uncovered set was written")
	}
	li.Set("system/other/b", v)
	if _, _, _, err := hctx.TreeRemove("system/other/b", "test"); !errors.Is(err, ErrOwnCodeWriteDenied) {
		t.Errorf("an uncovered remove answered %v, want ErrOwnCodeWriteDenied", err)
	}
	if _, ok := li.Get("system/other/b"); !ok {
		t.Error("an uncovered remove unbound the path")
	}
	if err := hctx.LocationIndex.CompareAndSwap("system/other/b", v, hash.Hash{}); !errors.Is(err, ErrOwnCodeWriteDenied) {
		t.Errorf("an uncovered compare-and-swap answered %v, want ErrOwnCodeWriteDenied", err)
	}
	if _, err := hctx.TreeSet("/"+string(pid)+"/system/own/c", v, "test"); err != nil {
		t.Errorf("an absolute local path the grant covers was refused: %v", err)
	}
}

// TestOwnCodeContext_NoGrantOrAnUnsignedOneCoversNothing — a handler that
// declared no scope has no grant and writes nothing; a grant at the path this
// peer did not sign authorizes nothing (it is verified as dispatch verifies
// it).
func TestOwnCodeContext_NoGrantOrAnUnsignedOneCoversNothing(t *testing.T) {
	cs, li, pid, ident, _ := ownCodeSeat(t, false)
	v, _ := cs.Put(entity.Entity{Type: "test/x"})
	if _, err := OwnCodeContext(cs, li, pid, ident, "system/own").TreeSet("system/own/a", v, "test"); !errors.Is(err, ErrOwnCodeWriteDenied) {
		t.Errorf("a write under an unsigned grant answered %v, want ErrOwnCodeWriteDenied", err)
	}
	if _, err := OwnCodeContext(cs, li, pid, ident, "system/none").TreeSet("system/own/a", v, "test"); !errors.Is(err, ErrOwnCodeWriteDenied) {
		t.Errorf("a write by a handler with no grant answered %v, want ErrOwnCodeWriteDenied", err)
	}
	if _, ok := li.Get("system/own/a"); ok {
		t.Error("a refused write landed")
	}
}

// TestOwnCodeContext_NeverUnbindsOrReplacesARevocationMarker — a grant that
// covers system/capability/revocations/* (IDENTITY's and ROLE's do) lets own
// code bind a marker and nothing else there: an unbind or a replacement is an
// un-revocation (core §5.1, §6.2 *Writing policy entries*), refused with
// nothing written, by every write road. Control: a new marker binds, and the
// same marker re-bound is not a change.
func TestOwnCodeContext_NeverUnbindsOrReplacesARevocationMarker(t *testing.T) {
	cs, li, pid, ident, _ := ownCodeSeatWith(t, true, "system/capability/revocations/*", "system/own/*")
	hctx := OwnCodeContext(cs, li, pid, ident, "system/own")
	m1, _ := cs.Put(entity.Entity{Type: "system/capability/revocation", Data: []byte{0xa1, 0x61, 0x61, 0x01}})
	m2, _ := cs.Put(entity.Entity{Type: "system/capability/revocation", Data: []byte{0xa1, 0x61, 0x61, 0x02}})
	marker := "system/capability/revocations/00aa"
	qualified := "/" + string(pid) + "/" + marker

	if _, err := hctx.TreeSet(marker, m1, "test"); err != nil {
		t.Fatalf("control: binding a new marker was refused: %v", err)
	}
	if _, err := hctx.TreeSet(marker, m1, "test"); err != nil {
		t.Fatalf("control: re-binding the same marker was refused: %v", err)
	}
	refused := func(what string, err error) {
		t.Helper()
		if !errors.Is(err, ErrOwnCodeWriteDenied) {
			t.Errorf("%s answered %v, want ErrOwnCodeWriteDenied", what, err)
		}
		if got, ok := li.Get(marker); !ok || got != m1 {
			t.Fatalf("%s moved the marker: bound %v (%s), want %s", what, ok, got, m1)
		}
	}
	_, _, _, err := hctx.TreeRemove(marker, "test")
	refused("TreeRemove", err)
	_, _, _, err = hctx.TreeRemove(qualified, "test")
	refused("TreeRemove at the namespace-qualified path", err)
	_, err = hctx.TreeSet(marker, m2, "test")
	refused("TreeSet of another entity", err)
	_, _, err = hctx.LocationIndex.Remove(marker)
	refused("Remove", err)
	refused("CompareAndRemove", hctx.LocationIndex.CompareAndRemove(marker, m1))
	refused("CompareAndSwap", hctx.LocationIndex.CompareAndSwap(marker, m1, m2))

	// Outside the prefix the grant governs alone.
	v, _ := cs.Put(entity.Entity{Type: "test/x"})
	if _, err := hctx.TreeSet("system/own/a", v, "test"); err != nil {
		t.Fatalf("control: a covered write outside the marker prefix was refused: %v", err)
	}
	if _, _, _, err := hctx.TreeRemove("system/own/a", "test"); err != nil {
		t.Fatalf("control: a covered unbind outside the marker prefix was refused: %v", err)
	}
}

// TestOwnCode_FollowsTheGrantBoundNow — the cached own-code context judges
// as a fresh OwnCodeContext would: when the grant at GrantPath is rebound
// or unbound, the next write is judged against what is bound then.
func TestOwnCode_FollowsTheGrantBoundNow(t *testing.T) {
	cs, li, pid, ident, grant := ownCodeSeat(t, true)
	o := NewOwnCode(cs, li, pid, ident, "system/own")
	v, _ := cs.Put(entity.Entity{Type: "test/x"})
	if err := o.Index().Set("system/own/a", v); err != nil {
		t.Fatalf("control: a covered write was refused: %v", err)
	}
	li.Remove(GrantPath("system/own"))
	if err := o.Index().Set("system/own/b", v); !errors.Is(err, ErrOwnCodeWriteDenied) {
		t.Errorf("with the grant unbound the write answered %v, want ErrOwnCodeWriteDenied", err)
	}
	li.Set(GrantPath("system/own"), grant.ContentHash)
	if err := o.Index().Set("system/own/c", v); err != nil {
		t.Errorf("with the grant bound again the write was refused: %v", err)
	}
}

// TestOwnCodeContext_ARevokeGrantCoversAMarkerOnlyThroughRevoke — EXTENSION-ROLE
// draft R4 (arch -10-s G-10g-1): an extension that only ever adds markers
// declares system/capability revoke over revocations/*, never tree put there.
// Under that grant own code binds a marker through RevokeCapability, and a
// plain tree write at a marker path is refused, nothing written: put there is
// administration (core §6.2). Control: the marker lands and is the revocation.
// Mutation: drop the revoke arm in ownCodeJudge → the RevokeCapability arm is
// refused.
func TestOwnCodeContext_ARevokeGrantCoversAMarkerOnlyThroughRevoke(t *testing.T) {
	cs, li, pid, ident, _ := ownCodeSeatGrants(t, true, types.GrantEntry{
		Handlers:   types.CapabilityScope{Include: []string{"system/capability"}},
		Operations: types.CapabilityScope{Include: []string{"revoke"}},
		Resources:  types.CapabilityScope{Include: []string{"system/capability/revocations/*"}},
	})
	hctx := OwnCodeContext(cs, li, pid, ident, "system/own")
	tokA, _ := cs.Put(entity.Entity{Type: types.TypeCapToken, Data: []byte{0xa1, 0x61, 0x61, 0x01}})
	tokB, _ := cs.Put(entity.Entity{Type: types.TypeCapToken, Data: []byte{0xa1, 0x61, 0x61, 0x02}})

	if _, err := hctx.RevokeCapability(tokA, "test"); err != nil {
		t.Fatalf("a marker through revoke under a revoke grant was refused: %v", err)
	}
	if _, ok := li.Get(capability.RevocationPathFor(tokA)); !ok {
		t.Fatal("the revoke wrote no marker")
	}
	m, _ := cs.Put(entity.Entity{Type: "system/capability/revocation", Data: []byte{0xa1, 0x61, 0x61, 0x03}})
	if _, err := hctx.TreeSet(capability.RevocationPathFor(tokB), m, "put"); !errors.Is(err, ErrOwnCodeWriteDenied) {
		t.Errorf("a tree put at a marker path under a revoke grant answered %v, want ErrOwnCodeWriteDenied", err)
	}
	if _, ok := li.Get(capability.RevocationPathFor(tokB)); ok {
		t.Error("a refused tree put bound a marker")
	}
}
