package capability

import (
	"errors"
	"testing"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/entity"
	ecerrors "go.entitychurch.org/entity-core-go/core/errors"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// TestIssuedRootsFor_NamesEveryLiveRootOfTheGrantee is core -F F3: every
// recorded root whose grantee is the identity, unexpired and unrevoked, is
// named — not one per identity — and nothing of another grantee's, nothing
// revoked, nothing expired, nothing unrecorded.
func TestIssuedRootsFor_NamesEveryLiveRootOfTheGrantee(t *testing.T) {
	cs := store.NewMemoryContentStore()
	li := store.NewMemoryLocationIndex()
	granter, _ := crypto.Generate()
	gid, _ := granter.IdentityEntity()
	r, _ := crypto.Generate()
	rid, _ := r.IdentityEntity()
	q, _ := crypto.Generate()
	qid, _ := q.IdentityEntity()
	now := FreshnessNow()

	mint := func(grantee hash.Hash, created uint64, expires *uint64, record bool) entity.Entity {
		t.Helper()
		tok, err := types.CapabilityTokenData{
			Grants:    []types.GrantEntry{{Handlers: types.CapabilityScope{Include: []string{"system/tree"}}, Resources: types.CapabilityScope{Include: []string{"/*/*"}}, Operations: types.CapabilityScope{Include: []string{"get"}}}},
			Granter:   types.SingleSigGranter(gid.ContentHash),
			Grantee:   grantee,
			CreatedAt: created,
			ExpiresAt: expires,
		}.ToEntity()
		if err != nil {
			t.Fatal(err)
		}
		if record {
			if err := RecordIssuance(cs, li.Set, tok); err != nil {
				t.Fatal(err)
			}
		} else if _, err := cs.Put(tok); err != nil {
			t.Fatal(err)
		}
		return tok
	}
	past := now - 10*Skew() - 1000
	handshake := mint(rid.ContentHash, now-3, nil, true)
	renewed := mint(rid.ContentHash, now-2, nil, true)
	requested := mint(rid.ContentHash, now-1, nil, true)
	revoked := mint(rid.ContentHash, now-4, nil, true)
	expired := mint(rid.ContentHash, past-1000, &past, true)
	_ = mint(rid.ContentHash, now-5, nil, false) // no record: not this peer's to name
	_ = mint(qid.ContentHash, now-6, nil, true)  // another grantee
	marker, _ := types.CapabilityRevocationData{Token: revoked.ContentHash, Reason: "test", RevokedAt: now}.ToEntity()
	_, _ = cs.Put(marker)
	if err := li.Set(RevocationPathFor(revoked.ContentHash), marker.ContentHash); err != nil {
		t.Fatal(err)
	}

	got, err := IssuedRootsFor(cs, li, rid.ContentHash, now)
	if err != nil {
		t.Fatal(err)
	}
	want := map[hash.Hash]bool{handshake.ContentHash: true, renewed.ContentHash: true, requested.ContentHash: true}
	if len(got) != len(want) {
		t.Fatalf("named %d roots, want %d (the live recorded ones of the grantee)", len(got), len(want))
	}
	for _, h := range got {
		if !want[h] {
			t.Errorf("named %s, which is revoked, expired, unrecorded or another grantee's", h)
		}
	}
	_ = expired
}

// TestIssuedRootsFor_FailsClosedOnARecordItCannotJudge: a record whose root
// is not stored may name the grantee, so it is reported, never skipped as if
// it were someone else's; the judged roots still come back.
func TestIssuedRootsFor_FailsClosedOnARecordItCannotJudge(t *testing.T) {
	cs := store.NewMemoryContentStore()
	li := store.NewMemoryLocationIndex()
	r, _ := crypto.Generate()
	rid, _ := r.IdentityEntity()
	missing := hash.Hash{Algorithm: hash.AlgorithmSHA256, Digest: [64]byte{9}}
	if err := li.Set(IssuancePathFor(missing), missing); err != nil {
		t.Fatal(err)
	}
	if _, err := IssuedRootsFor(cs, li, rid.ContentHash, FreshnessNow()); err == nil || !errors.Is(err, ecerrors.ErrStorage) {
		t.Fatalf("a record whose root is not stored: err %v, want a storage error", err)
	}
	if _, err := IssuedRootsFor(nil, li, rid.ContentHash, FreshnessNow()); err == nil {
		t.Fatal("no store: want an error, never an empty answer")
	}
	if _, err := IssuedRootsFor(cs, li, hash.Hash{}, FreshnessNow()); err == nil {
		t.Fatal("no grantee: want an error, never an empty answer")
	}
}

// TestIssuedRootsFor_NamesTheRootsStoredAuthorityRestsOn is -F Amendment 1
// §10.2: once a root's record is dropped, a handler grant, a policy entry or
// a peer_config minted under it (directly or under a child of it) still
// rests on it (§5.1, F6), so the naming reaches it through the stored entry's
// persisted chain. A root no stored entry rests on and with no record is not
// named: it is refused when presented.
func TestIssuedRootsFor_NamesTheRootsStoredAuthorityRestsOn(t *testing.T) {
	cs := store.NewMemoryContentStore()
	li := store.NewMemoryLocationIndex()
	granter, _ := crypto.Generate()
	gid, _ := granter.IdentityEntity()
	r, _ := crypto.Generate()
	rid, _ := r.IdentityEntity()
	now := FreshnessNow()
	grants := []types.GrantEntry{{Handlers: types.CapabilityScope{Include: []string{"system/tree"}}, Resources: types.CapabilityScope{Include: []string{"/*/*"}}, Operations: types.CapabilityScope{Include: []string{"get"}}}}

	put := func(e entity.Entity) {
		t.Helper()
		if _, err := cs.Put(e); err != nil {
			t.Fatal(err)
		}
	}
	root := func(created uint64) entity.Entity {
		t.Helper()
		tok, err := types.CapabilityTokenData{Grants: grants, Granter: types.SingleSigGranter(gid.ContentHash), Grantee: rid.ContentHash, CreatedAt: created}.ToEntity()
		if err != nil {
			t.Fatal(err)
		}
		if err := RecordIssuance(cs, li.Set, tok); err != nil {
			t.Fatal(err)
		}
		return tok
	}
	bind := func(path string, e entity.Entity) {
		t.Helper()
		put(e)
		if err := li.Set(path, e.ContentHash); err != nil {
			t.Fatal(err)
		}
	}
	drop := func(tok entity.Entity) {
		t.Helper()
		if _, _, err := li.Remove(IssuancePathFor(tok.ContentHash)); err != nil {
			t.Fatal(err)
		}
	}

	// T1: a handler grant minted under it. T2: a policy entry minted under a
	// child of it. T3: a peer_config minted under it. T4: nothing rests on it.
	t1, t2, t3, t4 := root(now-4), root(now-3), root(now-2), root(now-1)
	t1h, t2h, t3h := t1.ContentHash, t2.ContentHash, t3.ContentHash
	grant, _ := types.CapabilityTokenData{Grants: grants, Granter: types.SingleSigGranter(gid.ContentHash), Grantee: gid.ContentHash, CreatedAt: now, MintedUnder: &t1h}.ToEntity()
	bind(CapabilityGrantsRoot+"/app/f8", grant)
	child, _ := types.CapabilityTokenData{Grants: grants, Granter: types.SingleSigGranter(rid.ContentHash), Grantee: gid.ContentHash, Parent: &t2h, CreatedAt: now}.ToEntity()
	put(child)
	ch := child.ContentHash
	entry, _ := types.CapabilityPolicyEntryData{PeerPattern: "q", Grants: grants, MintedUnder: &ch}.ToEntity()
	bind(storedPolicyRoot+"/q", entry)
	pc, _ := types.IdentityPeerConfigData{ControllerGrants: grants, MintedUnder: &t3h}.ToEntity()
	bind(storedPeerConfigPath, pc)
	// A grant the peer minted for itself carries no minted_under: not counted.
	own, _ := types.CapabilityTokenData{Grants: grants, Granter: types.SingleSigGranter(gid.ContentHash), Grantee: gid.ContentHash, CreatedAt: now}.ToEntity()
	bind(CapabilityGrantsRoot+"/system/tree", own)

	for _, tok := range []entity.Entity{t1, t2, t3, t4} {
		drop(tok)
	}
	got, err := IssuedRootsFor(cs, li, rid.ContentHash, now)
	if err != nil {
		t.Fatal(err)
	}
	want := map[hash.Hash]bool{t1h: true, t2h: true, t3h: true}
	if len(got) != len(want) {
		t.Fatalf("named %d roots with every record dropped, want %d: the three a stored entry rests on, and not T4", len(got), len(want))
	}
	for _, h := range got {
		if !want[h] {
			t.Errorf("named %s, on which no stored entry rests and whose record is gone", h)
		}
	}

	// Revoked, it is no longer named.
	marker, _ := types.CapabilityRevocationData{Token: t1h, Reason: "test", RevokedAt: now}.ToEntity()
	bind(RevocationPathFor(t1h), marker)
	got, err = IssuedRootsFor(cs, li, rid.ContentHash, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("after revoking T1: named %d roots, want 2", len(got))
	}
}

// TestIssuedRootsFor_FailsClosedOnAStoredEntryItCannotJudge: a stored entry
// whose minted_under is not held may rest on a root of the grantee, so it is
// reported, never skipped.
func TestIssuedRootsFor_FailsClosedOnAStoredEntryItCannotJudge(t *testing.T) {
	cs := store.NewMemoryContentStore()
	li := store.NewMemoryLocationIndex()
	r, _ := crypto.Generate()
	rid, _ := r.IdentityEntity()
	missing := hash.Hash{Algorithm: hash.AlgorithmSHA256, Digest: [64]byte{7}}
	entry, _ := types.CapabilityPolicyEntryData{PeerPattern: "q", Grants: []types.GrantEntry{}, MintedUnder: &missing}.ToEntity()
	if _, err := cs.Put(entry); err != nil {
		t.Fatal(err)
	}
	if err := li.Set(storedPolicyRoot+"/q", entry.ContentHash); err != nil {
		t.Fatal(err)
	}
	if _, err := IssuedRootsFor(cs, li, rid.ContentHash, FreshnessNow()); err == nil || !errors.Is(err, ecerrors.ErrStorage) {
		t.Fatalf("a stored entry whose minted_under is not held: err %v, want a storage error", err)
	}
}
