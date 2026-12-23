package capability

import (
	"errors"
	"testing"

	"github.com/fxamacker/cbor/v2"
	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	ecerrors "go.entitychurch.org/entity-core-go/core/errors"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// TestIssuedRootsFor_NamesEveryLiveRootOfTheGrantee is core -F F3: every
// recorded root whose grantee is the identity and which is unrevoked is
// named, an expired one included (Amendment 3 F10) — not one per identity —
// and nothing of another grantee's, nothing revoked, nothing unrecorded.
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

	got, err := IssuedRootsFor(cs, li, rid.ContentHash)
	if err != nil {
		t.Fatal(err)
	}
	want := map[hash.Hash]bool{handshake.ContentHash: true, renewed.ContentHash: true, requested.ContentHash: true, expired.ContentHash: true}
	if len(got) != len(want) {
		t.Fatalf("named %d roots, want %d (the unrevoked recorded ones of the grantee, the expired one included)", len(got), len(want))
	}
	for _, h := range got {
		if !want[h] {
			t.Errorf("named %s, which is revoked, unrecorded or another grantee's", h)
		}
	}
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
	if _, err := IssuedRootsFor(cs, li, rid.ContentHash); err == nil || !errors.Is(err, ecerrors.ErrStorage) {
		t.Fatalf("a record whose root is not stored: err %v, want a storage error", err)
	}
	if _, err := IssuedRootsFor(nil, li, rid.ContentHash); err == nil {
		t.Fatal("no store: want an error, never an empty answer")
	}
	if _, err := IssuedRootsFor(cs, li, hash.Hash{}); err == nil {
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
	bind("system/capability/policy/q", entry)
	pc, _ := types.IdentityPeerConfigData{ControllerGrants: grants, MintedUnder: &t3h}.ToEntity()
	bind("system/identity/peer-config", pc)
	// A grant the peer minted for itself carries no minted_under: not counted.
	own, _ := types.CapabilityTokenData{Grants: grants, Granter: types.SingleSigGranter(gid.ContentHash), Grantee: gid.ContentHash, CreatedAt: now}.ToEntity()
	bind(CapabilityGrantsRoot+"/system/tree", own)

	for _, tok := range []entity.Entity{t1, t2, t3, t4} {
		drop(tok)
	}
	got, err := IssuedRootsFor(cs, li, rid.ContentHash)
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
	got, err = IssuedRootsFor(cs, li, rid.ContentHash)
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
	if err := li.Set("system/capability/policy/q", entry.ContentHash); err != nil {
		t.Fatal(err)
	}
	if _, err := IssuedRootsFor(cs, li, rid.ContentHash); err == nil || !errors.Is(err, ecerrors.ErrStorage) {
		t.Fatalf("a stored entry whose minted_under is not held: err %v, want a storage error", err)
	}
}

// TestIssuedRootsFor_F11_NamesAnExpiredRoot is core -F Amendment 3 row F-11
// (F10): R holds T1, the peer's clock is past T1's expires_at, and the naming
// for R includes T1, because a clock that steps back would make it valid
// again after a withdrawal that left it unrevoked. Control: once T1 is
// revoked, the naming does not include it.
func TestIssuedRootsFor_F11_NamesAnExpiredRoot(t *testing.T) {
	cs := store.NewMemoryContentStore()
	li := store.NewMemoryLocationIndex()
	granter, _ := crypto.Generate()
	gid, _ := granter.IdentityEntity()
	r, _ := crypto.Generate()
	rid, _ := r.IdentityEntity()
	now := FreshnessNow()
	expires := now - 10*Skew() - 1000
	t1, err := types.CapabilityTokenData{
		Grants:    []types.GrantEntry{{Handlers: types.CapabilityScope{Include: []string{"system/tree"}}, Resources: types.CapabilityScope{Include: []string{"/*/*"}}, Operations: types.CapabilityScope{Include: []string{"get"}}}},
		Granter:   types.SingleSigGranter(gid.ContentHash),
		Grantee:   rid.ContentHash,
		CreatedAt: expires - 1000,
		ExpiresAt: &expires,
	}.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	if err := RecordIssuance(cs, li.Set, t1); err != nil {
		t.Fatal(err)
	}
	if CapabilityValidity(mustTokenData(t, t1), now, Skew()) != PastEnd {
		t.Fatal("fixture: T1 is not past its end at the peer's clock")
	}
	got, err := IssuedRootsFor(cs, li, rid.ContentHash)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0] != t1.ContentHash {
		t.Fatalf("the naming for R with T1 expired: %v, want [T1] (-F F10: the naming reads no clock)", got)
	}

	marker, _ := types.CapabilityRevocationData{Token: t1.ContentHash, Reason: "test", RevokedAt: now}.ToEntity()
	_, _ = cs.Put(marker)
	if err := li.Set(RevocationPathFor(t1.ContentHash), marker.ContentHash); err != nil {
		t.Fatal(err)
	}
	got, err = IssuedRootsFor(cs, li, rid.ContentHash)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 0 {
		t.Fatalf("control: after revoking T1 the naming is %v, want empty", got)
	}
}

func mustTokenData(t *testing.T, e entity.Entity) types.CapabilityTokenData {
	t.Helper()
	d, err := types.CapabilityTokenDataFromEntity(e)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

// TestIssuedRootsFor_F11_ReadsEveryStoredEntryCarryingMintedUnder is core -F
// Amendment 3 F11: the naming reads every entry this peer stores that carries
// minted_under, whichever operation or extension stored it — not a list of
// homes. An entity of a type no core home names, bound at a path no core home
// lists, minted under a root whose record is dropped, still names that root.
// minted_under null is absent (§1.3), and a minted_under that does not decode
// is not judged: it is reported, never skipped.
func TestIssuedRootsFor_F11_ReadsEveryStoredEntryCarryingMintedUnder(t *testing.T) {
	local, _ := crypto.Generate()
	other, _ := crypto.Generate()
	cs := store.NewMemoryContentStore()
	li := store.NewNamespacedIndex(store.NewMemoryLocationIndex(), string(local.PeerID()))
	gid, _ := local.IdentityEntity()
	r, _ := crypto.Generate()
	rid, _ := r.IdentityEntity()
	now := FreshnessNow()
	grants := []types.GrantEntry{{Handlers: types.CapabilityScope{Include: []string{"system/tree"}}, Resources: types.CapabilityScope{Include: []string{"/*/*"}}, Operations: types.CapabilityScope{Include: []string{"get"}}}}
	root, err := types.CapabilityTokenData{Grants: grants, Granter: types.SingleSigGranter(gid.ContentHash), Grantee: rid.ContentHash, CreatedAt: now}.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cs.Put(root); err != nil {
		t.Fatal(err)
	}
	bindData := func(path, typ string, data map[string]any) {
		t.Helper()
		raw, err := ecf.Encode(data)
		if err != nil {
			t.Fatal(err)
		}
		e, err := entity.NewEntity(typ, cbor.RawMessage(raw))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := cs.Put(e); err != nil {
			t.Fatal(err)
		}
		if err := li.Set(path, e.ContentHash); err != nil {
			t.Fatal(err)
		}
	}
	// No record of root is held: only the fourth home names it.
	bindData("app/ext-x/held-authority", "app/ext-x/authority", map[string]any{"minted_under": root.ContentHash, "note": "a fourth home"})
	got, err := IssuedRootsFor(cs, li, rid.ContentHash)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0] != root.ContentHash {
		t.Fatalf("an entry of another extension carrying minted_under: named %v, want [root] (-F F11)", got)
	}

	// minted_under null is absent: not counted, not an error.
	bindData("app/ext-x/null", "app/ext-x/authority", map[string]any{"minted_under": nil})
	if _, err := IssuedRootsFor(cs, li, rid.ContentHash); err != nil {
		t.Fatalf("an entry with minted_under null: %v, want no error (§1.3: null is absent)", err)
	}

	// Another peer's namespace is not this peer's stored authority.
	bindData("/"+string(other.PeerID())+"/app/synced", "app/ext-x/authority", map[string]any{"minted_under": "not a hash"})
	if _, err := IssuedRootsFor(cs, li, rid.ContentHash); err != nil {
		t.Fatalf("an entry in another peer's namespace: %v, want it unread", err)
	}

	// A minted_under that does not decode may rest on a root of R: reported.
	bindData("app/ext-x/corrupt", "app/ext-x/authority", map[string]any{"minted_under": "not a hash"})
	got, err = IssuedRootsFor(cs, li, rid.ContentHash)
	if err == nil || !errors.Is(err, ecerrors.ErrStorage) {
		t.Fatalf("an entry whose minted_under does not decode: err %v, want a storage error", err)
	}
	if len(got) != 1 {
		t.Fatalf("an unjudged entry hid the judged root: named %v", got)
	}
}
