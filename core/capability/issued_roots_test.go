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
	// child of it. T3: a peer_config minted under it, armed below. T4: nothing
	// rests on it.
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

	// The peer_config is planted: no generation under its authority says
	// configure wrote it, so it is absent for every reader and names no root
	// (binding-admits §23.4; arch -11-o §2 item 2).
	got, err := IssuedRootsFor(cs, li, rid.ContentHash)
	if err != nil {
		t.Fatal(err)
	}
	for _, h := range got {
		if h == t3h {
			t.Fatalf("named T3, which only a peer_config configure never wrote rests on")
		}
	}
	if len(got) != 2 {
		t.Fatalf("named %d roots with the peer_config planted, want 2 (T1, T2)", len(got))
	}

	// configure's proof: a generation under PeerConfigAuthority at its path.
	if err := cs.Retain(pc.ContentHash, store.BoundEffect(Canonicalize("system/identity/peer-config", ""), PeerConfigAuthority(pc.ContentHash))); err != nil {
		t.Fatal(err)
	}
	got, err = IssuedRootsFor(cs, li, rid.ContentHash)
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
// Amendment 3 F11 as Amendment 5 F14 scopes it: at an authority home, the
// naming reads minted_under by the field, whichever operation or extension
// stored the entry. An entity of a type no core reader names, bound at a
// home, minted under a root whose record is dropped, still names that root.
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
	bindData("system/capability/grants/ext-x/held-authority", "app/ext-x/authority", map[string]any{"minted_under": root.ContentHash, "note": "a fourth home"})
	got, err := IssuedRootsFor(cs, li, rid.ContentHash)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0] != root.ContentHash {
		t.Fatalf("an entry of another extension carrying minted_under: named %v, want [root] (-F F11)", got)
	}

	// minted_under null is absent: not counted, not an error.
	bindData("system/capability/grants/ext-x/null", "app/ext-x/authority", map[string]any{"minted_under": nil})
	if _, err := IssuedRootsFor(cs, li, rid.ContentHash); err != nil {
		t.Fatalf("an entry with minted_under null: %v, want no error (§1.3: null is absent)", err)
	}

	// A map key Go cannot hash (an array) is still a map whose minted_under
	// can be read: an entry carrying none is not counted and is no error
	// (§12.2 scopes the naming to entries carrying minted_under), and one
	// carrying it beside such a key is named.
	bindRaw := func(path string, raw []byte) {
		t.Helper()
		e, err := entity.NewEntity("app/ext-x/authority", cbor.RawMessage(raw))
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
	bindRaw("system/capability/grants/ext-x/array-key", []byte{0xa1, 0x81, 0x01, 0x02}) // {[1]: 2}
	if got, err := IssuedRootsFor(cs, li, rid.ContentHash); err != nil || len(got) != 1 {
		t.Fatalf("an entry with an array key and no minted_under: named %v, err %v; want [root] and no error", got, err)
	}
	r2, err := types.CapabilityTokenData{Grants: grants, Granter: types.SingleSigGranter(gid.ContentHash), Grantee: rid.ContentHash, CreatedAt: now + 1}.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cs.Put(r2); err != nil {
		t.Fatal(err)
	}
	mu, err := ecf.Encode("minted_under")
	if err != nil {
		t.Fatal(err)
	}
	h2, err := ecf.Encode(r2.ContentHash)
	if err != nil {
		t.Fatal(err)
	}
	withKey := append(append([]byte{0xa2, 0x81, 0x01, 0x02}, mu...), h2...) // {[1]: 2, "minted_under": r2}
	bindRaw("system/capability/grants/ext-x/array-key-and-minted-under", withKey)
	if got, err := IssuedRootsFor(cs, li, rid.ContentHash); err != nil || len(got) != 2 {
		t.Fatalf("an entry carrying minted_under beside an array key: named %v, err %v; want both roots", got, err)
	}

	// Another peer's namespace is not this peer's stored authority.
	bindData("/"+string(other.PeerID())+"/system/capability/grants/synced", "app/ext-x/authority", map[string]any{"minted_under": "not a hash"})
	if _, err := IssuedRootsFor(cs, li, rid.ContentHash); err != nil {
		t.Fatalf("an entry in another peer's namespace: %v, want it unread", err)
	}

	// A minted_under that does not decode may rest on a root of R: reported.
	bindData("system/capability/grants/ext-x/corrupt", "app/ext-x/authority", map[string]any{"minted_under": "not a hash"})
	got, err = IssuedRootsFor(cs, li, rid.ContentHash)
	if err == nil || !errors.Is(err, ecerrors.ErrStorage) {
		t.Fatalf("an entry whose minted_under does not decode: err %v, want a storage error", err)
	}
	if len(got) != 2 {
		t.Fatalf("an unjudged entry hid the judged roots: named %v", got)
	}
}

// TestIssuedRootsFor_F14_ReadsStoredAuthorityOnly is core -F Amendment 5 row
// F-14 (§14.5): R holds T1, recorded. (a) An entity carrying minted_under as a
// text string is bound at an app/ path: the naming includes T1 and is
// complete, because no reader here honors that entity, so it is data. (b) The
// same entity at a policy path: the naming includes T1 and reports itself
// incomplete. (c) A binding at an authority home whose entity this peer does
// not hold cannot be judged either (F15 at the naming): T1 still named,
// incomplete.
func TestIssuedRootsFor_F14_ReadsStoredAuthorityOnly(t *testing.T) {
	local, _ := crypto.Generate()
	cs := store.NewMemoryContentStore()
	li := store.NewNamespacedIndex(store.NewMemoryLocationIndex(), string(local.PeerID()))
	gid, _ := local.IdentityEntity()
	r, _ := crypto.Generate()
	rid, _ := r.IdentityEntity()
	grants := []types.GrantEntry{{Handlers: types.CapabilityScope{Include: []string{"system/tree"}}, Resources: types.CapabilityScope{Include: []string{"/*/*"}}, Operations: types.CapabilityScope{Include: []string{"get"}}}}
	t1, err := types.CapabilityTokenData{Grants: grants, Granter: types.SingleSigGranter(gid.ContentHash), Grantee: rid.ContentHash, CreatedAt: FreshnessNow()}.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	if err := RecordIssuance(cs, li.Set, t1); err != nil {
		t.Fatal(err)
	}
	raw, err := ecf.Encode(map[string]any{"minted_under": "not a hash"})
	if err != nil {
		t.Fatal(err)
	}
	bogus, err := entity.NewEntity("app/notes/text", cbor.RawMessage(raw))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cs.Put(bogus); err != nil {
		t.Fatal(err)
	}
	named := func(want string) error {
		t.Helper()
		got, err := IssuedRootsFor(cs, li, rid.ContentHash)
		if len(got) != 1 || got[0] != t1.ContentHash {
			t.Fatalf("%s: named %v, want [T1]", want, got)
		}
		return err
	}

	// (a) at an app/ path: data, not authority.
	if err := li.Set("app/notes/minted", bogus.ContentHash); err != nil {
		t.Fatal(err)
	}
	if err := named("(a) app/"); err != nil {
		t.Fatalf("(a) an entity at an app/ path carrying minted_under: %v, want the naming complete (F14)", err)
	}

	// (b) the same entity at a policy path: authority the naming cannot judge.
	if err := li.Set("system/capability/policy/q", bogus.ContentHash); err != nil {
		t.Fatal(err)
	}
	if err := named("(b) policy path"); err == nil || !errors.Is(err, ecerrors.ErrStorage) {
		t.Fatalf("(b) the entity at a policy path: err %v, want T1 named and the naming incomplete (F14)", err)
	}
	if _, _, err := li.Remove("system/capability/policy/q"); err != nil {
		t.Fatal(err)
	}
	if err := named("(b) removed"); err != nil {
		t.Fatalf("(b) control, the entry removed: %v, want complete", err)
	}

	// (c) a home bound to an entity this peer does not hold.
	missing := hash.Hash{Algorithm: hash.AlgorithmSHA256, Digest: [64]byte{9}}
	if err := li.Set(CapabilityGrantsRoot+"/app/unheld", missing); err != nil {
		t.Fatal(err)
	}
	if err := named("(c) unheld"); err == nil || !errors.Is(err, ecerrors.ErrStorage) {
		t.Fatalf("(c) an authority binding whose entity is not held: err %v, want the naming incomplete (F14, F15)", err)
	}
}

// TestMapMember_FailsClosedOnWhatItCannotRead pins the F11 reader's own
// inputs: a member is found or not found only in a well-formed definite-length
// map; anything else is an error, which the naming counts as unjudged.
func TestMapMember_FailsClosedOnWhatItCannotRead(t *testing.T) {
	key := mintedUnderKey
	ok := append(append([]byte{0xa2, 0x81, 0x01, 0x02}, key...), 0x05)
	if v, found, err := mapMember(ok, key); err != nil || !found || len(v) != 1 || v[0] != 0x05 {
		t.Fatalf("well-formed map: %x %v %v", []byte(v), found, err)
	}
	if _, found, err := mapMember([]byte{0xa1, 0x81, 0x01, 0x02}, key); err != nil || found {
		t.Fatalf("well-formed map without the key: found %v, err %v", found, err)
	}
	for name, data := range map[string][]byte{
		"empty":           nil,
		"not a map":       {0x01},
		"indefinite":      {0xbf, 0x01, 0x02, 0xff},
		"truncated":       {0xa2, 0x01, 0x02},
		"trailing bytes":  {0xa1, 0x01, 0x02, 0x03},
		"duplicate key":   append(append(append(append([]byte{0xa2}, key...), 0x01), key...), 0x02),
		"short length":    {0xb8},
		"truncated value": append([]byte{0xa1}, key...),
	} {
		if _, _, err := mapMember(data, key); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}

// TestF13_AMarkerOutlivesItsTokensExpiry is core -F Amendment 4 row F-13
// (§13.1), in process: R holds T1, T1 is revoked, the clock is set past
// T1's expires_at while T1's record is held, and the peer runs every
// housekeeping it has over this state (SweepIssuanceRecords, at startup and
// on its timer; go removes no marker anywhere at runtime). The clock is set
// back before T1's expires_at: T1's marker is still bound and T1 reads
// revoked (W-2: a peer does not drop a marker while anything it ends is
// held, and never on expiry). As Amendment 6 restates the row (§15.4,
// §15.6), the code is the request path's (execute.go): the revocation step
// answers before the issuance record's, so T1 presented is 403
// capability_revoked. Control: T1's record dropped and nothing stored resting
// on T1 → still capability_revoked while the marker stays, and 403
// capability_denied at root trust once neither is held.
func TestF13_AMarkerOutlivesItsTokensExpiry(t *testing.T) {
	local, _ := crypto.Generate()
	cs := store.NewMemoryContentStore()
	li := store.NewNamespacedIndex(store.NewMemoryLocationIndex(), string(local.PeerID()))
	gid, _ := local.IdentityEntity()
	r, _ := crypto.Generate()
	rid, _ := r.IdentityEntity()
	start := FreshnessNow()
	exp := start + 60_000
	t1, err := types.CapabilityTokenData{Grants: []types.GrantEntry{}, Granter: types.SingleSigGranter(gid.ContentHash),
		Grantee: rid.ContentHash, CreatedAt: start - 1000, ExpiresAt: &exp}.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	if err := RecordIssuance(cs, li.Set, t1); err != nil {
		t.Fatal(err)
	}
	marker := RevocationPathFor(t1.ContentHash)
	if err := li.Set(marker, t1.ContentHash); err != nil {
		t.Fatal(err)
	}

	late := exp + Skew() + 3_600_000
	restore := SetFreshnessClock(func() uint64 { return late })
	if _, err := SweepIssuanceRecords(cs, li, FreshnessNow()); err != nil {
		restore()
		t.Fatal(err)
	}
	restore()

	restore = SetFreshnessClock(func() uint64 { return start })
	defer restore()
	if got, ok := li.Get(marker); !ok || got != t1.ContentHash {
		t.Fatal("F-13: T1's marker was dropped by housekeeping after T1 expired (W-2)")
	}
	// presented answers the request path's order: revocation, then the record.
	presented := func() error {
		t.Helper()
		revoked, err := Revocation(t1, RevocationContext{LocationIndex: li, Included: map[hash.Hash]entity.Entity{t1.ContentHash: t1}})
		if err != nil {
			t.Fatal(err)
		}
		if revoked {
			return ecerrors.ErrCapabilityRevoked
		}
		return IssuedHere(t1, nil, nil, li)
	}
	if err := presented(); !errors.Is(err, ecerrors.ErrCapabilityRevoked) {
		t.Fatalf("F-13: with the clock set back before T1's expires_at, T1 presented: %v, want 403 capability_revoked", err)
	}

	// Control: T1's record dropped, nothing stored rests on it.
	if _, _, err := li.Remove(IssuancePathFor(t1.ContentHash)); err != nil {
		t.Fatal(err)
	}
	if err := presented(); !errors.Is(err, ecerrors.ErrCapabilityRevoked) {
		t.Fatalf("F-13 control: T1's record dropped, the marker held: %v, want 403 capability_revoked (§5.2 step 4 before 4b)", err)
	}
	if _, _, err := li.Remove(marker); err != nil {
		t.Fatal(err)
	}
	if err := presented(); !errors.Is(err, ecerrors.ErrCapabilityDenied) {
		t.Fatalf("F-13 control: neither record nor marker held: %v, want 403 capability_denied at root trust", err)
	}
}
