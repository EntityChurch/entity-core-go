package capability

import (
	"encoding/hex"
	"testing"
	"time"

	"go.entitychurch.org/entity-core-go/core/crypto"

	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// revokedChain builds the K-23 chain A (root) → B → C in a fresh store and
// returns the three token entities plus the RevocationContext a verifier
// would use. The tokens are unsigned: is_revoked reads only parent links,
// storage bindings and markers, never signatures.
func revokedChain(t *testing.T) (a, b, c entity.Entity, rctx RevocationContext, idx *store.MemoryLocationIndex) {
	t.Helper()
	cs := store.NewMemoryContentStore()
	idx = store.NewMemoryLocationIndex()
	mk := func(parent *hash.Hash, createdAt uint64) entity.Entity {
		e, err := types.CapabilityTokenData{
			Grantee:   hash.Hash{Algorithm: 0, Digest: [64]byte{byte(createdAt)}},
			Parent:    parent,
			CreatedAt: createdAt,
		}.ToEntity()
		if err != nil {
			t.Fatalf("ToEntity: %v", err)
		}
		if _, err := cs.Put(e); err != nil {
			t.Fatalf("Put: %v", err)
		}
		return e
	}
	a = mk(nil, 1)
	b = mk(&a.ContentHash, 2)
	c = mk(&b.ContentHash, 3)
	return a, b, c, RevocationContext{ContentStore: cs, LocationIndex: idx}, idx
}

// markRevoked binds a marker where §6.2 `revoke` writes it: at the revoked
// token's OWN hash (ext/capability handleRevoke → RevocationPathFor).
func markRevoked(t *testing.T, idx *store.MemoryLocationIndex, tok entity.Entity) {
	t.Helper()
	if got, want := RevocationPathFor(tok.ContentHash),
		RevocationsRoot+"/"+hex.EncodeToString(tok.ContentHash.Bytes()); got != want {
		t.Fatalf("RevocationPathFor = %q, want %q", got, want)
	}
	if err := idx.Set(RevocationPathFor(tok.ContentHash), hash.Hash{Digest: [64]byte{0xEE}}); err != nil {
		t.Fatalf("Set marker: %v", err)
	}
}

// TestIsRevokedChecksEveryLink_K23 pins core rev-2 S-7: a chain is revoked if
// ANY link is. Before S-7, is_revoked walked to the root and read only the
// root's marker, so revoking an intermediate or leaf token — which is where
// `revoke` writes its marker — changed nothing.
func TestIsRevokedChecksEveryLink_K23(t *testing.T) {
	cases := []struct {
		name    string
		revoke  func(a, b, c entity.Entity) entity.Entity
		revoked bool
	}{
		{"nothing revoked → live", nil, false},
		{"root A revoked → C dead", func(a, _, _ entity.Entity) entity.Entity { return a }, true},
		{"intermediate B revoked → C dead (the fail-open)", func(_, b, _ entity.Entity) entity.Entity { return b }, true},
		{"leaf C itself revoked → C dead", func(_, _, c entity.Entity) entity.Entity { return c }, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			a, b, c, rctx, idx := revokedChain(t)
			if tc.revoke != nil {
				markRevoked(t, idx, tc.revoke(a, b, c))
			}
			if got := IsRevoked(c, rctx); got != tc.revoked {
				t.Fatalf("IsRevoked(C) = %v, want %v", got, tc.revoked)
			}
		})
	}
}

// TestIsRevokedPathIsAnIndex (core rev 3 S-7): a capability's storage path
// is an index, never evidence. Unbinding or rebinding it neither revokes nor
// un-revokes; only a marker revokes.
func TestIsRevokedPathIsAnIndex(t *testing.T) {
	_, b, c, rctx, idx := revokedChain(t)
	if err := idx.Set("system/capability/grants/b", b.ContentHash); err != nil {
		t.Fatal(err)
	}
	idx.Remove("system/capability/grants/b")
	if IsRevoked(c, rctx) {
		t.Fatal("unbound intermediate path: C must stay live — a path is an index (S-7 rev 3)")
	}
	if err := idx.Set("system/capability/grants/b", c.ContentHash); err != nil {
		t.Fatal(err)
	}
	if IsRevoked(c, rctx) {
		t.Fatal("rebound intermediate path: C must stay live — a renewal never revokes")
	}
	if err := idx.Set(RevocationPathFor(b.ContentHash), hash.Hash{Digest: [64]byte{0xEE}}); err != nil {
		t.Fatal(err)
	}
	if !IsRevoked(c, rctx) {
		t.Fatal("marker on intermediate: C must be revoked")
	}
}

// TestIsRevokedNoTreeFailsClosed: a verifier that cannot read markers must
// not report "not revoked" (a control fails closed on its own configuration).
func TestIsRevokedNoTreeFailsClosed(t *testing.T) {
	_, _, c, rctx, _ := revokedChain(t)
	rctx.LocationIndex = nil
	if !IsRevoked(c, rctx) {
		t.Fatal("no tree: IsRevoked must fail closed")
	}
}

// TestGranterMayRevoke_K23b pins §6.2 case (b), core rev 3 S-7: A (this peer)
// grants B, B delegates to C, C delegates to D. B granted C's link, so B may
// revoke C's link and D's (at or above the target means B is a granter on the
// target's chain); C may revoke D's but not its own link (A granted that) and
// not B's; a stranger may revoke nothing; a chain that does not verify here
// proves nothing.
func TestGranterMayRevoke_K23b(t *testing.T) {
	now := uint64(time.Now().UnixMilli())
	exp := now + 3_600_000
	g := []types.GrantEntry{{Handlers: types.CapabilityScope{Include: []string{"system/tree"}}, Resources: types.CapabilityScope{Include: []string{"/*/*"}}, Operations: types.CapabilityScope{Include: []string{"get"}}}}
	type party struct {
		kp crypto.Keypair
		id entity.Entity
	}
	mkParty := func() party {
		kp, _ := crypto.Generate()
		id, _ := kp.IdentityEntity()
		return party{kp, id}
	}
	a, b, c, d, stranger := mkParty(), mkParty(), mkParty(), mkParty(), mkParty()
	included := map[hash.Hash]entity.Entity{}
	for _, p := range []party{a, b, c, d, stranger} {
		included[p.id.ContentHash] = p.id
	}
	link := func(granter, grantee party, parent *hash.Hash) entity.Entity {
		e, err := types.CapabilityTokenData{Grants: g, Granter: types.SingleSigGranter(granter.id.ContentHash),
			Grantee: grantee.id.ContentHash, Parent: parent, CreatedAt: now - 1000, ExpiresAt: &exp}.ToEntity()
		if err != nil {
			t.Fatal(err)
		}
		sig := signCap(t, granter.kp, e, granter.id.ContentHash)
		included[e.ContentHash] = e
		included[sig.ContentHash] = sig
		return e
	}
	ab := link(a, b, nil)
	bc := link(b, c, &ab.ContentHash)
	cd := link(c, d, &bc.ContentHash)
	local := a.kp.PeerID()

	for _, tc := range []struct {
		name   string
		token  hash.Hash
		author party
		want   bool
	}{
		{"B revokes the link it granted (C's)", bc.ContentHash, b, true},
		{"B revokes a link below it (D's)", cd.ContentHash, b, true},
		{"C revokes the link it granted (D's)", cd.ContentHash, c, true},
		{"C cannot revoke its own link (A granted it)", bc.ContentHash, c, false},
		{"C cannot revoke B's link", ab.ContentHash, c, false},
		{"B cannot revoke its own link", ab.ContentHash, b, false},
		{"a stranger revokes nothing", cd.ContentHash, stranger, false},
	} {
		if got := granterMayRevoke(tc.token, tc.author.id.ContentHash, included, local); got != tc.want {
			t.Errorf("%s: got %v, want %v", tc.name, got, tc.want)
		}
	}
	// The chain must verify HERE: at a peer that did not root it, B's claim
	// proves nothing.
	if granterMayRevoke(bc.ContentHash, b.id.ContentHash, included, stranger.kp.PeerID()) {
		t.Error("a chain rooted elsewhere must not authorize case (b)")
	}
	// A link whose signature does not verify proves nothing.
	forged := map[hash.Hash]entity.Entity{}
	for h, e := range included {
		forged[h] = e
	}
	for h, e := range forged {
		if e.Type == types.TypeSignature {
			if sd, err := types.SignatureDataFromEntity(e); err == nil && sd.Target == bc.ContentHash {
				delete(forged, h)
			}
		}
	}
	if granterMayRevoke(cd.ContentHash, b.id.ContentHash, forged, local) {
		t.Error("a chain with an unsigned link must not authorize case (b)")
	}
}

// granterMayRevoke is §6.2 case (b)'s whole predicate as verify_request runs it
// (core rev 4 S-7): the target's chain verifies here by signature and root,
// and the author granted a link at or above it.
func granterMayRevoke(token, author hash.Hash, included map[hash.Hash]entity.Entity, local crypto.PeerID) bool {
	target, ok := included[token]
	if !ok {
		return false
	}
	return VerifyChainForRevoke(target, included, local) == nil && AuthorGrantedAtOrAbove(target, author, included)
}

// TestCaseBIsSignatureLinkageRoot_Q32 pins core rev 5 S-7: case (b)'s chain
// predicate is exactly signatures, linkage and root. A link that WIDENS its
// parent (not attenuated) and carries a caveat this verifier does not
// understand is still revocable by its granter — refusing to revoke a
// malformed link is the one outcome that keeps it alive — while VerifyChain,
// which authorizes USE, refuses it.
func TestCaseBIsSignatureLinkageRoot_Q32(t *testing.T) {
	now := uint64(time.Now().UnixMilli())
	exp := now + 3_600_000
	narrow := []types.GrantEntry{{Handlers: types.CapabilityScope{Include: []string{"system/tree"}}, Resources: types.CapabilityScope{Include: []string{"/*/a"}}, Operations: types.CapabilityScope{Include: []string{"get"}}}}
	wide := []types.GrantEntry{{Handlers: types.CapabilityScope{Include: []string{"*"}}, Resources: types.CapabilityScope{Include: []string{"*"}}, Operations: types.CapabilityScope{Include: []string{"*"}}}}
	a, _ := crypto.Generate()
	b, _ := crypto.Generate()
	c, _ := crypto.Generate()
	aID, _ := a.IdentityEntity()
	bID, _ := b.IdentityEntity()
	cID, _ := c.IdentityEntity()
	included := map[hash.Hash]entity.Entity{aID.ContentHash: aID, bID.ContentHash: bID, cID.ContentHash: cID}
	ab, _ := types.CapabilityTokenData{Grants: narrow, Granter: types.SingleSigGranter(aID.ContentHash), Grantee: bID.ContentHash, CreatedAt: now - 1000, ExpiresAt: &exp}.ToEntity()
	sab := signCap(t, a, ab, aID.ContentHash)
	parent := ab.ContentHash
	bc, _ := types.CapabilityTokenData{Grants: wide, Granter: types.SingleSigGranter(bID.ContentHash), Grantee: cID.ContentHash, Parent: &parent, CreatedAt: now - 500, ExpiresAt: &exp}.ToEntity()
	sbc := signCap(t, b, bc, bID.ContentHash)
	for _, e := range []entity.Entity{ab, sab, bc, sbc} {
		included[e.ContentHash] = e
	}
	if VerifyChain(bc, included, a.PeerID()) == nil {
		t.Fatal("setup: a widening link must not verify for use")
	}
	if !granterMayRevoke(bc.ContentHash, bID.ContentHash, included, a.PeerID()) {
		t.Error("B must be able to revoke the widening link it granted: case (b) does not check attenuation")
	}
}

// TestConstituentWithdrawal_Rev5 pins core rev 5 S-7: a constituent of a
// multi-granter root revokes only its own signature, as a withdrawal, and only
// if its own signature on the root verifies; the audience's own revoke of the
// root is case (a); a constituent is a granter of nothing below the root.
func TestConstituentWithdrawal_Rev5(t *testing.T) {
	now := uint64(time.Now().UnixMilli())
	exp := now + 3_600_000
	g := []types.GrantEntry{{Handlers: types.CapabilityScope{Include: []string{"system/tree"}}, Resources: types.CapabilityScope{Include: []string{"/*/*"}}, Operations: types.CapabilityScope{Include: []string{"get"}}}}
	type party struct {
		kp crypto.Keypair
		id entity.Entity
	}
	mk := func() party { kp, _ := crypto.Generate(); id, _ := kp.IdentityEntity(); return party{kp, id} }
	local, x, y, holder, sub := mk(), mk(), mk(), mk(), mk()
	included := map[hash.Hash]entity.Entity{}
	for _, p := range []party{local, x, y, holder, sub} {
		included[p.id.ContentHash] = p.id
	}
	root, _ := types.CapabilityTokenData{Grants: g, Granter: types.MultiSigGranter(types.MultiGranter{
		Signers: []hash.Hash{local.id.ContentHash, x.id.ContentHash, y.id.ContentHash}, Threshold: 2, Audience: string(local.kp.PeerID())}),
		Grantee: holder.id.ContentHash, CreatedAt: now - 1000, ExpiresAt: &exp}.ToEntity()
	included[root.ContentHash] = root
	for _, p := range []party{local, x} { // y is listed and has NOT signed
		s := signCap(t, p.kp, root, p.id.ContentHash)
		included[s.ContentHash] = s
	}
	rh := root.ContentHash
	below, _ := types.CapabilityTokenData{Grants: g, Granter: types.SingleSigGranter(holder.id.ContentHash), Grantee: sub.id.ContentHash, Parent: &rh, CreatedAt: now - 500, ExpiresAt: &exp}.ToEntity()
	sb := signCap(t, holder.kp, below, holder.id.ContentHash)
	included[below.ContentHash] = below
	included[sb.ContentHash] = sb
	lp := local.kp.PeerID()

	if !IsConstituentWithdrawal(root, x.id.ContentHash, included) || VerifyWithdrawal(root, x.id.ContentHash, included, lp) != nil {
		t.Error("a constituent that signed must be able to withdraw its own signature")
	}
	if VerifyWithdrawal(root, y.id.ContentHash, included, lp) == nil {
		t.Error("a constituent that never signed has no signature to withdraw")
	}
	if IsConstituentWithdrawal(root, local.id.ContentHash, included) {
		t.Error("the audience's own revoke of the root is case (a), never a withdrawal")
	}
	if AuthorGrantedAtOrAbove(below, x.id.ContentHash, included) || IsConstituentWithdrawal(below, x.id.ContentHash, included) {
		t.Error("a constituent is a granter of nothing below the root: one of N must not veto a K-of-N grant")
	}
	if !granterMayRevoke(below.ContentHash, holder.id.ContentHash, included, lp) {
		t.Error("the root's grantee granted the link below it and may revoke it")
	}
}
