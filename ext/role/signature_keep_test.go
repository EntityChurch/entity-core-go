package role

import (
	"strings"
	"testing"

	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
)

// ROLE Am. 1 §8.3 (arch -10-t, G-10j-5): the signature ROLE keeps over a
// role-derived token is the peer's own keep, and ROLE never unbinds it — a
// kept signature is never removed by its keeper (core §6.2). Every road that
// stops holding a token (exclusion's sweep, unassign, re-derive's T_old, the
// §6.6(a) rollback) revokes the token by marker and unbinds its path, and
// leaves the signature bound at its invariant pointer, collectable once the
// token is not held. ROLE's grant names nothing under system/signature/.
// Mutation: restore any of the four invariant-pointer unbinds → red.
func TestRoleNeverUnbindsTheSignatureItKept(t *testing.T) {
	bindSig := func(t *testing.T, hctx *handler.HandlerContext, tok entity.Entity) string {
		t.Helper()
		sig, err := types.SignatureData{Target: tok.ContentHash, Signer: hctx.LocalIdentityHash, Signature: []byte{1}}.ToEntity()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := hctx.Store.Put(sig); err != nil {
			t.Fatal(err)
		}
		p := types.InvariantSignaturePath(hctx.LocalPeerID.String(), tok.ContentHash)
		if _, err := hctx.TreeSet(p, sig.ContentHash, "test-bind"); err != nil {
			t.Fatal(err)
		}
		return p
	}
	stillBound := func(t *testing.T, hctx *handler.HandlerContext, tok entity.Entity, sigPath string) {
		t.Helper()
		if _, ok := hctx.LocationIndex.Get(RoleDerivedTokenPath("ctx1", makeFakeHash(0x77), tok.ContentHash)); ok {
			t.Error("fixture: the token's path is still bound, so the road under test did not run")
		}
		if _, ok := hctx.LocationIndex.Get(sigPath); !ok {
			t.Error("ROLE unbound the signature it kept over the token (§8.3: ROLE writes nothing under system/signature/)")
		}
	}
	link := func(t *testing.T, hctx *handler.HandlerContext, c string, peer hash.Hash, tok entity.Entity) {
		t.Helper()
		l, err := types.RoleDerivedTokenLinkData{TokenHash: tok.ContentHash, IssuedAt: 100}.ToEntity()
		if err != nil {
			t.Fatal(err)
		}
		hctx.Store.Put(l)
		if _, err := hctx.TreeSet(DerivedTokenLinkPath(c, peer, "editor"), l.ContentHash, "test-bind"); err != nil {
			t.Fatal(err)
		}
	}

	t.Run("exclusion's sweep", func(t *testing.T) {
		hctx, peer, c := roleMarkerFixture(t)
		tok := bindRoleDerivedToken(t, hctx, c, peer, 100)
		p := bindSig(t, hctx, tok)
		if _, err := sweepRoleDerivedTokens(hctx, c, peer); err != nil {
			t.Fatal(err)
		}
		assertRevokedByMarker(t, hctx, tok)
		stillBound(t, hctx, tok, p)
	})
	t.Run("unassign", func(t *testing.T) {
		hctx, peer, c := roleMarkerFixture(t)
		tok := bindRoleDerivedToken(t, hctx, c, peer, 100)
		p := bindSig(t, hctx, tok)
		link(t, hctx, c, peer, tok)
		if _, err := sweepRoleDerivedTokensForRole(hctx, c, peer, "editor"); err != nil {
			t.Fatal(err)
		}
		assertRevokedByMarker(t, hctx, tok)
		stillBound(t, hctx, tok, p)
	})
	t.Run("re-derive's T_old", func(t *testing.T) {
		hctx, peer, c := roleMarkerFixture(t)
		old := bindRoleDerivedToken(t, hctx, c, peer, 100)
		fresh := bindRoleDerivedToken(t, hctx, c, peer, 200)
		p := bindSig(t, hctx, old)
		if got := revokeReDerivedOld(hctx, c, peer, old.ContentHash, fresh.ContentHash); len(got) != 1 {
			t.Fatalf("revoked %v, want T_old", got)
		}
		stillBound(t, hctx, old, p)
	})
	t.Run("§6.6(a) rollback", func(t *testing.T) {
		hctx, peer, c := roleMarkerFixture(t)
		tok := bindRoleDerivedToken(t, hctx, c, peer, 100)
		p := bindSig(t, hctx, tok)
		rollBackIssuedCap(hctx, issuedCap{CapHash: tok.ContentHash, CapPath: RoleDerivedTokenPath(c, peer, tok.ContentHash)}, "test-rollback")
		stillBound(t, hctx, tok, p)
	})
	t.Run("ROLE's grant", func(t *testing.T) {
		for _, g := range OwnCodeScope() {
			for _, r := range g.Resources.Include {
				if strings.HasPrefix(strings.TrimPrefix(r, "/"), "system/signature") {
					t.Errorf("ROLE's grant names %q: the signature it keeps is the peer's own keep, and needs no entry (§8.3)", r)
				}
			}
		}
	})
}
