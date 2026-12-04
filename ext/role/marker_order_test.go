package role

import (
	"context"
	"errors"
	"testing"

	corecap "go.entitychurch.org/entity-core-go/core/capability"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	ecerrors "go.entitychurch.org/entity-core-go/core/errors"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// ROLE 2.10 (§4.4, §6.1, §6.4.1, §6.5 IA8; arch -25-a §1 item 1): unassign
// and exclude write every revocation marker BEFORE any index of a token is
// removed and before the assignment entity is removed. A marker that does
// not land is 500 storage_error and nothing else is removed. In the other
// order a failed marker leaves a live token behind an assignment, or an
// index, that no longer exists.

// markerFails is a location index whose bind of one revocation marker
// fails, as a store failure would.
type markerFails struct {
	store.LocationIndex
	path string
}

func (m markerFails) Set(path string, h hash.Hash) error {
	if path == m.path {
		return ecerrors.ErrStorage
	}
	return m.LocationIndex.Set(path, h)
}

func bindAssignment(t *testing.T, hctx *handler.HandlerContext, c string, peer hash.Hash, roleName string) string {
	t.Helper()
	raw, _ := ecf.Encode(map[string]string{"role": roleName})
	e, _ := entity.NewEntity("system/role/assignment", raw)
	if _, err := hctx.Store.Put(e); err != nil {
		t.Fatal(err)
	}
	p := AssignmentPath(c, peer, roleName)
	if _, err := hctx.TreeSet(p, e.ContentHash, "test-bind"); err != nil {
		t.Fatal(err)
	}
	return p
}

func bindLink(t *testing.T, hctx *handler.HandlerContext, c string, peer hash.Hash, roleName string, tok entity.Entity) string {
	t.Helper()
	link, err := types.RoleDerivedTokenLinkData{TokenHash: tok.ContentHash, IssuedAt: 100}.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := hctx.Store.Put(link); err != nil {
		t.Fatal(err)
	}
	p := DerivedTokenLinkPath(c, peer, roleName)
	if _, err := hctx.TreeSet(p, link.ContentHash, "test-bind"); err != nil {
		t.Fatal(err)
	}
	return p
}

// allRolesPath is an unassign target that omits the role: every role the
// peer holds in the context (§4.4).
func allRolesPath(c string, peer hash.Hash) string {
	return roleRoot + "/" + c + "/" + assignmentSeg + "/" + HashHex(peer)
}

func mustBeBound(t *testing.T, li store.LocationIndex, what, path string) {
	t.Helper()
	if _, ok := li.Get(path); !ok {
		t.Errorf("%s was removed although a marker did not land (ROLE 2.10: every marker first)", what)
	}
}

func wantStorageError(t *testing.T, op string, err error) {
	t.Helper()
	if !errors.Is(err, ecerrors.ErrStorage) {
		t.Fatalf("%s with a marker that did not land = %v; want an ErrStorage error (500 storage_error)", op, err)
	}
}

func TestRole210_UnassignOneRole_AFailedMarkerRemovesNothing(t *testing.T) {
	hctx, peer, c := roleMarkerFixture(t)
	tok := bindRoleDerivedToken(t, hctx, c, peer, 100)
	asn := bindAssignment(t, hctx, c, peer, "editor")
	link := bindLink(t, hctx, c, peer, "editor", tok)
	inner := hctx.LocationIndex
	hctx.LocationIndex = markerFails{inner, corecap.RevocationPathFor(tok.ContentHash)}
	hctx.Resource = &types.ResourceTarget{Targets: []string{asn}}

	_, err := (&Handler{}).handleUnassign(context.Background(), &handler.Request{Operation: "unassign", Context: hctx})
	wantStorageError(t, "unassign", err)
	mustBeBound(t, inner, "the assignment", asn)
	mustBeBound(t, inner, "the linkage entity", link)
	mustBeBound(t, inner, "the token's binding", RoleDerivedTokenPath(c, peer, tok.ContentHash))
}

func TestRole210_UnassignAllRoles_AFailedMarkerRemovesNothing(t *testing.T) {
	// Whichever token the sweep reaches second, one marker fails: fail each
	// in turn, on a fresh peer, so listing order cannot hide the defect.
	for failing := 0; failing < 2; failing++ {
		hctx, peer, c := roleMarkerFixture(t)
		toks := []entity.Entity{bindRoleDerivedToken(t, hctx, c, peer, 100), bindRoleDerivedToken(t, hctx, c, peer, 200)}
		asn1 := bindAssignment(t, hctx, c, peer, "editor")
		asn2 := bindAssignment(t, hctx, c, peer, "viewer")
		inner := hctx.LocationIndex
		hctx.LocationIndex = markerFails{inner, corecap.RevocationPathFor(toks[failing].ContentHash)}
		hctx.Resource = &types.ResourceTarget{Targets: []string{allRolesPath(c, peer)}}
		_, err := (&Handler{}).handleUnassign(context.Background(), &handler.Request{Operation: "unassign", Context: hctx})
		wantStorageError(t, "unassign (all roles)", err)
		mustBeBound(t, inner, "assignment editor", asn1)
		mustBeBound(t, inner, "assignment viewer", asn2)
		mustBeBound(t, inner, "token 1's binding", RoleDerivedTokenPath(c, peer, toks[0].ContentHash))
		mustBeBound(t, inner, "token 2's binding", RoleDerivedTokenPath(c, peer, toks[1].ContentHash))
	}
}

func TestRole210_ExcludeSweep_AFailedMarkerRemovesNoIndex(t *testing.T) {
	for failing := 0; failing < 2; failing++ {
		hctx, peer, c := roleMarkerFixture(t)
		toks := []entity.Entity{bindRoleDerivedToken(t, hctx, c, peer, 100), bindRoleDerivedToken(t, hctx, c, peer, 200)}
		inner := hctx.LocationIndex
		hctx.LocationIndex = markerFails{inner, corecap.RevocationPathFor(toks[failing].ContentHash)}
		_, err := sweepRoleDerivedTokens(hctx, c, peer)
		wantStorageError(t, "the exclude sweep", err)
		mustBeBound(t, inner, "token 1's binding", RoleDerivedTokenPath(c, peer, toks[0].ContentHash))
		mustBeBound(t, inner, "token 2's binding", RoleDerivedTokenPath(c, peer, toks[1].ContentHash))
	}
}

// The control: with every marker landing, unassign of all roles revokes
// both tokens by marker and removes the assignments and indices.
func TestRole210_UnassignAllRoles_Control(t *testing.T) {
	hctx, peer, c := roleMarkerFixture(t)
	tok1 := bindRoleDerivedToken(t, hctx, c, peer, 100)
	tok2 := bindRoleDerivedToken(t, hctx, c, peer, 200)
	asn := bindAssignment(t, hctx, c, peer, "editor")
	hctx.Resource = &types.ResourceTarget{Targets: []string{allRolesPath(c, peer)}}
	resp, err := (&Handler{}).handleUnassign(context.Background(), &handler.Request{Operation: "unassign", Context: hctx})
	if err != nil || resp.Status != 200 {
		t.Fatalf("unassign = %v, %v", resp, err)
	}
	assertRevokedByMarker(t, hctx, tok1)
	assertRevokedByMarker(t, hctx, tok2)
	if _, ok := hctx.LocationIndex.Get(asn); ok {
		t.Error("the assignment survived a successful unassign")
	}
}

// plainMarkerFails fails the marker bind with an error that is not already
// a storage error, as a real store's would be (disk full, SQLITE_BUSY).
type plainMarkerFails struct {
	store.LocationIndex
	path string
}

func (m plainMarkerFails) Set(path string, h hash.Hash) error {
	if path == m.path {
		return errors.New("disk full")
	}
	return m.LocationIndex.Set(path, h)
}

// A marker that does not land is 500 storage_error whatever the store
// reported: RevokeCapability classifies it, so the dispatcher answers
// storage_error and not internal_error.
func TestRole210_AMarkerThatDoesNotLandIsAStorageError(t *testing.T) {
	hctx, peer, c := roleMarkerFixture(t)
	tok := bindRoleDerivedToken(t, hctx, c, peer, 100)
	hctx.LocationIndex = plainMarkerFails{hctx.LocationIndex, corecap.RevocationPathFor(tok.ContentHash)}
	_, err := sweepRoleDerivedTokens(hctx, c, peer)
	wantStorageError(t, "the sweep", err)
}
