package capability

import (
	"errors"
	"testing"

	ecerrors "go.entitychurch.org/entity-core-go/core/errors"

	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// S-2 (arch ROUTING-2026-11-19-f §3; core -K DRAFT 3 §3.3 the 500 row,
// Amendment 1 item 3): "a store failure on this read is 500 storage_error,
// never an absent record." markerExists reads through
// SqliteLocationIndex.Get → getOn, which answers every failure — a SQL error
// or a stored hash that does not decode — as (zero, false): not bound. So a
// chain whose marker the store could not read is judged NOT revoked.
//
// IsRevoked returns a bool, so the floor asserted here is fail-closed: a
// chain whose marker read failed must not be reported live. The wire answer
// the proposal names, 500 storage_error, is asserted at the dispatcher in
// core/protocol hole_s2_test.go.

func holeS2Chain(t *testing.T) (c, b entity.Entity, rctx RevocationContext, db *store.SqliteStore) {
	t.Helper()
	cs := store.NewMemoryContentStore()
	db, err := store.NewSqliteStoreInMemory()
	if err != nil {
		t.Fatal(err)
	}
	mk := func(parent *hash.Hash, createdAt uint64) entity.Entity {
		e, err := types.CapabilityTokenData{
			Grantee:   hash.Hash{Algorithm: 0, Digest: [64]byte{byte(createdAt)}},
			Parent:    parent,
			CreatedAt: createdAt,
		}.ToEntity()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := cs.Put(e); err != nil {
			t.Fatal(err)
		}
		return e
	}
	a := mk(nil, 1)
	b = mk(&a.ContentHash, 2)
	c = mk(&b.ContentHash, 3)
	li := db.LocationIndex()
	if err := li.Set(RevocationPathFor(b.ContentHash), hash.Hash{Digest: [64]byte{0xEE}}); err != nil {
		t.Fatal(err)
	}
	rctx = RevocationContext{ContentStore: cs, LocationIndex: li}
	if !IsRevoked(c, rctx) {
		t.Fatal("control: B is marked, so C must read revoked before any fault")
	}
	return c, b, rctx, db
}

// TestHoleS2_AFailedMarkerReadIsNeverNotRevoked_SQLError: the store's
// database is gone, so every read is a real SQL error. The marker on B was
// written; the read that would find it fails.
func TestHoleS2_AFailedMarkerReadIsNeverNotRevoked_SQLError(t *testing.T) {
	c, _, rctx, db := holeS2Chain(t)
	_ = db.Close()
	if !IsRevoked(c, rctx) {
		t.Fatal("IsRevoked(C) = false over a marker read that failed with a SQL error: " +
			"a failed read is storage_error, never \"not revoked\" (-K §3.3, Amendment 1 item 3)")
	}
}

// TestHoleS2_AFailedMarkerReadIsNeverNotRevoked_Undecodable: the marker row
// is present, but its stored hash does not decode. getOn answers that read
// as "not bound" too — a marker that is THERE reads as absent.
func TestHoleS2_AFailedMarkerReadIsNeverNotRevoked_Undecodable(t *testing.T) {
	c, b, rctx, db := holeS2Chain(t)
	defer db.Close()
	if _, err := db.DB().Exec(`UPDATE locations SET hash = ? WHERE path = ?`,
		[]byte{0xff, 0x01}, RevocationPathFor(b.ContentHash)); err != nil {
		t.Fatal(err)
	}
	if !IsRevoked(c, rctx) {
		t.Fatal("IsRevoked(C) = false over a marker row that is present but unreadable: " +
			"a failed read is storage_error, never \"not revoked\" (-K §3.3, Amendment 1 item 3)")
	}
}

// TestS2_RevocationReportsAFailedMarkerReadAsAStorageError: the error form
// the dispatcher answers 500 storage_error from. A failed read is neither
// revoked nor live: it is (false, ErrStorage).
func TestS2_RevocationReportsAFailedMarkerReadAsAStorageError(t *testing.T) {
	c, _, rctx, db := holeS2Chain(t)
	_ = db.Close()
	revoked, err := Revocation(c, rctx)
	if !errors.Is(err, ecerrors.ErrStorage) {
		t.Fatalf("Revocation over a failed marker read = (%v, %v), want an ErrStorage error", revoked, err)
	}
}

// TestF6_RevocationReportsAFailedParentReadAsAStorageError: F-6, the content
// store's half. The markers read fine; the content store that holds C's
// parent cannot be read. That is a storage error, not "parent does not
// resolve" (which would be 403 capability_revoked for a store fault).
func TestF6_RevocationReportsAFailedParentReadAsAStorageError(t *testing.T) {
	c, _, rctx, _ := holeS2Chain(t)
	content, err := store.NewSqliteStoreInMemory()
	if err != nil {
		t.Fatal(err)
	}
	rctx.ContentStore = content.ContentStore()
	rctx.LocationIndex = store.NewMemoryLocationIndex()
	_ = content.Close()
	revoked, err := Revocation(c, rctx)
	if !errors.Is(err, ecerrors.ErrStorage) {
		t.Fatalf("Revocation with an unreadable content store = (%v, %v), want an ErrStorage error", revoked, err)
	}
}
