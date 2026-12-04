package store

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	ecerrors "go.entitychurch.org/entity-core-go/core/errors"
	"go.entitychurch.org/entity-core-go/core/hash"
)

// Core -K K8 at the SQLite backend: every failure the location index reports
// is a §3.3 storage error — ErrStorageFull (507) when SQLite reports
// SQLITE_FULL, ErrStorage (500) otherwise — and never an answer of absence.

// TestSqliteSetOnAFullDatabaseIsStorageFull drives a real SQLITE_FULL: the
// database is capped at its current page count, so the next bind that needs a
// page fails.
func TestSqliteSetOnAFullDatabaseIsStorageFull(t *testing.T) {
	db, err := NewSqliteStoreInMemory()
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var pages int
	if err := db.DB().QueryRow(`PRAGMA page_count`).Scan(&pages); err != nil {
		t.Fatal(err)
	}
	if _, err := db.DB().Exec(fmt.Sprintf(`PRAGMA max_page_count = %d`, pages)); err != nil {
		t.Fatal(err)
	}
	li := db.LocationIndex()
	long := strings.Repeat("x", 2048)
	var setErr error
	for i := 0; i < 1000 && setErr == nil; i++ {
		setErr = li.Set(fmt.Sprintf("/p/%d/%s", i, long), hash.Hash{Algorithm: hash.AlgorithmSHA256})
	}
	if setErr == nil {
		t.Fatal("the capped database never filled")
	}
	if !errors.Is(setErr, ecerrors.ErrStorageFull) {
		t.Fatalf("Set on a full database: %v, want ErrStorageFull (507 storage_full)", setErr)
	}
}

func TestSqliteRemoveOnAClosedStoreIsAStorageErrorNotAbsence(t *testing.T) {
	db, err := NewSqliteStoreInMemory()
	if err != nil {
		t.Fatal(err)
	}
	li := db.LocationIndex()
	if err := li.Set("/p/x", hash.Hash{Algorithm: hash.AlgorithmSHA256}); err != nil {
		t.Fatal(err)
	}
	_ = db.Close()
	_, ok, err := li.Remove("/p/x")
	if !errors.Is(err, ecerrors.ErrStorage) {
		t.Fatalf("Remove on a closed store: ok=%v err=%v, want an ErrStorage", ok, err)
	}
}

// TestSqliteHeldOnAClosedStoreIsAStorageErrorNotNotHeld: BindsHash, Retains
// and RetainsUnder answered a failed query as "no", so Held said "not held"
// for what the store could not look up (workbench-go K-4).
func TestSqliteHeldOnAClosedStoreIsAStorageErrorNotNotHeld(t *testing.T) {
	db, err := NewSqliteStoreInMemory()
	if err != nil {
		t.Fatal(err)
	}
	cs, li := db.ContentStore(), db.LocationIndex()
	h := hash.Hash{Algorithm: hash.AlgorithmSHA256}
	if err := li.Set("/p/x", h); err != nil {
		t.Fatal(err)
	}
	if err := cs.Retain(h, "effect"); err != nil {
		t.Fatal(err)
	}
	_ = db.Close()
	for name, err := range map[string]error{
		"Held":         second(Held(cs, li, h)),
		"BindsHash":    second(BindsHash(li, h)),
		"Retained":     second(Retained(cs, h)),
		"RetainsUnder": second(RetainsUnder(cs, "eff")),
	} {
		if !errors.Is(err, ecerrors.ErrStorage) {
			t.Errorf("%s on a closed store: %v, want an ErrStorage", name, err)
		}
	}
}

func second(_ bool, err error) error { return err }

// TestSqliteCASWhoseReReadFailsIsAStorageErrorNotNotFound: a CAS that
// mismatches re-reads the binding to report what is there. A failed re-read
// (here: the stored hash does not decode) used to become CasError{NotFound}
// — answered as 409 / absence.
func TestSqliteCASWhoseReReadFailsIsAStorageErrorNotNotFound(t *testing.T) {
	db, err := NewSqliteStoreInMemory()
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.DB().Exec(`INSERT INTO locations (path, hash) VALUES (?, ?)`, "/p/x", []byte{0xff, 0x01}); err != nil {
		t.Fatal(err)
	}
	li := db.LocationIndex()
	expected := hash.Hash{Algorithm: hash.AlgorithmSHA256}
	for name, err := range map[string]error{
		"CompareAndSwap":   li.CompareAndSwap("/p/x", expected, expected),
		"CompareAndRemove": li.CompareAndRemove("/p/x", expected),
	} {
		var ce *CasError
		if errors.As(err, &ce) {
			t.Errorf("%s: got CasError %+v, want a storage error — a failed read is not a mismatch or absence", name, ce)
		}
		if !errors.Is(err, ecerrors.ErrStorage) {
			t.Errorf("%s: got %v, want an ErrStorage", name, err)
		}
	}
}

func TestSqliteCASOnAClosedStoreIsAStorageError(t *testing.T) {
	db, err := NewSqliteStoreInMemory()
	if err != nil {
		t.Fatal(err)
	}
	li := db.LocationIndex()
	_ = db.Close()
	expected := hash.Hash{Algorithm: hash.AlgorithmSHA256}
	for name, err := range map[string]error{
		"CompareAndSwap":   li.CompareAndSwap("/p/x", expected, expected),
		"CompareAndRemove": li.CompareAndRemove("/p/x", expected),
	} {
		var ce *CasError
		if errors.As(err, &ce) || !errors.Is(err, ecerrors.ErrStorage) {
			t.Errorf("%s on a closed store: got %v, want an ErrStorage and no CasError", name, err)
		}
	}
}
