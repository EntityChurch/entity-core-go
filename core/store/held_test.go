package store

import (
	"path/filepath"
	"testing"

	"github.com/fxamacker/cbor/v2"

	"go.entitychurch.org/entity-core-go/core/entity"
)

// TestHeldIsABindingOrADeclaredRetention pins store.Held (core §6.2 keep,
// post-0.8.3.30 C DRAFT 6): content in the store is not held; a binding at any
// path is, until the last binding goes; a declared retention is, and on the
// SQLite store it survives a reopen.
func TestHeldIsABindingOrADeclaredRetention(t *testing.T) {
	e, _ := entity.NewEntity("app/doc", cbor.RawMessage{0xa0})
	check := func(t *testing.T, cs ContentStore, li LocationIndex) {
		if _, err := cs.Put(e); err != nil {
			t.Fatal(err)
		}
		if noStoreErr(Held(cs, li, e.ContentHash)) {
			t.Fatal("content-store presence alone is held")
		}
		for _, p := range []string{"app/a", "app/b"} {
			if err := li.Set(p, e.ContentHash); err != nil {
				t.Fatalf("bind %s: %v", p, err)
			}
		}
		if _, ok, _ := li.Remove("app/a"); !ok {
			t.Fatal("remove app/a: not bound")
		}
		if !noStoreErr(Held(cs, li, e.ContentHash)) {
			t.Fatal("bound at a second path: not held")
		}
		if _, ok, _ := li.Remove("app/b"); !ok {
			t.Fatal("remove app/b: not bound")
		}
		if noStoreErr(Held(cs, li, e.ContentHash)) {
			t.Fatal("every binding deleted: still held")
		}
		if err := Retain(cs, e.ContentHash, "compute /a"); err != nil {
			t.Fatal(err)
		}
		if !noStoreErr(Held(cs, li, e.ContentHash)) {
			t.Fatal("a declared retention: not held")
		}
		// A second effect retains the same hash; releasing the first leaves it
		// held, and releasing the second ends it (companion DRAFT 8 item 20).
		if err := Retain(cs, e.ContentHash, "subscription /b"); err != nil {
			t.Fatal(err)
		}
		if err := Release(cs, "compute /a"); err != nil {
			t.Fatal(err)
		}
		if !noStoreErr(Held(cs, li, e.ContentHash)) {
			t.Fatal("one of two effects released: no longer held")
		}
		if err := Release(cs, "subscription /b"); err != nil {
			t.Fatal(err)
		}
		if noStoreErr(Held(cs, li, e.ContentHash)) {
			t.Fatal("every effect released: still held")
		}
		if err := Release(cs, "never retained"); err != nil {
			t.Fatalf("releasing an effect that retains nothing: %v", err)
		}
		if err := Retain(cs, e.ContentHash, "compute /a"); err != nil {
			t.Fatal(err)
		}
	}
	t.Run("memory", func(t *testing.T) {
		check(t, NewMemoryContentStore(), NewMemoryLocationIndex())
	})
	t.Run("namespaced and notifying wrappers forward", func(t *testing.T) {
		li := NewNamespacedIndex(NewNotifyingLocationIndex(NewMemoryLocationIndex(), make(chan TreeChangeEvent, 16), nil), testLocalNS)
		check(t, NewNotifyingContentStore(NewMemoryContentStore()), li)
	})
	t.Run("sqlite, across a reopen", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "held.db")
		s, err := NewSqliteStore(path)
		if err != nil {
			t.Fatal(err)
		}
		check(t, s.ContentStore(), s.LocationIndex())
		_ = s.Close()
		s, err = NewSqliteStore(path)
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		if !noStoreErr(Held(s.ContentStore(), s.LocationIndex(), e.ContentHash)) {
			t.Fatal("a retention did not survive a reopen")
		}
	})
	t.Run("a store that cannot record one refuses", func(t *testing.T) {
		if err := Retain(struct{ ContentStore }{NewMemoryContentStore()}, e.ContentHash, "x"); err != ErrNoRetention {
			t.Fatalf("Retain on a store with no Retainer = %v, want ErrNoRetention", err)
		}
	})
}

// TestReleaseExceptEndsOnePathsOtherGenerations pins Retainer.ReleaseExcept
// and RetainsUnder (companion DRAFT 9 item 6): the generations of the
// authority bound at one path end together but for the exception, and a path
// that is a string prefix of another (/p/a, /p/ab) is not the other.
func TestReleaseExceptEndsOnePathsOtherGenerations(t *testing.T) {
	x, _ := entity.NewEntity("app/doc", cbor.RawMessage{0x01})
	y, _ := entity.NewEntity("app/doc", cbor.RawMessage{0x02})
	check := func(t *testing.T, cs ContentStore) {
		for _, r := range []struct {
			h      entity.Entity
			effect string
		}{{x, BoundEffect("/p/a", "old")}, {y, BoundEffect("/p/a", "new")}, {x, BoundEffect("/p/ab", "old")}} {
			if err := Retain(cs, r.h.ContentHash, r.effect); err != nil {
				t.Fatal(err)
			}
		}
		if !noStoreErr(RetainsUnder(cs, BoundPrefix("/p/a"))) || noStoreErr(RetainsUnder(cs, BoundPrefix("/p/b"))) {
			t.Fatal("RetainsUnder")
		}
		if err := ReleaseExcept(cs, BoundPrefix("/p/a"), BoundEffect("/p/a", "new")); err != nil {
			t.Fatal(err)
		}
		if !noStoreErr(Retained(cs, y.ContentHash)) {
			t.Fatal("the excepted generation was released")
		}
		if !noStoreErr(Retained(cs, x.ContentHash)) {
			t.Fatal("/p/ab's generation was released with /p/a's")
		}
		if err := ReleaseExcept(cs, BoundPrefix("/p/ab"), ""); err != nil {
			t.Fatal(err)
		}
		if noStoreErr(Retained(cs, x.ContentHash)) {
			t.Fatal("/p/a's old generation was not released")
		}
		if err := ReleaseExcept(cs, BoundPrefix("/p/a"), ""); err != nil {
			t.Fatal(err)
		}
		if noStoreErr(Retained(cs, y.ContentHash)) || noStoreErr(RetainsUnder(cs, BoundPrefix("/p/a"))) {
			t.Fatal("no exception: every generation ends")
		}
	}
	t.Run("memory", func(t *testing.T) { check(t, NewMemoryContentStore()) })
	t.Run("notifying", func(t *testing.T) { check(t, NewNotifyingContentStore(NewMemoryContentStore())) })
	t.Run("sqlite", func(t *testing.T) {
		s, err := NewSqliteStore(filepath.Join(t.TempDir(), "gen.db"))
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		check(t, s.ContentStore())
	})
}

// noStoreErr unwraps a (bool, error) store answer in a test; a store error
// fails loudly (these tests run on stores that do not fail).
func noStoreErr(b bool, err error) bool {
	if err != nil {
		panic(err)
	}
	return b
}
