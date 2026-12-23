package handler

import (
	"path/filepath"
	"testing"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// TestWrittenRecord_TheMarkEndsWithTheRecord: a handler's own write marks the
// record it binds (BeginWrittenRecord, Bound), and its next write ends the
// previous mark. Any other committed write ends every mark but the one naming
// the record the path now binds (RetentionEndObserver): a foreign put, a
// removal, or the same bytes put back after either. So a record arms only
// while it is the one the handler wrote last (binding-admission §24.1). On a
// memory store and on sqlite, with the peer's commit observer wired.
//
// Mutation: drop the written-prefix release from RetentionEndObserver → the
// foreign-put arm is red.
func TestWrittenRecord_TheMarkEndsWithTheRecord(t *testing.T) {
	local, _ := crypto.Generate()
	stores := map[string]func(t *testing.T) (store.ContentStore, store.LocationIndex){
		"memory": func(t *testing.T) (store.ContentStore, store.LocationIndex) {
			return store.NewMemoryContentStore(), store.NewMemoryLocationIndex()
		},
		"sqlite": func(t *testing.T) (store.ContentStore, store.LocationIndex) {
			s, err := store.NewSqliteStore(filepath.Join(t.TempDir(), "w.db"))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = s.Close() })
			return s.ContentStore(), s.LocationIndex()
		},
	}
	const path = "system/inbox/c"
	for name, open := range stores {
		t.Run(name, func(t *testing.T) {
			cs, raw := open(t)
			notifying := store.NewNotifyingLocationIndex(raw, make(chan store.TreeChangeEvent, 256), nil)
			notifying.SetEmitSuppressed(true)
			notifying.AddCommitObserver(RetentionEndObserver(cs))
			tree := store.NewNamespacedIndex(notifying, string(local.PeerID()))
			hctx := &HandlerContext{Store: cs, LocationIndex: tree, LocalPeerID: local.PeerID()}
			abs := "/" + string(local.PeerID()) + "/" + path

			record := func(n uint64) entity.Entity {
				ent, err := types.ContinuationData{Target: "/x/app/y", Operation: "z", RemainingExecutions: &n}.ToEntity()
				if err != nil {
					t.Fatal(err)
				}
				if _, err := cs.Put(ent); err != nil {
					t.Fatal(err)
				}
				return ent
			}
			own := func(ent entity.Entity) {
				t.Helper()
				m, err := hctx.BeginWrittenRecord(path, ent.ContentHash)
				if err != nil {
					t.Fatal(err)
				}
				defer m.Abandon()
				if err := tree.Set(path, ent.ContentHash); err != nil {
					t.Fatal(err)
				}
				if err := m.Bound(); err != nil {
					t.Fatal(err)
				}
			}
			written := func(ent entity.Entity) bool {
				t.Helper()
				ok, err := RecordWritten(cs, abs, ent.ContentHash)
				if err != nil {
					t.Fatal(err)
				}
				return ok
			}

			r2, r1, foreign := record(2), record(1), record(7)
			own(r2)
			if !written(r2) {
				t.Fatal("control: the record the handler wrote carries no mark")
			}
			own(r1) // the handler's own rebind
			if written(r2) || !written(r1) {
				t.Fatalf("after the handler's rebind: r2 marked %v (want false), r1 marked %v (want true)", written(r2), written(r1))
			}
			if err := tree.Set(path, foreign.ContentHash); err != nil { // a foreign put
				t.Fatal(err)
			}
			if written(r1) || written(foreign) {
				t.Fatalf("after a foreign put: r1 marked %v, the foreign record %v; want neither", written(r1), written(foreign))
			}
			if err := tree.Set(path, r1.ContentHash); err != nil { // the same bytes, put back
				t.Fatal(err)
			}
			if written(r1) {
				t.Fatal("the handler's record, put back after a foreign put replaced it, carries its mark again")
			}
			own(r1)
			if _, _, err := tree.Remove(path); err != nil { // a removal
				t.Fatal(err)
			}
			if written(r1) {
				t.Fatal("a removed record keeps its mark")
			}
		})
	}
}
