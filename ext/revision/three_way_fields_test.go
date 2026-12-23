package revision

// REV-THREE-WAY-FIELDS' removal, null and type arms, and the dry run
// (PROPOSAL-FOLLOWING-IS-FETCH-GOING-IN-IS-MERGE-AND-TWO-PEERS-MERGING-ONE-PAIR-
// OF-HEADS-MAKE-ONE-VERSION DRAFT 2 §11.1, R-7 [MUST]): a key compares as
// (present, value), so a removal is absent and never null; the field merge
// runs only within one type, only over map data; a dry run stores nothing.

import (
	"context"
	"testing"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"

	"github.com/fxamacker/cbor/v2"
)

func threeWay(cs store.ContentStore, base, local, remote hash.Hash) mergeStrategyResult {
	return applyMergeStrategy(context.Background(), nil, cs, strategyChoice{strategy: strategyThreeWay}, "test/path", base, local, remote)
}

// Removal arm: local removes a, remote edits b. Resolved, and the merged
// entity has no a: not a: null. Before R-7 go wrote a: null here.
func TestThreeWayFields_ARemovedKeyIsAbsent(t *testing.T) {
	cs := store.NewMemoryContentStore()
	base := storeTestEntity(t, cs, "test/doc", map[string]interface{}{"a": "x", "b": "base"})
	local := storeTestEntity(t, cs, "test/doc", map[string]interface{}{"b": "base"})
	remote := storeTestEntity(t, cs, "test/doc", map[string]interface{}{"a": "x", "b": "remote"})

	got := threeWay(cs, base, local, remote)
	if !got.resolved {
		t.Fatal("a removal on one side and an edit of another field on the other should resolve")
	}
	want := storeTestEntity(t, store.NewMemoryContentStore(), "test/doc", map[string]interface{}{"b": "remote"})
	if got.hash != want {
		ent, _ := cs.Get(got.hash)
		var m map[string]interface{}
		_ = ecf.Decode(ent.Data, &m)
		t.Fatalf("merged %v, want {b: remote} with no a", m)
	}
	// Both orders give the one hash.
	if back := threeWay(cs, base, remote, local); !back.resolved || back.hash != want {
		t.Fatal("the mirrored order merged to a different entity")
	}
}

// Null arm: local binds a to null, remote removes a. Two different states of
// one key, both changed: a conflict. Before R-7 both read as nil and merged.
func TestThreeWayFields_NullAndRemovedAreTwoStates(t *testing.T) {
	cs := store.NewMemoryContentStore()
	base := storeTestEntity(t, cs, "test/doc", map[string]interface{}{"a": "x"})
	local := storeTestEntity(t, cs, "test/doc", map[string]interface{}{"a": nil})
	remote := storeTestEntity(t, cs, "test/doc", map[string]interface{}{})

	if got := threeWay(cs, base, local, remote); got.resolved {
		t.Fatal("null on one side and a removal on the other must be a conflict")
	}
	// Control: both remove a → resolved, and a is absent.
	remote2 := storeTestEntity(t, cs, "test/doc", map[string]interface{}{})
	got := threeWay(cs, base, remote2, remote)
	if !got.resolved {
		t.Fatal("both sides removing a should resolve")
	}
	if got.hash != remote {
		t.Fatal("both sides removing a should merge to the empty map")
	}
}

// Type arm: both change the entity and one also changes its type. A conflict.
func TestThreeWayFields_ATypeChangeIsAConflict(t *testing.T) {
	cs := store.NewMemoryContentStore()
	base := storeTestEntity(t, cs, "test/doc", map[string]interface{}{"a": "x", "b": "base"})
	local := storeTestEntity(t, cs, "test/other", map[string]interface{}{"a": "y", "b": "base"})
	remote := storeTestEntity(t, cs, "test/doc", map[string]interface{}{"a": "x", "b": "remote"})

	if got := threeWay(cs, base, local, remote); got.resolved {
		t.Fatal("a type change on one side must be a conflict, never a field merge")
	}
}

// Data that is not a map on any of the three gets no field merge. A CBOR null
// decodes into a nil map without error, so it is the case to drive.
func TestThreeWayFields_NonMapDataIsNotMerged(t *testing.T) {
	cs := store.NewMemoryContentStore()
	put := func(raw []byte) hash.Hash {
		e, err := entity.NewEntity("test/doc", cbor.RawMessage(raw))
		if err != nil {
			t.Fatal(err)
		}
		h, err := cs.Put(e)
		if err != nil {
			t.Fatal(err)
		}
		return h
	}
	null := put([]byte{0xf6})
	local := storeTestEntity(t, cs, "test/doc", map[string]interface{}{"a": "x"})
	remote := storeTestEntity(t, cs, "test/doc", map[string]interface{}{"b": "y"})
	if got := threeWay(cs, null, local, remote); got.resolved {
		t.Fatal("a null base is not a map: no field merge")
	}
	arr, _ := ecf.Encode([]string{"a"})
	if got := threeWay(cs, put(arr), local, remote); got.resolved {
		t.Fatal("an array base is not a map: no field merge")
	}
}

// §11.1 item 4: a dry run stores no merged entity. Control: the same merge
// applied stores it.
func TestThreeWayFields_ADryRunStoresNothing(t *testing.T) {
	want, err := entity.NewEntity("test/document", mustEncode(t, map[string]string{"a": "A", "b": "B"}))
	if err != nil {
		t.Fatal(err)
	}
	for _, dry := range []bool{true, false} {
		hctx := newTestContext()
		h := NewHandler()
		ph := testPH(hctx, "test/")
		storeEntity(t, hctx, "test/doc", "test/document", map[string]string{"a": "base", "b": "base"})
		v0 := commitPrefix(t, h, hctx, "test/")
		storeEntity(t, hctx, "test/doc", "test/document", map[string]string{"a": "A", "b": "base"})
		vA := commitPrefix(t, h, hctx, "test/")
		if err := hctx.LocationIndex.Set(headPath(ph), v0); err != nil {
			t.Fatal(err)
		}
		storeEntity(t, hctx, "test/doc", "test/document", map[string]string{"a": "base", "b": "B"})
		commitPrefix(t, h, hctx, "test/") // head: B's edit
		keepOnBranch(t, hctx, "test/", "other", vA)

		d := dry
		resp := doRev(t, h, hctx, "merge", types.RevisionMergeParamsData{Prefix: "test/", RemoteVersion: vA, Strategy: "three-way", DryRun: &d})
		if resp.Status != 200 {
			t.Fatalf("dry=%v: merge answered %d", dry, resp.Status)
		}
		if held := hctx.Store.Has(want.ContentHash); held == dry {
			t.Fatalf("dry=%v: merged entity held=%v", dry, held)
		}
	}
}

func mustEncode(t *testing.T, v interface{}) cbor.RawMessage {
	t.Helper()
	b, err := ecf.Encode(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
