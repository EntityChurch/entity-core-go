package tree

// A-67 / core -L, TREE §4.2 diff (entity-system-architecture
// PROPOSAL-A-BINDING-ADMITS-ONLY-WHAT-ITS-CALLER-SUPPLIED-OR-COULD-ALREADY-READ
// DRAFT 3 §12.3 as replaced by Amendment 1 §13.1; entity-core-protocol
// PROPOSAL-POST-0.8.3.33-L-A-HASH-THE-CALLER-NAMES-IS-AUTHORITY-TO-NOTHING
// L1-L3, Amendment 3 item 5). Built 2026-11-20; the hole test left the `holes`
// tag when it went green. The rig is a67_rig_test.go's.

import (
	"bytes"
	"testing"

	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// TestHoleA67_TreeDiffUnreadableSnapshots — EXTENSION-TREE §4.2 diff (A-67 §3
// row "TREE §4.2 diff"; Amendment 1 item 4).
//
// The hole: diff has no path check at all. Any two snapshot hashes the peer
// holds expand to a full path→hash listing of what changed, so a caller with
// no read anywhere near private/ learns that private/note exists and H(X).
//
// What the fix must make true: each snapshot is admitted by supplied, or as
// the current snapshot of a prefix the caller may get under; otherwise 404
// snapshot_not_found, identical to a snapshot the peer does not hold.
func TestHoleA67_TreeDiffUnreadableSnapshots(t *testing.T) {
	r := newA67Rig(t)
	r.control(t)
	caller := r.capOn("get", "diff")

	emptyRoot, _ := BuildTrie(r.cs, nil)
	baseEnt, _ := types.SnapshotData{Root: emptyRoot}.ToEntity()
	base, _ := r.cs.Put(baseEnt)
	privRoot, _ := BuildTrie(r.cs, []Binding{{Path: "private/note", Hash: r.x.ContentHash}})
	targetEnt, _ := types.SnapshotData{Root: privRoot}.ToEntity()
	target, _ := r.cs.Put(targetEnt)
	absentEnt, _ := types.SnapshotData{Root: r.absent.ContentHash}.ToEntity()

	for _, prefix := range []string{"", "test/"} {
		diff := func(b, tg hash.Hash) *handler.Response {
			p, _ := types.DiffRequestData{Base: b, Target: tg, Prefix: prefix}.ToEntity()
			return r.do(t, "diff", p, caller, nil, nil)
		}
		held := diff(base, target)
		if held.Status == 200 && bytes.Contains(held.Result.Data, r.x.ContentHash.Bytes()) {
			t.Errorf("prefix %q: tree:diff of two held snapshots disclosed H(X) to a caller who cannot read private/note", prefix)
		}
		notHeld := diff(base, absentEnt.ContentHash)
		if a, b := shape(t, held, target), shape(t, notHeld, absentEnt.ContentHash); a != b {
			t.Errorf("prefix %q: held-but-unreadable target answers %q, not-held answers %q: they must be identical", prefix, a, b)
		}
	}
}

// snapshotAs takes tree:snapshot of prefix under capEntity and stores the
// snapshot entity, so "held" is true of it.
func (r *a67Rig) snapshotAs(t *testing.T, capEntity entity.Entity, prefix string) entity.Entity {
	t.Helper()
	p, _ := types.SnapshotRequestData{Prefix: prefix}.ToEntity()
	resp := r.do(t, "snapshot", p, capEntity, nil, nil)
	if resp.Status != 200 {
		t.Fatalf("snapshot %s: status %d", prefix, resp.Status)
	}
	if _, err := r.cs.Put(resp.Result); err != nil {
		t.Fatal(err)
	}
	return resp.Result
}

// TestA67_TreeDiffEarlierSnapshotByHashIsNotHeld — ext §13.3: TREE diff of an
// earlier snapshot by hash, with prefix → 404 snapshot_not_found, identical to
// an unheld one. The withdrawn arm (a version's snapshot reachable from a
// reference) is not what admits a current snapshot, so the earlier one is
// refused even though the caller read every binding it commits to.
func TestA67_TreeDiffEarlierSnapshotByHashIsNotHeld(t *testing.T) {
	r := newA67Rig(t)
	caller := r.capOn("get", "snapshot", "diff")
	r.li.Set("test/a", makeEntity(t, "test/doc", "a").ContentHash)
	earlier := r.snapshotAs(t, caller, "test/")
	r.li.Set("test/b", makeEntity(t, "test/doc", "b").ContentHash)
	current := r.snapshotAs(t, caller, "test/")
	if earlier.ContentHash == current.ContentHash {
		t.Fatal("rig: the two snapshots must differ")
	}
	absentEnt, _ := types.SnapshotData{Root: r.absent.ContentHash}.ToEntity()

	diff := func(b, tg hash.Hash, prefix string) *handler.Response {
		p, _ := types.DiffRequestData{Base: b, Target: tg, Prefix: prefix}.ToEntity()
		return r.do(t, "diff", p, caller, nil, nil)
	}

	// Control: the current snapshot is admitted through the anchor.
	if resp := diff(current.ContentHash, current.ContentHash, "test/"); resp.Status != 200 {
		t.Fatalf("control: diff(current, current) with prefix test/: status %d, want 200", resp.Status)
	}
	// And not without it: no prefix admits by supplied only.
	if resp := diff(current.ContentHash, current.ContentHash, ""); resp.Status != 404 {
		t.Errorf("diff(current, current) with no prefix: status %d, want 404 (supplied only)", resp.Status)
	}

	for _, prefix := range []string{"test/", ""} {
		old := diff(earlier.ContentHash, current.ContentHash, prefix)
		if old.Status != 404 {
			t.Errorf("prefix %q: diff of an earlier snapshot by hash: status %d, want 404", prefix, old.Status)
		}
		unheld := diff(absentEnt.ContentHash, current.ContentHash, prefix)
		if a, b := shape(t, old, earlier.ContentHash), shape(t, unheld, absentEnt.ContentHash); a != b {
			t.Errorf("prefix %q: earlier snapshot answers %q, unheld answers %q: they must be identical", prefix, a, b)
		}
	}
}

// TestA67_TreeDiffSuppliedTrie — a caller diffing a snapshot it took earlier
// carries the trie (§13.1). Carried in full it is admitted and diffed; carried
// as the snapshot entity alone, its nodes are neither supplied nor readable,
// so they answer as nodes not held.
func TestA67_TreeDiffSuppliedTrie(t *testing.T) {
	r := newA67Rig(t)
	caller := r.capOn("get", "snapshot", "diff")
	a := makeEntity(t, "test/doc", "a")
	b := makeEntity(t, "test/doc", "b")

	// The earlier trie, built where the caller built it (its own scratch), so
	// none of its nodes are on the peer unless carried.
	scratch := store.NewMemoryContentStore()
	earlierRoot, _ := BuildTrie(scratch, []Binding{{Path: "a", Hash: a.ContentHash}, {Path: "old", Hash: b.ContentHash}})
	earlier, _ := types.SnapshotData{Root: earlierRoot}.ToEntity()
	carried := map[hash.Hash]entity.Entity{earlier.ContentHash: earlier}
	CollectTrieEntitiesExcept(scratch, earlierRoot, nil, carried)

	r.li.Set("test/a", a.ContentHash)
	current := r.snapshotAs(t, caller, "test/")

	p, _ := types.DiffRequestData{Base: earlier.ContentHash, Target: current.ContentHash, Prefix: "test/"}.ToEntity()
	resp := r.do(t, "diff", p, caller, nil, carried)
	if resp.Status != 200 {
		t.Fatalf("diff(carried earlier, current): status %d, want 200", resp.Status)
	}
	d, err := types.DiffDataFromEntity(resp.Result)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := d.Removed["old"]; !ok || d.Unchanged != 1 {
		t.Errorf("diff(carried earlier, current) = removed %v unchanged %d; want removed[old], unchanged 1", d.Removed, d.Unchanged)
	}
}
