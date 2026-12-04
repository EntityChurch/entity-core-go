//go:build holes

package tree

// RED tests for A-67 / core -L (entity-core-protocol
// PROPOSAL-POST-0.8.3.33-L-A-HASH-THE-CALLER-NAMES-IS-AUTHORITY-TO-NOTHING,
// L1-L3 with Amendment 1; extension half entity-system-architecture
// PROPOSAL-A-BINDING-ADMITS-ONLY-WHAT-ITS-CALLER-SUPPLIED-OR-COULD-ALREADY-READ
// DRAFT 2). Each asserts the behaviour the rule requires, so each FAILS on a
// peer that has not built it. They run only under `-tags holes`; the normal
// gate does not see them.
//
// The rig is §7's: the peer binds X at private/note, bytes the caller never
// received; the caller holds a narrow capability on test/* only; the control
// is that tree:get private/note answers 403 to that caller. Every refusal is
// compared with the same request naming a hash the peer does not hold.

import (
	"bytes"
	"testing"

	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
)

// TestHoleA67_TreeDiffUnreadableSnapshots — EXTENSION-TREE §4.2 diff (A-67 §3
// row "TREE §4.2 diff"; Amendment 1 item 4).
//
// The hole: diff has no path check at all. Any two snapshot hashes the peer
// holds expand to a full path→hash listing of what changed, so a caller with
// no read anywhere near private/ learns that private/note exists and H(X).
//
// What the fix must make true: each snapshot is admitted as a merge source is
// (readable or supplied); otherwise 404 snapshot_not_found, identical to a
// snapshot the peer does not hold.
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

	diff := func(b, tg hash.Hash) *handler.Response {
		p, _ := types.DiffRequestData{Base: b, Target: tg}.ToEntity()
		return r.do(t, "diff", p, caller, nil, nil)
	}
	held := diff(base, target)
	if held.Status == 200 && bytes.Contains(held.Result.Data, r.x.ContentHash.Bytes()) {
		t.Errorf("tree:diff of two held snapshots disclosed H(X) to a caller who cannot read private/note")
	}
	notHeld := diff(base, absentEnt.ContentHash)
	if a, b := shape(t, held, target), shape(t, notHeld, absentEnt.ContentHash); a != b {
		t.Errorf("held-but-unreadable target answers %q, not-held answers %q: they must be identical", a, b)
	}
}
