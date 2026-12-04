package revision

// REV-CONFLICT-CALLER-SIDE (PROPOSAL-A-KEPT-VERSION-KEEPS-EVERY-BYTE-IT-NAMES-
// AND-A-CONFIG-DELETE-NAMES-ITS-PREFIX §3e.1, H-9 [MUST]): both orders of one
// two-sided edit. In each, caller_side names the merging peer's own entity.

import (
	"testing"

	"go.entitychurch.org/entity-core-go/core/types"
)

func TestRevConflictCallerSide(t *testing.T) {
	sides := map[string]bool{}
	for _, mineIsA := range []bool{true, false} {
		hctx := newTestContext()
		h := NewHandler()
		ph := testPH(hctx, "test/")
		storeEntity(t, hctx, "test/doc", "test/document", map[string]string{"c": "base"})
		v0 := commitPrefix(t, h, hctx, "test/")
		a := storeEntity(t, hctx, "test/doc", "test/document", map[string]string{"c": "edit A"})
		vA := commitPrefix(t, h, hctx, "test/")
		if err := hctx.LocationIndex.Set(headPath(ph), v0); err != nil {
			t.Fatal(err)
		}
		b := storeEntity(t, hctx, "test/doc", "test/document", map[string]string{"c": "edit B"})
		vB := commitPrefix(t, h, hctx, "test/")

		// The merging peer's own head and entity, and the version it takes.
		mine, mineV, theirs := a, vA, vB
		if !mineIsA {
			mine, mineV, theirs = b, vB, vA
		}
		keepOnBranch(t, hctx, "test/", "other", theirs)
		if err := hctx.LocationIndex.Set(headPath(ph), mineV); err != nil {
			t.Fatal(err)
		}
		if err := hctx.LocationIndex.Set("test/doc", mine); err != nil {
			t.Fatal(err)
		}

		resp := doRev(t, h, hctx, "merge", types.RevisionMergeParamsData{Prefix: "test/", RemoteVersion: theirs, Strategy: "manual"})
		if resp.Status != 200 {
			t.Fatalf("merge answered %d", resp.Status)
		}
		ch, ok := hctx.LocationIndex.Get(conflictPath(ph, "doc"))
		if !ok {
			t.Fatalf("mineIsA=%v: no conflict recorded at doc", mineIsA)
		}
		ent, _ := hctx.Store.Get(ch)
		c, err := types.RevisionConflictDataFromEntity(ent)
		if err != nil {
			t.Fatal(err)
		}
		var named = c.Local
		switch c.CallerSide {
		case types.ConflictSideLocal:
		case types.ConflictSideRemote:
			named = c.Remote
		default:
			t.Fatalf("mineIsA=%v: caller_side is %q, want local or remote", mineIsA, c.CallerSide)
		}
		if named != mine {
			t.Errorf("mineIsA=%v: caller_side=%q names %s, but the merging peer's own entity is %s", mineIsA, c.CallerSide, named, mine)
		}
		// `local` stays the side bound at the path.
		if got, _ := hctx.LocationIndex.Get("test/doc"); got != c.Local {
			t.Errorf("mineIsA=%v: the path holds %s, but local names %s", mineIsA, got, c.Local)
		}
		sides[c.CallerSide] = true
	}
	// The deterministic order is the same in both runs, so the caller's side
	// must differ between them: one run has the caller as `remote`.
	if !sides[types.ConflictSideLocal] || !sides[types.ConflictSideRemote] {
		t.Errorf("the two orders gave caller_side %v; one must be local and the other remote", sides)
	}
}
