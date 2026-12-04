package revision

import (
	"context"
	"testing"

	"go.entitychurch.org/entity-core-go/core/tree"
	"go.entitychurch.org/entity-core-go/core/types"
)

// REV-COMMIT-MARKS-DELETE, the commit road (EXTENSION-REVISION §6.1, v3.1
// Amendment 2; marker-augmentation precedes dedup, v3.3 D3). A path bound in
// the parent and unbound since binds the canonical deletion marker in the new
// version's trie, and a deletion-only commit is a new version, not a dedup.
// Before the fix handleCommit built from the live index alone, so the version
// simply lacked the path: a delete that never travels. A smaller trie already
// has a different root, so "a new version" alone does not discriminate; the
// marker binding does.
func TestCommit_DeletionOnlyCommitBindsTheMarker(t *testing.T) {
	h := NewHandler()
	hctx := newTestContext()

	storeEntity(t, hctx, "data/keep", "test/document", map[string]string{"content": "k"})
	storeEntity(t, hctx, "data/gone", "test/document", map[string]string{"content": "g"})

	commit := func() types.RevisionCommitResultData {
		t.Helper()
		resp, err := h.Handle(context.Background(), makeRequest(t, hctx, "commit", types.RevisionCommitParamsData{Prefix: "data/"}))
		if err != nil || resp.Status != 200 {
			t.Fatalf("commit: status=%v err=%v", resp, err)
		}
		r, err := types.RevisionCommitResultDataFromEntity(resp.Result)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}

	v1 := commit()
	if _, ok, _ := hctx.LocationIndex.Remove("data/gone"); !ok {
		t.Fatal("setup: data/gone was not bound")
	}
	v2 := commit()

	if v2.Version == v1.Version {
		t.Fatal("a deletion-only commit was deduped against the head (§6.1 D3: augmentation precedes dedup)")
	}
	ver2, ok := loadVersion(hctx, v2.Version)
	if !ok {
		t.Fatal("v2 not stored")
	}
	if len(ver2.Parents) != 1 || ver2.Parents[0] != v1.Version {
		t.Fatalf("v2 parents = %v, want [v1]", ver2.Parents)
	}
	bindings := tree.CollectAllBindings(hctx.Store, ver2.Root, "")
	got, bound := bindings["gone"]
	if !bound {
		t.Fatal("v2's trie does not bind the unbound path at all: the delete cannot travel (§4.4.4: absence is no opinion)")
	}
	if !types.IsDeletionMarker(got) {
		t.Fatalf("v2 binds `gone` to %s, want the canonical deletion marker", got)
	}
	if k, ok := bindings["keep"]; !ok || types.IsDeletionMarker(k) {
		t.Fatal("v2 lost or marked the path that is still bound")
	}

	// A further commit with nothing changed IS a dedup: the marker carries
	// forward by canonical hashing, so the augmented root equals the head's.
	v3 := commit()
	if v3.Version != v2.Version {
		t.Fatal("a no-op commit after a deletion produced a new version: the marker did not carry forward")
	}
}
