package revision

import (
	"testing"

	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// TestHistoryRefusal_AHeadRootedReadNeedsGetOnThePrefix — core -L Amendment
// 5 item 2: a history is readable only to a principal whose `get` of the
// prefix passes check_caller_path. fetch, fetch-diff and log read a history
// from its head; a caller holding REVISION's operations and no `get` was
// answered 200 by each — fetch-diff with every leaf withheld, which a
// follower merged as an empty source (workbench-go -21-b §3). Each is now
// 403; a reader of the prefix is served.
func TestHistoryRefusal_AHeadRootedReadNeedsGetOnThePrefix(t *testing.T) {
	for _, tc := range []struct {
		op     string
		params any
	}{
		{"fetch", types.RevisionFetchParamsData{Prefix: "test/"}},
		{"fetch-diff", types.RevisionFetchDiffParamsData{Prefix: "test/"}},
		{"log", types.RevisionLogParamsData{Prefix: "test/"}},
	} {
		r := newRevRig(t) // REVISION operations on test/*, no get
		if resp := r.do(t, tc.op, tc.params); resp.Status != 403 {
			t.Errorf("%s without get on test/: %d, want 403", tc.op, resp.Status)
		}
		r.hctx.CallerCapability = readerCap(t)
		if resp := r.do(t, tc.op, tc.params); resp.Status != 200 {
			t.Errorf("%s by a reader of test/: %d, want 200", tc.op, resp.Status)
		}
	}
}

// TestFetchDiff_AWithheldLeafIs502 — A-67 Am. 2 §14.1 (G-20d-8) at
// fetch-diff's closure: a readable leaf the head trie binds and this peer does
// not hold is 502 incomplete_walk declared by its bucket node, never a 200
// envelope whose root reaches an entity outside it.
func TestFetchDiff_AWithheldLeafIs502(t *testing.T) {
	r := newRevRig(t)
	r.hctx.CallerCapability = readerCap(t)
	mine, ok := r.hctx.LocationIndex.Get("test/mine")
	if !ok {
		t.Fatal("test/mine is not bound")
	}
	if resp := r.do(t, "fetch-diff", types.RevisionFetchDiffParamsData{Prefix: "test/"}); resp.Status != 200 {
		t.Fatalf("control: fetch-diff with the leaf held: %d, want 200", resp.Status)
	}
	r.hctx.Store.(*store.MemoryContentStore).Remove(mine)
	resp := r.do(t, "fetch-diff", types.RevisionFetchDiffParamsData{Prefix: "test/"})
	ed, _ := types.ErrorDataFromEntity(resp.Result)
	if resp.Status != 502 || ed.Code != "incomplete_walk" || ed.MissingHash != mine || ed.DeclaredBy.IsZero() {
		t.Fatalf("fetch-diff, a readable leaf not held: %d %+v, want 502 incomplete_walk naming the leaf and its bucket node", resp.Status, ed)
	}
}
