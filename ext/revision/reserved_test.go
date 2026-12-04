package revision

import (
	"context"
	"testing"

	"go.entitychurch.org/entity-core-go/core/types"
)

func TestIsReservedPath(t *testing.T) {
	for path, want := range map[string]bool{
		"system/capability/revocations/00ab":        false,
		"system/signature/00ab":                     true,
		"/PeerA/system/signature/00ab":              true, // a signer's slot, any namespace
		"/PeerA/system/capability/revocations/00ab": false,
		"system/capability/revocationsX/00ab":       false,
		"system/capability/grants/x":                false,
		"data/system/signature/x":                   false,
		"/PeerA/data/file":                          false,
	} {
		if got := isReservedPath(path); got != want {
			t.Errorf("isReservedPath(%q) = %v, want %v", path, got, want)
		}
	}
}

// TestRevisionOpsLeaveReservedSubtrees pins core rev 6 S-7 (#10, K-23 rev 6):
// checkout, revert and merge leave every reserved subtree as it is. A
// signature slot bound after a version — through ingestion's verify-then-bind,
// not through the revision — survives a checkout of that older version, and a
// slot captured in a version is not re-bound by checking it out.
func TestRevisionOpsLeaveReservedSubtrees(t *testing.T) {
	h := NewHandler()
	hctx := newTestContext()
	commit := func() types.RevisionCommitResultData {
		resp, _ := h.Handle(context.Background(), makeRequest(t, hctx, "commit", types.RevisionCommitParamsData{Prefix: "system/"}))
		r, _ := types.RevisionCommitResultDataFromEntity(resp.Result)
		return r
	}
	storeEntity(t, hctx, "system/note/a", "test/document", map[string]string{"content": "v1"})
	v1 := commit()
	slot := storeEntity(t, hctx, "system/signature/00aa", "test/document", map[string]string{"content": "a verified slot"})
	storeEntity(t, hctx, "system/note/b", "test/document", map[string]string{"content": "v2"})
	commit()

	resp, _ := h.Handle(context.Background(), makeRequest(t, hctx, "checkout", types.RevisionCheckoutParamsData{Prefix: "system/", Version: v1.Version}))
	if resp.Status != 200 {
		t.Fatalf("checkout returned %d", resp.Status)
	}
	if _, ok := hctx.LocationIndex.Get("system/note/b"); ok {
		t.Fatal("control: an ordinary path added after v1 must be removed by checking out v1")
	}
	if got, ok := hctx.LocationIndex.Get("system/signature/00aa"); !ok || got != slot {
		t.Error("checkout removed a signature slot; a revision snapshot is not a delivery path for a statement")
	}
}
