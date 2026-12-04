package revision

import (
	"testing"

	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/types"
)

// TestRevert_AnUnheldParentIsVersionNotFound — KEPT §3g.4 (arch -22-a
// G-21b-8): a parent is a version, and the one-answer-per-object table (A-67
// §14.1) names one code for a version, so revert's unheld parent answers
// `404 version_not_found`. `parent_not_found` retires. Both roads to the
// parent: the version's sole parent, and one named by `parent`.
func TestRevert_AnUnheldParentIsVersionNotFound(t *testing.T) {
	hctx := newTestContext()
	h := NewHandler()
	storeEntity(t, hctx, "test/a", "test/document", map[string]string{"k": "a"})
	v1 := commitPrefix(t, h, hctx, "test/")
	held, _ := loadVersion(hctx, v1)
	absent, _ := entity.NewEntity(types.TypeRevisionEntry, []byte{0xa1, 0x61, 0x78, 0x01})
	tip := putVersion(t, hctx, held.Root, absent.ContentHash)
	if err := hctx.LocationIndex.Set(headPath(testPH(hctx, "test/")), tip.ContentHash); err != nil {
		t.Fatal(err)
	}
	for name, params := range map[string]types.RevisionRevertParamsData{
		"sole parent":  {Prefix: "test/", Version: tip.ContentHash},
		"named parent": {Prefix: "test/", Version: tip.ContentHash, Parent: absent.ContentHash},
	} {
		resp := doRev(t, h, hctx, "revert", params)
		if code := errorCode(resp); resp.Status != 404 || code != "version_not_found" {
			t.Errorf("revert, %s not held: %d %q, want 404 version_not_found", name, resp.Status, code)
		}
	}
}
