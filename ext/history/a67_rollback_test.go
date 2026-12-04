package history

import (
	"testing"

	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// TestHoleA67_HistoryRollbackOracle — built 2026-11-20 and out of the
// `holes` tag. It is ahead of A-67 DRAFT 3's first pass, which moves this row
// to its placeholder (§12.4); the fix merges the two 404s only, and the 200 a
// held target earns is the compare-and-set residue DRAFT 2 §6 records.
//
// EXTENSION-HISTORY §4.3.2 rollback
// (existence oracle named in go's -19-f §1; A-67 DRAFT 2 §6 records it as
// RESIDUE for the core backlog, not this round). Red on purpose so the
// residue is visible, not because -L as drafted requires it.
//
// The hole: a caller holding tree `put` on the path but not `get` tells three
// states apart: a hash that was once bound there whose bytes the peer still
// holds (200), one whose bytes are gone (404 entity_not_found), and one never
// bound there (404 not_in_history). The second against the third confirms a
// guess about the path's past content to a caller who cannot read it.
//
// What a fix would make true: to a caller without `get` on the path,
// entity_not_found and not_in_history are one answer.
func TestHoleA67_HistoryRollbackOracle(t *testing.T) {
	h, cs, nsli, path, h1 := rollbackRig(t)
	putOnly, _ := types.CapabilityTokenData{Grants: []types.GrantEntry{{
		Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
		Operations: types.CapabilityScope{Include: []string{"put"}},
		Resources:  types.CapabilityScope{Include: []string{path}},
	}}, CreatedAt: 1000}.ToEntity()

	never := makeTestEntity(t, "test/doc", "never bound at the path")
	nSt, nCode := rollback(t, h, cs, nsli, putOnly, path, never.ContentHash)
	cs.(*store.MemoryContentStore).Remove(h1)
	gSt, gCode := rollback(t, h, cs, nsli, putOnly, path, h1)
	if nSt != gSt || nCode != gCode {
		t.Errorf("put-only caller: once-bound-bytes-gone answers %d %q, never-bound answers %d %q: they must be identical", gSt, gCode, nSt, nCode)
	}
}

// TestA67_HistoryRollbackReaderStillTold — the control: a caller that may
// `get` the path is still told the bytes are gone (entity_not_found), so the
// merged answer applies to a write-only caller alone.
func TestA67_HistoryRollbackReaderStillTold(t *testing.T) {
	h, cs, nsli, path, h1 := rollbackRig(t)
	reader, _ := types.CapabilityTokenData{Grants: []types.GrantEntry{{
		Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
		Operations: types.CapabilityScope{Include: []string{"get", "put"}},
		Resources:  types.CapabilityScope{Include: []string{path}},
	}}, CreatedAt: 1000}.ToEntity()
	cs.(*store.MemoryContentStore).Remove(h1)
	if st, code := rollback(t, h, cs, nsli, reader, path, h1); st != 404 || code != "entity_not_found" {
		t.Errorf("get+put caller, once-bound bytes gone: got %d %q, want 404 entity_not_found", st, code)
	}
}
