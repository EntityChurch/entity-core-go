package tree

// A-67 / core -L, TREE extract `since` (entity-system-architecture
// PROPOSAL-A-BINDING-ADMITS-ONLY-WHAT-ITS-CALLER-SUPPLIED-OR-COULD-ALREADY-READ
// DRAFT 3 §12.3). Built 2026-11-20; the hole test left the `holes` tag when it
// went green. The rig is a67_rig_test.go's.

import (
	"testing"

	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
)

// TestHoleA67_TreeExtractSinceOracle — EXTENSION-TREE §6.2a extract `since`
// (the existence oracle go's -19-f §1 names at since_not_found).
//
// The hole: `since` is checked only against the content store, so a caller
// with get on test/ learns whether the peer holds an arbitrary hash: held
// passes to a 200, not held answers 404 since_not_found. X is bound only at
// private/note, which the caller cannot read.
//
// What the fix must make true: `since` is admitted only if readable from the
// extract's anchor (a version root in test/'s history, or a trie the caller
// could extract) or supplied; otherwise since_not_found, the same as a hash
// the peer does not hold.
func TestHoleA67_TreeExtractSinceOracle(t *testing.T) {
	r := newA67Rig(t)
	r.control(t)
	mine := makeEntity(t, "test/doc", "a binding under the caller's prefix")
	r.cs.Put(mine)
	r.li.Set("test/a", mine.ContentHash)
	caller := r.capOn("get")

	extract := func(since hash.Hash) *handler.Response {
		p, _ := types.ExtractRequestData{Prefix: "test/", Since: since}.ToEntity()
		return r.do(t, "extract", p, caller, &types.ResourceTarget{Targets: []string{"test/"}}, nil)
	}
	held := extract(r.x.ContentHash)
	notHeld := extract(r.absent.ContentHash)
	if notHeld.Status != 404 {
		t.Fatalf("rig: since not held must be 404, got %d", notHeld.Status)
	}
	if a, b := shape(t, held, r.x.ContentHash), shape(t, notHeld, r.absent.ContentHash); a != b {
		t.Errorf("since held-but-unreadable answers %q, not-held answers %q: they must be identical", a, b)
	}
}

// TestA67_ExtractSinceAdmittedAsAVersion — the arms of the `since` row on a
// revision-tracked prefix, under a caller capability: the root of a version
// reachable from a reference of the prefix's history is admitted (200); a
// held trie root that is no version of the prefix answers exactly as one not
// held (404 since_not_found), never 400 scope_mismatch, which would tell the
// caller the peer holds it.
func TestA67_ExtractSinceAdmittedAsAVersion(t *testing.T) {
	r := newA67Rig(t)
	caller := r.capOn("get")
	abs := resolveAbsolutePrefix("test/", string(r.pid))

	v1 := makeEntity(t, "test/doc", "v1")
	r.cs.Put(v1)
	r.li.Set("test/a", v1.ContentHash)
	root1, _ := BuildTrie(r.cs, []Binding{{Path: "a", Hash: v1.ContentHash}})
	ver1 := installRevisionHead(t, r.cs, r.li, abs, root1, nil)
	v2 := makeEntity(t, "test/doc", "v2")
	r.cs.Put(v2)
	r.li.Set("test/a", v2.ContentHash)
	root2, _ := BuildTrie(r.cs, []Binding{{Path: "a", Hash: v2.ContentHash}})
	installRevisionHead(t, r.cs, r.li, abs, root2, []hash.Hash{ver1})

	extract := func(since hash.Hash) *handler.Response {
		p, _ := types.ExtractRequestData{Prefix: "test/", Since: since}.ToEntity()
		return r.do(t, "extract", p, caller, &types.ResourceTarget{Targets: []string{"test/"}}, nil)
	}
	if resp := extract(root1); resp.Status != 200 {
		t.Fatalf("since = a version root in the prefix's history: got %d, want 200", resp.Status)
	}
	foreign, _ := BuildTrie(r.cs, []Binding{{Path: "note", Hash: r.x.ContentHash}})
	held, notHeld := extract(foreign), extract(r.absent.ContentHash)
	if notHeld.Status != 404 {
		t.Fatalf("rig: since not held must be 404, got %d", notHeld.Status)
	}
	if a, b := shape(t, held, foreign), shape(t, notHeld, r.absent.ContentHash); a != b {
		t.Errorf("since held, no version of the prefix, answers %q; not held answers %q: they must be identical", a, b)
	}
}
