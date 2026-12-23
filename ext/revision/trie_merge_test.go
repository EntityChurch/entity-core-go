package revision

import (
	"context"
	"testing"

	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/tree"
	"go.entitychurch.org/entity-core-go/core/types"
)

func TestTrieMerge_AllIdentical(t *testing.T) {
	cs := store.NewMemoryContentStore()
	h1 := storeTestEntity(t, cs, "app/doc", map[string]string{"k": "a"})
	h2 := storeTestEntity(t, cs, "app/doc", map[string]string{"k": "b"})

	root, _ := tree.BuildTrie(cs, []tree.Binding{
		{Path: "x/a", Hash: h1},
		{Path: "y", Hash: h2},
	})

	hctx := newTestContext()
	hctx.Store = cs

	merged, deletions, conflicts := mustTrieMerge(
		context.Background(),
		cs, hctx, "data/", mergeOverride{},
		root, root, root,
		hash.Hash{}, hash.Hash{},
	)

	if len(merged) != 2 {
		t.Fatalf("expected 2 merged, got %d", len(merged))
	}
	if merged["x/a"] != h1 || merged["y"] != h2 {
		t.Fatal("merged hashes mismatch")
	}
	if len(deletions) != 0 {
		t.Fatalf("expected 0 deletions, got %d", len(deletions))
	}
	if len(conflicts) != 0 {
		t.Fatalf("expected 0 conflicts, got %d", len(conflicts))
	}
}

func TestTrieMerge_OneAddedOnOneSide(t *testing.T) {
	cs := store.NewMemoryContentStore()
	h1 := storeTestEntity(t, cs, "app/doc", map[string]string{"k": "a"})
	h2 := storeTestEntity(t, cs, "app/doc", map[string]string{"k": "b"})

	baseRoot, _ := tree.BuildTrie(cs, []tree.Binding{
		{Path: "x", Hash: h1},
	})
	localRoot := baseRoot // unchanged
	remoteRoot, _ := tree.BuildTrie(cs, []tree.Binding{
		{Path: "x", Hash: h1},
		{Path: "y", Hash: h2},
	})

	hctx := newTestContext()
	hctx.Store = cs

	merged, deletions, conflicts := mustTrieMerge(
		context.Background(),
		cs, hctx, "data/", mergeOverride{},
		baseRoot, localRoot, remoteRoot,
		hash.Hash{}, hash.Hash{},
	)

	if len(merged) != 2 {
		t.Fatalf("expected 2 merged, got %d: %v", len(merged), merged)
	}
	if merged["x"] != h1 {
		t.Fatal("x should be unchanged")
	}
	if merged["y"] != h2 {
		t.Fatal("y should be added from remote")
	}
	if len(deletions) != 0 {
		t.Fatalf("expected 0 deletions, got %d", len(deletions))
	}
	if len(conflicts) != 0 {
		t.Fatalf("expected 0 conflicts, got %d", len(conflicts))
	}
}

func TestTrieMerge_BothAddSamePath_DifferentValue(t *testing.T) {
	cs := store.NewMemoryContentStore()
	h1 := storeTestEntity(t, cs, "app/doc", map[string]string{"k": "base"})
	hLocal := storeTestEntity(t, cs, "app/doc", map[string]string{"k": "local"})
	hRemote := storeTestEntity(t, cs, "app/doc", map[string]string{"k": "remote"})

	baseRoot, _ := tree.BuildTrie(cs, []tree.Binding{
		{Path: "x", Hash: h1},
	})
	localRoot, _ := tree.BuildTrie(cs, []tree.Binding{
		{Path: "x", Hash: h1},
		{Path: "y", Hash: hLocal},
	})
	remoteRoot, _ := tree.BuildTrie(cs, []tree.Binding{
		{Path: "x", Hash: h1},
		{Path: "y", Hash: hRemote},
	})

	hctx := newTestContext()
	hctx.Store = cs

	_, _, conflicts := mustTrieMerge(
		context.Background(),
		cs, hctx, "data/", mergeOverride{},
		baseRoot, localRoot, remoteRoot,
		hash.Hash{Digest: hash.ExtendDigest([32]byte{1})}, hash.Hash{Digest: hash.ExtendDigest([32]byte{2})},
	)

	if len(conflicts) != 1 {
		t.Fatalf("expected 1 conflict, got %d", len(conflicts))
	}
	if conflicts[0].Path != "y" {
		t.Fatalf("expected conflict at y, got %s", conflicts[0].Path)
	}
}

// TestTrieMerge_DeleteVsEdit — rewritten for PROPOSAL-DELETION-MARKERS Amendment 4.
//
// Pre-Phase-2 semantics: local edits y, remote omits y (treated as deletion
// by absence). Merge surfaced this as a "conflict" (delete-vs-edit).
//
// Phase 2 semantics: a real delete is an explicit canonical marker in the
// version trie, not absence. Conformant remote that intended to delete y
// would have written a marker at y. The merge then classifies as
// deletion-vs-entity divergent and applies `deletion_resolution`.
//
// Amendment 4 (ratified): default strategy is `preserve-on-conflict`
// — the entity supersedes the marker; the delete signal is silently dropped.
// Recommended for collaborative-edit workflows. NO conflict surfaces;
// merged[y] = edited entity hash. To get the previous "marker wins" behavior,
// operators must explicitly configure `deletion_resolution: "deletion-wins"`
// for the relevant prefix.
func TestTrieMerge_DeleteVsEdit(t *testing.T) {
	cs := store.NewMemoryContentStore()
	hBase := storeTestEntity(t, cs, "app/doc", map[string]string{"k": "base"})
	hEdited := storeTestEntity(t, cs, "app/doc", map[string]string{"k": "edited"})
	markerHash := types.CanonicalDeletionMarkerHash()
	// Persist the canonical marker so trie nodes referencing it resolve.
	if _, err := cs.Put(types.CanonicalDeletionMarker()); err != nil {
		t.Fatalf("put canonical marker: %v", err)
	}

	baseRoot, _ := tree.BuildTrie(cs, []tree.Binding{
		{Path: "x", Hash: hBase},
		{Path: "y", Hash: hBase},
	})
	// Local edits y.
	localRoot, _ := tree.BuildTrie(cs, []tree.Binding{
		{Path: "x", Hash: hBase},
		{Path: "y", Hash: hEdited},
	})
	// Remote intentionally deletes y — represented as explicit marker
	// per Phase 2, NOT as absence.
	remoteRoot, _ := tree.BuildTrie(cs, []tree.Binding{
		{Path: "x", Hash: hBase},
		{Path: "y", Hash: markerHash},
	})

	hctx := newTestContext()
	hctx.Store = cs

	merged, _, conflicts := mustTrieMerge(
		context.Background(),
		cs, hctx, "data/", mergeOverride{},
		baseRoot, localRoot, remoteRoot,
		hash.Hash{Digest: hash.ExtendDigest([32]byte{1})}, hash.Hash{Digest: hash.ExtendDigest([32]byte{2})},
	)

	if len(conflicts) != 0 {
		t.Fatalf("expected 0 conflicts under preserve-on-conflict (default), got %d: %+v", len(conflicts), conflicts)
	}
	if merged["y"] != hEdited {
		t.Fatalf("expected merged[y] = edited entity (preserve-on-conflict default per Amendment 4), got %s", merged["y"])
	}
}

// TestTrieMerge_DeleteVsEditExplicitDeletionWins — same setup as
// TestTrieMerge_DeleteVsEdit, but with `deletion_resolution: "deletion-wins"`
// configured explicitly. The marker supersedes the entity; the edit signal
// is silently dropped. Pins the explicit-override path that operators must
// now take to get the pre-Amendment-4 default behavior.
func TestTrieMerge_DeleteVsEditExplicitDeletionWins(t *testing.T) {
	cs := store.NewMemoryContentStore()
	hBase := storeTestEntity(t, cs, "app/doc", map[string]string{"k": "base"})
	hEdited := storeTestEntity(t, cs, "app/doc", map[string]string{"k": "edited"})
	markerHash := types.CanonicalDeletionMarkerHash()
	if _, err := cs.Put(types.CanonicalDeletionMarker()); err != nil {
		t.Fatalf("put canonical marker: %v", err)
	}

	baseRoot, _ := tree.BuildTrie(cs, []tree.Binding{
		{Path: "x", Hash: hBase},
		{Path: "y", Hash: hBase},
	})
	localRoot, _ := tree.BuildTrie(cs, []tree.Binding{
		{Path: "x", Hash: hBase},
		{Path: "y", Hash: hEdited},
	})
	remoteRoot, _ := tree.BuildTrie(cs, []tree.Binding{
		{Path: "x", Hash: hBase},
		{Path: "y", Hash: markerHash},
	})

	hctx := newTestContext()
	hctx.Store = cs

	// Configure deletion-wins explicitly for the wildcard pattern.
	cfg := types.RevisionMergeConfigData{
		Pattern:            "*",
		Strategy:           "three-way",
		DeletionResolution: string(deletionStrategyDeletionWins),
	}
	storeEntity(t, hctx, "system/revision/config/merge/path/wildcard", "system/revision/merge-config", cfg)

	merged, _, conflicts := mustTrieMerge(
		context.Background(),
		cs, hctx, "data/", mergeOverride{},
		baseRoot, localRoot, remoteRoot,
		hash.Hash{Digest: hash.ExtendDigest([32]byte{1})}, hash.Hash{Digest: hash.ExtendDigest([32]byte{2})},
	)

	if len(conflicts) != 0 {
		t.Fatalf("expected 0 conflicts under explicit deletion-wins, got %d: %+v", len(conflicts), conflicts)
	}
	if merged["y"] != markerHash {
		t.Fatalf("expected merged[y] = canonical marker (explicit deletion-wins), got %s", merged["y"])
	}
}

func TestTrieMerge_SubtreeSkip(t *testing.T) {
	// Large unchanged subtree should be carried through without conflict.
	cs := store.NewMemoryContentStore()
	var sharedBindings []tree.Binding
	for i := 0; i < 50; i++ {
		h := storeTestEntity(t, cs, "app/doc", map[string]string{
			"idx": string(rune('a' + (i % 26))),
		})
		path := "shared/" + string(rune('a'+(i/26))) + "/" + string(rune('a'+(i%26)))
		sharedBindings = append(sharedBindings, tree.Binding{Path: path, Hash: h})
	}

	hNew := storeTestEntity(t, cs, "app/doc", map[string]string{"k": "new"})

	baseRoot, _ := tree.BuildTrie(cs, sharedBindings)
	localRoot := baseRoot // unchanged

	remoteBindings := make([]tree.Binding, len(sharedBindings))
	copy(remoteBindings, sharedBindings)
	remoteBindings = append(remoteBindings, tree.Binding{Path: "other/new", Hash: hNew})
	remoteRoot, _ := tree.BuildTrie(cs, remoteBindings)

	hctx := newTestContext()
	hctx.Store = cs

	merged, deletions, conflicts := mustTrieMerge(
		context.Background(),
		cs, hctx, "data/", mergeOverride{},
		baseRoot, localRoot, remoteRoot,
		hash.Hash{}, hash.Hash{},
	)

	if len(merged) != 51 {
		t.Fatalf("expected 51 merged, got %d", len(merged))
	}
	if merged["other/new"] != hNew {
		t.Fatal("new path should be present")
	}
	if len(deletions) != 0 {
		t.Fatalf("expected 0 deletions, got %d", len(deletions))
	}
	if len(conflicts) != 0 {
		t.Fatalf("expected 0 conflicts, got %d", len(conflicts))
	}
}

// TestTrieMerge_BothDeleteSamePath — rewritten for PROPOSAL-DELETION-MARKERS.
//
// Pre-Phase-2 semantics: both sides omit y; merge inferred deletion and
// surfaced it as a `deletions` entry.
//
// Phase 2 semantics: both sides write the canonical marker at y (explicit
// deletion signal). Because canonical markers are byte-identical, the merge
// classifies y as "same on both sides" (not divergent) — trivially
// convergent. merged[y] = canonical marker; no deletions-list entry; no
// conflict.
func TestTrieMerge_BothDeleteSamePath(t *testing.T) {
	cs := store.NewMemoryContentStore()
	h1 := storeTestEntity(t, cs, "app/doc", map[string]string{"k": "a"})
	h2 := storeTestEntity(t, cs, "app/doc", map[string]string{"k": "b"})
	markerHash := types.CanonicalDeletionMarkerHash()
	if _, err := cs.Put(types.CanonicalDeletionMarker()); err != nil {
		t.Fatalf("put canonical marker: %v", err)
	}

	baseRoot, _ := tree.BuildTrie(cs, []tree.Binding{
		{Path: "x", Hash: h1},
		{Path: "y", Hash: h2},
	})
	// Both peers explicitly delete y — represented as canonical markers
	// per Phase 2.
	localRoot, _ := tree.BuildTrie(cs, []tree.Binding{
		{Path: "x", Hash: h1},
		{Path: "y", Hash: markerHash},
	})
	remoteRoot, _ := tree.BuildTrie(cs, []tree.Binding{
		{Path: "x", Hash: h1},
		{Path: "y", Hash: markerHash},
	})

	hctx := newTestContext()
	hctx.Store = cs

	merged, deletions, conflicts := mustTrieMerge(
		context.Background(),
		cs, hctx, "data/", mergeOverride{},
		baseRoot, localRoot, remoteRoot,
		hash.Hash{}, hash.Hash{},
	)

	// merged should have x → h1 AND y → markerHash. The canonical marker on
	// both sides makes y "same on both" — trivially convergent (Amendment 3).
	if len(merged) != 2 {
		t.Fatalf("expected 2 merged (x + y-as-marker), got %d: %+v", len(merged), merged)
	}
	if merged["x"] != h1 {
		t.Fatalf("expected merged[x] = h1, got %s", merged["x"])
	}
	if merged["y"] != markerHash {
		t.Fatalf("expected merged[y] = canonical marker, got %s", merged["y"])
	}
	// Marker lives in merged (the new version's trie). The legacy deletions
	// slice is unused for marker-based deletes — apply phase translates the
	// marker binding to TreeRemove on the live tree.
	if len(deletions) != 0 {
		t.Fatalf("expected 0 deletions (markers route via merged, not deletions list), got %d", len(deletions))
	}
	if len(conflicts) != 0 {
		t.Fatalf("expected 0 conflicts (canonical markers converge trivially), got %d", len(conflicts))
	}
}

func TestTrieMerge_NonConflictingEditsOnBothSides(t *testing.T) {
	cs := store.NewMemoryContentStore()
	hBase := storeTestEntity(t, cs, "app/doc", map[string]string{"k": "base"})
	hLocalEdit := storeTestEntity(t, cs, "app/doc", map[string]string{"k": "local_edit"})
	hRemoteEdit := storeTestEntity(t, cs, "app/doc", map[string]string{"k": "remote_edit"})

	baseRoot, _ := tree.BuildTrie(cs, []tree.Binding{
		{Path: "x", Hash: hBase},
		{Path: "y", Hash: hBase},
	})
	// Local edits x.
	localRoot, _ := tree.BuildTrie(cs, []tree.Binding{
		{Path: "x", Hash: hLocalEdit},
		{Path: "y", Hash: hBase},
	})
	// Remote edits y.
	remoteRoot, _ := tree.BuildTrie(cs, []tree.Binding{
		{Path: "x", Hash: hBase},
		{Path: "y", Hash: hRemoteEdit},
	})

	hctx := newTestContext()
	hctx.Store = cs

	merged, deletions, conflicts := mustTrieMerge(
		context.Background(),
		cs, hctx, "data/", mergeOverride{},
		baseRoot, localRoot, remoteRoot,
		hash.Hash{}, hash.Hash{},
	)

	if len(merged) != 2 {
		t.Fatalf("expected 2 merged, got %d", len(merged))
	}
	if merged["x"] != hLocalEdit {
		t.Fatal("x should take local edit")
	}
	if merged["y"] != hRemoteEdit {
		t.Fatal("y should take remote edit")
	}
	if len(deletions) != 0 {
		t.Fatalf("expected 0 deletions, got %d", len(deletions))
	}
	if len(conflicts) != 0 {
		t.Fatalf("expected 0 conflicts, got %d", len(conflicts))
	}
}

func TestTrieMerge_EmptyBase(t *testing.T) {
	// Base is empty — both sides add independently.
	cs := store.NewMemoryContentStore()
	hLocal := storeTestEntity(t, cs, "app/doc", map[string]string{"k": "local"})
	hRemote := storeTestEntity(t, cs, "app/doc", map[string]string{"k": "remote"})

	baseRoot, _ := tree.BuildTrie(cs, nil)
	localRoot, _ := tree.BuildTrie(cs, []tree.Binding{
		{Path: "x", Hash: hLocal},
	})
	remoteRoot, _ := tree.BuildTrie(cs, []tree.Binding{
		{Path: "y", Hash: hRemote},
	})

	hctx := newTestContext()
	hctx.Store = cs

	merged, deletions, conflicts := mustTrieMerge(
		context.Background(),
		cs, hctx, "data/", mergeOverride{},
		baseRoot, localRoot, remoteRoot,
		hash.Hash{}, hash.Hash{},
	)

	if len(merged) != 2 {
		t.Fatalf("expected 2 merged, got %d: %v", len(merged), merged)
	}
	if merged["x"] != hLocal {
		t.Fatal("x should be from local")
	}
	if merged["y"] != hRemote {
		t.Fatal("y should be from remote")
	}
	if len(deletions) != 0 {
		t.Fatalf("expected 0 deletions, got %d", len(deletions))
	}
	if len(conflicts) != 0 {
		t.Fatalf("expected 0 conflicts, got %d", len(conflicts))
	}
}

func TestTrieMerge_CompressionMismatch(t *testing.T) {
	// Base: "a/b/c" (fully compressed)
	// Local: "a/b/c" + "a/b/d" (breaks compression at a/b)
	// Remote: unchanged from base
	// Should produce clean merge adding a/b/d.
	cs := store.NewMemoryContentStore()
	h1 := storeTestEntity(t, cs, "app/doc", map[string]string{"k": "c"})
	h2 := storeTestEntity(t, cs, "app/doc", map[string]string{"k": "d"})

	baseRoot, _ := tree.BuildTrie(cs, []tree.Binding{
		{Path: "a/b/c", Hash: h1},
	})
	localRoot, _ := tree.BuildTrie(cs, []tree.Binding{
		{Path: "a/b/c", Hash: h1},
		{Path: "a/b/d", Hash: h2},
	})
	remoteRoot := baseRoot

	hctx := newTestContext()
	hctx.Store = cs

	merged, deletions, conflicts := mustTrieMerge(
		context.Background(),
		cs, hctx, "data/", mergeOverride{},
		baseRoot, localRoot, remoteRoot,
		hash.Hash{}, hash.Hash{},
	)

	if len(merged) != 2 {
		t.Fatalf("expected 2 merged, got %d: %v", len(merged), merged)
	}
	if merged["a/b/c"] != h1 {
		t.Fatal("a/b/c should be kept")
	}
	if merged["a/b/d"] != h2 {
		t.Fatal("a/b/d should be added from local")
	}
	if len(deletions) != 0 {
		t.Fatalf("expected 0 deletions, got %d", len(deletions))
	}
	if len(conflicts) != 0 {
		t.Fatalf("expected 0 conflicts, got %d", len(conflicts))
	}
}

func TestTrieMerge_BothAddSamePath_SameValue(t *testing.T) {
	// Both sides add the same path with the same value — no conflict.
	cs := store.NewMemoryContentStore()
	h1 := storeTestEntity(t, cs, "app/doc", map[string]string{"k": "base"})
	hNew := storeTestEntity(t, cs, "app/doc", map[string]string{"k": "new"})

	baseRoot, _ := tree.BuildTrie(cs, []tree.Binding{
		{Path: "x", Hash: h1},
	})
	localRoot, _ := tree.BuildTrie(cs, []tree.Binding{
		{Path: "x", Hash: h1},
		{Path: "y", Hash: hNew},
	})
	remoteRoot, _ := tree.BuildTrie(cs, []tree.Binding{
		{Path: "x", Hash: h1},
		{Path: "y", Hash: hNew},
	})

	hctx := newTestContext()
	hctx.Store = cs

	merged, _, conflicts := mustTrieMerge(
		context.Background(),
		cs, hctx, "data/", mergeOverride{},
		baseRoot, localRoot, remoteRoot,
		hash.Hash{}, hash.Hash{},
	)

	if len(merged) != 2 {
		t.Fatalf("expected 2 merged, got %d", len(merged))
	}
	if merged["y"] != hNew {
		t.Fatal("y should be the new value")
	}
	if len(conflicts) != 0 {
		t.Fatalf("expected 0 conflicts, got %d", len(conflicts))
	}
}

func TestTrieMerge_DeepSubtreeChange(t *testing.T) {
	// Deep nested change should work through compression mismatch resolution.
	cs := store.NewMemoryContentStore()
	h1 := storeTestEntity(t, cs, "app/doc", map[string]string{"k": "original"})
	h2 := storeTestEntity(t, cs, "app/doc", map[string]string{"k": "changed"})
	h3 := storeTestEntity(t, cs, "app/doc", map[string]string{"k": "other"})

	baseRoot, _ := tree.BuildTrie(cs, []tree.Binding{
		{Path: "a/b/c/d", Hash: h1},
		{Path: "x", Hash: h3},
	})
	localRoot, _ := tree.BuildTrie(cs, []tree.Binding{
		{Path: "a/b/c/d", Hash: h2}, // changed
		{Path: "x", Hash: h3},
	})
	remoteRoot := baseRoot // unchanged

	hctx := newTestContext()
	hctx.Store = cs

	merged, deletions, conflicts := mustTrieMerge(
		context.Background(),
		cs, hctx, "data/", mergeOverride{},
		baseRoot, localRoot, remoteRoot,
		hash.Hash{}, hash.Hash{},
	)

	if len(merged) != 2 {
		t.Fatalf("expected 2 merged, got %d: %v", len(merged), merged)
	}
	if merged["a/b/c/d"] != h2 {
		t.Fatal("a/b/c/d should take local's change")
	}
	if merged["x"] != h3 {
		t.Fatal("x should be unchanged")
	}
	if len(deletions) != 0 {
		t.Fatalf("expected 0 deletions, got %d", len(deletions))
	}
	if len(conflicts) != 0 {
		t.Fatalf("expected 0 conflicts, got %d", len(conflicts))
	}
}

// TestTrieMerge_DeleteSubtreeVsAddToSubtree — rewritten for PROPOSAL-DELETION-MARKERS.
//
// Pre-Phase-2: local "deletes" the subtree by omitting it; merge inferred
// deletion. Phase 2: local writes an explicit marker at a/b. Remote adds
// a/c (new sibling). The merge:
//   - a/b: ancestor=h1, local=marker, remote=h1 (unchanged) → localChanged
//     && !remoteChanged → take local (marker). merged[a/b] = marker.
//   - a/c: not in ancestor, not in local, present in remote → take remote.
//     merged[a/c] = h2.
//
// No conflicts; no entries in the legacy deletions list (markers in merged
// route via apply translation per Amendment 3).
func TestTrieMerge_DeleteSubtreeVsAddToSubtree(t *testing.T) {
	cs := store.NewMemoryContentStore()
	h1 := storeTestEntity(t, cs, "app/doc", map[string]string{"k": "b"})
	h2 := storeTestEntity(t, cs, "app/doc", map[string]string{"k": "c"})
	markerHash := types.CanonicalDeletionMarkerHash()
	if _, err := cs.Put(types.CanonicalDeletionMarker()); err != nil {
		t.Fatalf("put canonical marker: %v", err)
	}

	baseRoot, _ := tree.BuildTrie(cs, []tree.Binding{
		{Path: "a/b", Hash: h1},
	})
	// Local intentionally deletes a/b — explicit marker per Phase 2.
	localRoot, _ := tree.BuildTrie(cs, []tree.Binding{
		{Path: "a/b", Hash: markerHash},
	})
	// Remote keeps a/b unchanged and adds a/c.
	remoteRoot, _ := tree.BuildTrie(cs, []tree.Binding{
		{Path: "a/b", Hash: h1},
		{Path: "a/c", Hash: h2},
	})

	hctx := newTestContext()
	hctx.Store = cs

	merged, deletions, conflicts := mustTrieMerge(
		context.Background(),
		cs, hctx, "data/", mergeOverride{},
		baseRoot, localRoot, remoteRoot,
		hash.Hash{}, hash.Hash{},
	)

	if merged["a/c"] != h2 {
		t.Fatalf("a/c should be taken from remote, got merged[a/c]=%s", merged["a/c"])
	}
	if merged["a/b"] != markerHash {
		t.Fatalf("a/b should carry local's marker (localChanged, !remoteChanged → take local), got merged[a/b]=%s", merged["a/b"])
	}
	if len(deletions) != 0 {
		t.Fatalf("expected 0 deletions (markers route via merged, not deletions list), got %d: %v", len(deletions), deletions)
	}
	if len(conflicts) != 0 {
		t.Fatalf("expected 0 conflicts, got %d", len(conflicts))
	}
}
