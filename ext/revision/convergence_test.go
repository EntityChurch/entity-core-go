package revision

import (
	"context"
	"testing"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/tree"
	"go.entitychurch.org/entity-core-go/core/types"
)

func newNamespacedLI() (store.LocationIndex, crypto.PeerID) {
	kp, _ := crypto.Generate()
	rawLI := store.NewMemoryLocationIndex()
	return store.NewNamespacedIndex(rawLI, string(kp.PeerID())), kp.PeerID()
}

// --- M1: Concurrent Non-Conflicting Merge — CRDT Convergence ---

func TestCRDT_ConcurrentNonConflictingMerge(t *testing.T) {
	// Two independent handler instances merge the same diverged versions.
	// With structural entries: same inputs → same version entry hash.
	//
	// Setup:
	//   V1 (shared initial state: readme + config)
	//   V2a: A edits readme (parent: V1)
	//   V2b: B edits config (parent: V1)
	//
	// Both A and B merge V2a + V2b independently → must produce same version entry.

	// Shared content store (simulates same entities available to both peers).
	cs := store.NewMemoryContentStore()

	// Create shared entities.
	readmeBase := storeTestEntity(t, cs, "app/doc", map[string]string{"content": "readme-base"})
	configBase := storeTestEntity(t, cs, "app/doc", map[string]string{"content": "config-base"})
	readmeEdited := storeTestEntity(t, cs, "app/doc", map[string]string{"content": "readme-edited-by-A"})
	configEdited := storeTestEntity(t, cs, "app/doc", map[string]string{"content": "config-edited-by-B"})

	// Build V1 trie (shared base).
	v1Root, _ := tree.BuildTrie(cs, []tree.Binding{
		{Path: "readme", Hash: readmeBase},
		{Path: "config", Hash: configBase},
	})
	v1 := types.RevisionEntryData{Root: v1Root, Parents: nil}
	v1Ent, _ := v1.ToEntity()
	v1Hash, _ := cs.Put(v1Ent)

	// Build V2a trie (A edited readme).
	v2aRoot, _ := tree.BuildTrie(cs, []tree.Binding{
		{Path: "readme", Hash: readmeEdited},
		{Path: "config", Hash: configBase},
	})
	v2a := types.RevisionEntryData{Root: v2aRoot, Parents: tree.SortedParents([]hash.Hash{v1Hash})}
	v2aEnt, _ := v2a.ToEntity()
	v2aHash, _ := cs.Put(v2aEnt)

	// Build V2b trie (B edited config).
	v2bRoot, _ := tree.BuildTrie(cs, []tree.Binding{
		{Path: "readme", Hash: readmeBase},
		{Path: "config", Hash: configEdited},
	})
	v2b := types.RevisionEntryData{Root: v2bRoot, Parents: tree.SortedParents([]hash.Hash{v1Hash})}
	v2bEnt, _ := v2b.ToEntity()
	v2bHash, _ := cs.Put(v2bEnt)

	// --- Peer A merges ---
	hA := NewHandler()
	liA, pidA := newNamespacedLI()
	hctxA := &handler.HandlerContext{
		Origin:         handler.OriginPeer,
		Store:          cs,
		LocationIndex:  liA,
		LocalPeerID:    pidA,
		HandlerPattern: "system/revision",
		Included:       make(map[hash.Hash]entity.Entity),
	}

	// Set A's tree state to V2a.
	phA := PrefixHash(resolvePrefix("data/", string(pidA)))
	hctxA.LocationIndex.Set("data/readme", readmeEdited)
	hctxA.LocationIndex.Set("data/config", configBase)
	hctxA.LocationIndex.Set(headPath(phA), v2aHash)

	// The other peer's version arrives as a pull's merge receives it —
	// supplied in the same operation. Held in the shared store alone, it is in no
	// local history and is not admitted (A-67 §1).
	reqA := makeRequest(t, hctxA, "merge", suppliedMerge("data/", v2bHash))
	respA, err := hA.merge(context.Background(), reqA, supplied{v2bHash: {}})
	if err != nil {
		t.Fatal(err)
	}
	resultA, _ := types.RevisionMergeResultDataFromEntity(respA.Result)
	if resultA.Status != "merged" {
		t.Fatalf("A: expected merged, got %s", resultA.Status)
	}

	// --- Peer B merges ---
	hB := NewHandler()
	liB, pidB := newNamespacedLI()
	hctxB := &handler.HandlerContext{
		Origin:         handler.OriginPeer,
		Store:          cs,
		LocationIndex:  liB,
		LocalPeerID:    pidB,
		HandlerPattern: "system/revision",
		Included:       make(map[hash.Hash]entity.Entity),
	}

	// Set B's tree state to V2b.
	phB := PrefixHash(resolvePrefix("data/", string(pidB)))
	hctxB.LocationIndex.Set("data/readme", readmeBase)
	hctxB.LocationIndex.Set("data/config", configEdited)
	hctxB.LocationIndex.Set(headPath(phB), v2bHash)

	// The other peer's version arrives as a pull's merge receives it —
	// supplied in the same operation. Held in the shared store alone, it is in no
	// local history and is not admitted (A-67 §1).
	reqB := makeRequest(t, hctxB, "merge", suppliedMerge("data/", v2aHash))
	respB, err := hB.merge(context.Background(), reqB, supplied{v2aHash: {}})
	if err != nil {
		t.Fatal(err)
	}
	resultB, _ := types.RevisionMergeResultDataFromEntity(respB.Result)
	if resultB.Status != "merged" {
		t.Fatalf("B: expected merged, got %s", resultB.Status)
	}

	// --- The CRDT assertion ---
	// Both merges should produce the same trie root (symmetric three-way merge).
	verA, ok := loadVersion(hctxA, resultA.Version)
	if !ok {
		t.Fatal("A's merge version not found")
	}
	verB, ok := loadVersion(hctxB, resultB.Version)
	if !ok {
		t.Fatal("B's merge version not found")
	}

	if verA.Root != verB.Root {
		t.Fatalf("CRDT FAILED: trie roots differ: A=%v B=%v", verA.Root, verB.Root)
	}

	// Same sorted parents: both should have sorted([V2a, V2b]).
	if len(verA.Parents) != 2 || len(verB.Parents) != 2 {
		t.Fatalf("expected 2 parents each, got A=%d B=%d", len(verA.Parents), len(verB.Parents))
	}
	for i := 0; i < 2; i++ {
		if verA.Parents[i] != verB.Parents[i] {
			t.Fatalf("parent mismatch at index %d: A=%v B=%v", i, verA.Parents[i], verB.Parents[i])
		}
	}

	// Same root + same sorted parents = same version entry hash.
	if resultA.Version != resultB.Version {
		t.Fatalf("CRDT FAILED: version hashes differ: A=%v B=%v", resultA.Version, resultB.Version)
	}

	// Verify merged tree content.
	bindingsA := mustCollectBindings(cs, verA.Root, "")
	if bindingsA["readme"] != readmeEdited {
		t.Fatal("merged tree should have A's readme edit")
	}
	if bindingsA["config"] != configEdited {
		t.Fatal("merged tree should have B's config edit")
	}
}

// --- M2: Concurrent Conflicting Merge — Forward Progress ---

func TestCRDT_ConcurrentConflictingMerge_ForwardProgress(t *testing.T) {
	// Both peers edit the same file. Merge should still create version entries
	// (DAG makes forward progress even with conflicts).
	//
	// We include an extra unchanged file so the merged trie root is novel
	// (has both the conflicted file and the stable file), avoiding oscillation
	// detection triggering on a root that matches a prior version.

	cs := store.NewMemoryContentStore()

	readmeBase := storeTestEntity(t, cs, "app/doc", map[string]string{"content": "base"})
	readmeA := storeTestEntity(t, cs, "app/doc", map[string]string{"content": "edited-by-A"})
	readmeB := storeTestEntity(t, cs, "app/doc", map[string]string{"content": "edited-by-B"})
	configBase := storeTestEntity(t, cs, "app/doc", map[string]string{"content": "config-base"})
	configNew := storeTestEntity(t, cs, "app/doc", map[string]string{"content": "config-new"})

	// V1 (base): readme + config.
	v1Root, _ := tree.BuildTrie(cs, []tree.Binding{
		{Path: "readme", Hash: readmeBase},
		{Path: "config", Hash: configBase},
	})
	v1 := types.RevisionEntryData{Root: v1Root}
	v1Ent, _ := v1.ToEntity()
	v1Hash, _ := cs.Put(v1Ent)

	// V2a (A edited readme only).
	v2aRoot, _ := tree.BuildTrie(cs, []tree.Binding{
		{Path: "readme", Hash: readmeA},
		{Path: "config", Hash: configBase},
	})
	v2a := types.RevisionEntryData{Root: v2aRoot, Parents: []hash.Hash{v1Hash}}
	v2aEnt, _ := v2a.ToEntity()
	v2aHash, _ := cs.Put(v2aEnt)

	// V2b (B edited readme + config — conflict on readme, clean merge on config).
	v2bRoot, _ := tree.BuildTrie(cs, []tree.Binding{
		{Path: "readme", Hash: readmeB},
		{Path: "config", Hash: configNew},
	})
	v2b := types.RevisionEntryData{Root: v2bRoot, Parents: []hash.Hash{v1Hash}}
	v2bEnt, _ := v2b.ToEntity()
	v2bHash, _ := cs.Put(v2bEnt)

	// Peer A merges. readme conflicts, config cleanly takes B's change.
	// Merged trie: {readme=readmeA(local), config=configNew(remote)} — novel root.
	hA := NewHandler()
	liA2, pidA2 := newNamespacedLI()
	hctxA := &handler.HandlerContext{
		Origin:         handler.OriginPeer,
		Store:          cs,
		LocationIndex:  liA2,
		LocalPeerID:    pidA2,
		HandlerPattern: "system/revision",
		Included:       make(map[hash.Hash]entity.Entity),
	}
	phA2 := PrefixHash(resolvePrefix("data/", string(pidA2)))
	hctxA.LocationIndex.Set("data/readme", readmeA)
	hctxA.LocationIndex.Set("data/config", configBase)
	hctxA.LocationIndex.Set(headPath(phA2), v2aHash)

	// The other peer's version arrives as a pull's merge receives it —
	// supplied in the same operation. Held in the shared store alone, it is in no
	// local history and is not admitted (A-67 §1).
	reqA := makeRequest(t, hctxA, "merge", suppliedMerge("data/", v2bHash))
	respA, err := hA.merge(context.Background(), reqA, supplied{v2bHash: {}})
	if err != nil {
		t.Fatal(err)
	}
	resultA, _ := types.RevisionMergeResultDataFromEntity(respA.Result)

	// Should be merged (with conflicts), not blocked.
	if resultA.Status != "merged_with_conflicts" {
		t.Fatalf("expected merged_with_conflicts, got %s", resultA.Status)
	}
	if len(resultA.Conflicts) != 1 {
		t.Fatalf("expected 1 conflict, got %d", len(resultA.Conflicts))
	}

	// Version entry was still created — DAG made forward progress.
	if resultA.Version.IsZero() {
		t.Fatal("version hash should not be zero — DAG should make forward progress")
	}
	verA, ok := loadVersion(hctxA, resultA.Version)
	if !ok {
		t.Fatal("merge version not found in store")
	}
	if len(verA.Parents) != 2 {
		t.Fatalf("merge version should have 2 parents, got %d", len(verA.Parents))
	}
}

// --- M3: Clone Across Different Mount Points ---

func TestLocationIndependentVersioning(t *testing.T) {
	// Version entries are prefix-independent: {root, parents} only.
	// Same content at different prefixes produces same version entries.

	cs := store.NewMemoryContentStore()
	hashR := storeTestEntity(t, cs, "app/doc", map[string]string{"content": "readme"})
	hashM := storeTestEntity(t, cs, "app/doc", map[string]string{"content": "main"})

	// Peer A commits at prefix "A/data/project/"
	hA := NewHandler()
	liAL, pidAL := newNamespacedLI()
	hctxA := &handler.HandlerContext{
		Origin:         handler.OriginPeer,
		Store:          cs,
		LocationIndex:  liAL,
		LocalPeerID:    pidAL,
		HandlerPattern: "system/revision",
		Included:       make(map[hash.Hash]entity.Entity),
	}
	hctxA.LocationIndex.Set("A/data/project/readme", hashR)
	hctxA.LocationIndex.Set("A/data/project/src/main", hashM)

	reqA := makeRequest(t, hctxA, "commit", types.RevisionCommitParamsData{Prefix: "A/data/project/"})
	respA, _ := hA.Handle(context.Background(), reqA)
	resultA, _ := types.RevisionCommitResultDataFromEntity(respA.Result)

	// Peer B commits at prefix "B/projects/myproject/" — same content, different mount.
	hB := NewHandler()
	liBL, pidBL := newNamespacedLI()
	hctxB := &handler.HandlerContext{
		Origin:         handler.OriginPeer,
		Store:          cs,
		LocationIndex:  liBL,
		LocalPeerID:    pidBL,
		HandlerPattern: "system/revision",
		Included:       make(map[hash.Hash]entity.Entity),
	}
	hctxB.LocationIndex.Set("B/projects/myproject/readme", hashR)
	hctxB.LocationIndex.Set("B/projects/myproject/src/main", hashM)

	reqB := makeRequest(t, hctxB, "commit", types.RevisionCommitParamsData{Prefix: "B/projects/myproject/"})
	respB, _ := hB.Handle(context.Background(), reqB)
	resultB, _ := types.RevisionCommitResultDataFromEntity(respB.Result)

	// Trie roots should be identical (same relative bindings).
	if resultA.Root != resultB.Root {
		t.Fatalf("trie roots should be identical across mount points: A=%v B=%v", resultA.Root, resultB.Root)
	}

	// Both are initial commits (no parents) → version entry hashes should match.
	if resultA.Version != resultB.Version {
		t.Fatalf("version hashes should be identical (same root, both have no parents): A=%v B=%v", resultA.Version, resultB.Version)
	}

	// B can use A's version entity directly.
	verA, ok := loadVersion(hctxA, resultA.Version)
	if !ok {
		t.Fatal("A's version not found")
	}
	verB, ok := loadVersion(hctxB, resultB.Version)
	if !ok {
		t.Fatal("B's version not found")
	}

	// Verify the version entries have identical structure.
	if verA.Root != verB.Root {
		t.Fatal("version roots should match")
	}
	if len(verA.Parents) != len(verB.Parents) {
		t.Fatal("version parents should match")
	}
}

// --- M6: the oscillation branch is retired (REVISION Am. 8, R18-6) ---

// TestMerge_ACrossLinkIsCommitted: two peers reach one content state by
// different lineages, and merging the two terminals reaches the existing
// root with different parents. Both are writing versions, so going in mints
// the derived version {root, sorted[mine, theirs], derived: true} and answers
// merged naming it, head moved there (EXTENSION-REVISION 4.0 §3.6;
// converged_identical retired). A root-only
// "oscillation" check would refuse it (R18-6), and max(local, remote) would
// keep one lineage only (§21.1). Mutations: answer without a version, or
// move head to the larger terminal → red.
func TestMerge_ACrossLinkIsCommitted(t *testing.T) {
	p := newRulePeer()
	doc := func(v string) hash.Hash { return p.put(t, "test/doc", map[string]string{"x": v}) }
	base := p.version(t, map[string]hash.Hash{"f": doc("1")})
	mine := p.version(t, map[string]hash.Hash{"f": doc("2")}, base)
	mid := p.version(t, map[string]hash.Hash{"f": doc("5")}, base)
	theirs := p.version(t, map[string]hash.Hash{"f": doc("2")}, mid)
	if mine == theirs {
		t.Fatal("setup: the two terminals must differ (different parents)")
	}
	resp, res := p.merge(t, mine, theirs, types.RevisionMergeParamsData{})
	if resp.Status != 200 || res.Status != "merged" || res.Version.IsZero() {
		t.Fatalf("same-root merge: %d status=%q version=%v; want 200 merged with a version", resp.Status, res.Status, res.Version)
	}
	v, ok := loadVersion(p.hctx, res.Version)
	mv, _ := loadVersion(p.hctx, mine)
	want := tree.SortedParents([]hash.Hash{mine, theirs})
	if !ok || v.Root != mv.Root || len(v.Parents) != 2 || v.Parents[0] != want[0] || v.Parents[1] != want[1] || !v.Derived {
		t.Fatalf("cross-link version: root %v (mine %v), parents %v, derived %v; want mine's root, sorted[mine, theirs], derived", v.Root, mv.Root, v.Parents, v.Derived)
	}
	if head, _ := p.hctx.LocationIndex.Get(headPath(testPH(p.hctx, "data/"))); head != res.Version {
		t.Fatalf("head = %s, want the cross-link %s", head, res.Version)
	}
}

// --- C6: Fetch + Fetch-Entities ---

func TestFetch_ReturnsVersionsAndTrieNodes(t *testing.T) {
	h := NewHandler()
	hctx := newTestContext()

	// Create V1, V2, V3.
	for i := 0; i < 3; i++ {
		storeEntity(t, hctx, "data/file", "test/doc", map[string]interface{}{"v": i})
		req := makeRequest(t, hctx, "commit", types.RevisionCommitParamsData{Prefix: "data/"})
		h.Handle(context.Background(), req)
	}

	// Fetch all.
	req := makeRequest(t, hctx, "fetch", types.RevisionFetchParamsData{Prefix: "data/"})
	resp, err := h.Handle(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	if resp.Status != 200 {
		t.Fatalf("expected 200, got %d", resp.Status)
	}

	root, included := unwrapEnvelope(t, resp)
	result, err := types.RevisionFetchResultDataFromEntity(root)
	if err != nil {
		t.Fatal(err)
	}
	if result.Head.IsZero() {
		t.Fatal("fetch head should be non-zero")
	}
	if len(result.Versions) != 3 {
		t.Fatalf("expected 3 versions, got %d", len(result.Versions))
	}

	// Included should contain version entities AND root trie nodes.
	if len(included) < 3 {
		t.Fatalf("expected at least 3 included entities (versions), got %d", len(included))
	}

	// Each version entity should be in included.
	for _, vh := range result.Versions {
		if _, ok := included[vh]; !ok {
			t.Fatalf("version %v not in included", vh)
		}
	}
}

func TestFetch_Since(t *testing.T) {
	h := NewHandler()
	hctx := newTestContext()

	// Create V1, V2, V3.
	var versionHashes []hash.Hash
	for i := 0; i < 3; i++ {
		storeEntity(t, hctx, "data/file", "test/doc", map[string]interface{}{"v": i})
		req := makeRequest(t, hctx, "commit", types.RevisionCommitParamsData{Prefix: "data/"})
		resp, _ := h.Handle(context.Background(), req)
		result, _ := types.RevisionCommitResultDataFromEntity(resp.Result)
		versionHashes = append(versionHashes, result.Version)
	}

	// Fetch since V1 → should return V2, V3 only.
	req := makeRequest(t, hctx, "fetch", types.RevisionFetchParamsData{
		Prefix: "data/",
		Since:  types.SinceList{versionHashes[0]},
	})
	resp, _ := h.Handle(context.Background(), req)
	root, _ := unwrapEnvelope(t, resp)
	result, _ := types.RevisionFetchResultDataFromEntity(root)

	if len(result.Versions) != 2 {
		t.Fatalf("expected 2 versions since V1, got %d", len(result.Versions))
	}
}

func TestFetchEntities_ValidatesHashes(t *testing.T) {
	h := NewHandler()
	hctx := newTestContext()

	// Create a commit.
	fileHash := storeEntity(t, hctx, "data/file", "test/doc", map[string]string{"content": "hello"})
	req := makeRequest(t, hctx, "commit", types.RevisionCommitParamsData{Prefix: "data/"})
	resp, _ := h.Handle(context.Background(), req)
	result, _ := types.RevisionCommitResultDataFromEntity(resp.Result)

	// Get the trie root from the version.
	ver, _ := loadVersion(hctx, result.Version)

	// Fetch entities using the trie root.
	req = makeRequest(t, hctx, "fetch-entities", types.RevisionFetchEntitiesParamsData{
		Prefix:   "data/",
		Snapshot: ver.Root,
		Hashes:   []hash.Hash{fileHash},
	})
	resp, err := h.Handle(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	if resp.Status != 200 {
		t.Fatalf("expected 200, got %d", resp.Status)
	}

	root, included := unwrapEnvelope(t, resp)
	feResult, _ := types.RevisionFetchEntitiesResultDataFromEntity(root)
	if len(feResult.Found) != 1 {
		t.Fatalf("expected 1 found, got %d", len(feResult.Found))
	}
	if feResult.Found[0] != fileHash {
		t.Fatal("found hash should match requested hash")
	}
	if len(feResult.Missing) != 0 {
		t.Fatalf("expected 0 missing, got %d", len(feResult.Missing))
	}

	// Included should contain the entity.
	if _, ok := included[fileHash]; !ok {
		t.Fatal("file entity should be in included")
	}
}

func TestFetchEntities_RejectsInvalidHash(t *testing.T) {
	h := NewHandler()
	hctx := newTestContext()

	storeEntity(t, hctx, "data/file", "test/doc", map[string]string{"content": "hello"})
	req := makeRequest(t, hctx, "commit", types.RevisionCommitParamsData{Prefix: "data/"})
	resp, _ := h.Handle(context.Background(), req)
	result, _ := types.RevisionCommitResultDataFromEntity(resp.Result)
	ver, _ := loadVersion(hctx, result.Version)

	// Request a hash that's not in the trie (security check).
	fakeHash := hash.Hash{Digest: hash.ExtendDigest([32]byte{0xFF, 0xFE, 0xFD})}

	req = makeRequest(t, hctx, "fetch-entities", types.RevisionFetchEntitiesParamsData{
		Prefix:   "data/",
		Snapshot: ver.Root,
		Hashes:   []hash.Hash{fakeHash},
	})
	resp, _ = h.Handle(context.Background(), req)
	root, _ := unwrapEnvelope(t, resp)
	feResult, _ := types.RevisionFetchEntitiesResultDataFromEntity(root)

	if len(feResult.Found) != 0 {
		t.Fatal("should not return entities for hashes not in trie")
	}
	if len(feResult.Missing) != 1 {
		t.Fatalf("expected 1 missing, got %d", len(feResult.Missing))
	}
}

// --- Push ---

// TestPush_WritesNoPointerItCannotProve is REV-PUSH-POINTER-1 (FOLLOWING
// Am. 2 §12.2, R-8), in process: go's push cannot send, so it answers 501
// unsupported_operation and writes nothing at remotes/{peer_id} — with
// versions to push, with none, and over a pointer fetch already wrote. It
// never answers pushed for a version only it holds. Before R-8 it bound the
// local head at the remote's pointer and answered pushed with no remote
// contacted (go -10-j §3.4). The control, a fetch writing the pointer to the
// head the remote served, is TestH15_* (pull's since pointer).
// Mutation: restore the pointer bind → the pointer reads the local head.
func TestPush_WritesNoPointerItCannotProve(t *testing.T) {
	h := NewHandler()
	hctx := newTestContext()
	ph := PrefixHash(resolvePrefix("data/", string(hctx.LocalPeerID)))
	push := func(stage string) {
		t.Helper()
		resp, err := h.Handle(context.Background(), makeRequest(t, hctx, "push", types.RevisionPushParamsData{Prefix: "data/", Remote: testRemote}))
		if err != nil {
			t.Fatal(err)
		}
		if resp.Status != 501 || errCode(t, resp) != "unsupported_operation" {
			t.Fatalf("%s: push answered %d %s, want 501 unsupported_operation (R-8: it cannot send)", stage, resp.Status, errCode(t, resp))
		}
		if at, ok := hctx.LocationIndex.Get(remotePath(ph, testRemote)); ok {
			t.Fatalf("%s: push bound %s at the remote's pointer, which no answer from the remote proved", stage, at)
		}
	}
	push("no versions")
	for _, v := range []string{"1", "2"} {
		storeEntity(t, hctx, "data/file", "test/doc", map[string]string{"v": v})
		if resp, _ := h.Handle(context.Background(), makeRequest(t, hctx, "commit", types.RevisionCommitParamsData{Prefix: "data/"})); resp.Status != 200 {
			t.Fatalf("fixture: commit answered %d", resp.Status)
		}
	}
	push("two versions")
}
