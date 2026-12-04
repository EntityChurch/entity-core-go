package tree

// A-67 / core -L, TREE §5.4 merge interior nodes (entity-core-protocol
// PROPOSAL-POST-0.8.3.33-L-A-HASH-THE-CALLER-NAMES-IS-AUTHORITY-TO-NOTHING
// Amendment 3 item 5, [MUST]; entity-system-architecture
// PROPOSAL-A-BINDING-ADMITS-ONLY-WHAT-ITS-CALLER-SUPPLIED-OR-COULD-ALREADY-READ
// DRAFT 3 Amendment 1 §13.1 and §13.3's row "an interior node held for
// another principal and not supplied, against one not held: identical
// answers"; arch ROUTING-2026-11-20-e G-20b-8 L-8). The rig is
// a67_rig_test.go's.

import (
	"fmt"
	"testing"

	"github.com/fxamacker/cbor/v2"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// rootOnlyEnvelope builds a trie of n bindings into cs and returns an
// envelope carrying its snapshot, every LEAF, and the ROOT NODE only: every
// interior node the root links to is left wherever cs put it.
func rootOnlyEnvelope(t *testing.T, cs store.ContentStore, tag string, n int) cbor.RawMessage {
	t.Helper()
	var bs []Binding
	carried := make(map[hash.Hash]entity.Entity)
	for i := 0; i < n; i++ {
		e := makeEntity(t, "test/doc", fmt.Sprintf("%s leaf %d", tag, i))
		carried[e.ContentHash] = e
		bs = append(bs, Binding{Path: fmt.Sprintf("k%03d", i), Hash: e.ContentHash})
	}
	root, err := BuildTrie(cs, bs)
	if err != nil {
		t.Fatal(err)
	}
	rootNode, ok := cs.Get(root)
	if !ok {
		t.Fatal("rig: root node not built")
	}
	nd, _ := types.SnapshotNodeDataFromEntity(rootNode)
	links := 0
	for _, e := range nd.Data {
		if !e.IsBucket() {
			links++
		}
	}
	if links == 0 {
		t.Fatal("rig: the root must link to interior nodes")
	}
	carried[root] = rootNode
	snapEnt, _ := types.SnapshotData{Root: root}.ToEntity()
	envEnt, _ := (entity.Envelope{Root: snapEnt, Included: carried}).ToEntity()
	raw, err := ecf.Encode(envEnt)
	if err != nil {
		t.Fatal(err)
	}
	return cbor.RawMessage(raw)
}

func TestA67_MergeInteriorNodeHeldForAnotherAnswersAsNotHeld(t *testing.T) {
	// Two peers, one envelope: the SAME trie (same keys, same leaves), so
	// the node the walk misses is the same hash on both. On one peer its
	// interior nodes are held (as if computed for another principal's
	// tree), never supplied, and not of any trie the caller reads at the
	// target; on the other they were built in a scratch store it never sees.
	held := newA67Rig(t)
	notHeld := newA67Rig(t)
	merge := func(r *a67Rig, env cbor.RawMessage) *handler.Response {
		p, _ := types.MergeRequestData{SourceEnvelope: env, TargetPrefix: "test/m/"}.ToEntity()
		return r.do(t, "merge", p, r.capOn("get", "put", "merge"), nil, nil)
	}
	hResp := merge(held, rootOnlyEnvelope(t, held.cs, "same", 120))
	nResp := merge(notHeld, rootOnlyEnvelope(t, store.NewMemoryContentStore(), "same", 120))

	// EXTENSION-TREE §3.8 R1: a node the walk needed and could not resolve
	// is 502 incomplete_walk, never a merge of the bindings that resolved.
	// Core -L Amendment 3 item 5: held-not-admitted and not-held are one
	// answer: status, code, message and every other byte of the result.
	for name, resp := range map[string]*handler.Response{"held": hResp, "not held": nResp} {
		ed, err := types.ErrorDataFromEntity(resp.Result)
		if resp.Status != 502 || err != nil || ed.Code != "incomplete_walk" {
			t.Fatalf("%s interior nodes: %s, want 502 incomplete_walk", name, shape(t, resp))
		}
		if ed.MissingHash.IsZero() || ed.DeclaredBy.IsZero() {
			t.Errorf("%s: incomplete_walk must carry missing_hash and declared_by (R3), got %+v", name, ed)
		}
	}
	if hResp.Status != nResp.Status || hResp.Result.ContentHash != nResp.Result.ContentHash {
		t.Errorf("held-not-admitted interior nodes answer %s; not-held answer %s: they must be byte-identical",
			shape(t, hResp), shape(t, nResp))
	}
	e1, _ := store.ListChecked(held.li, "test/m/")
	e2, _ := store.ListChecked(notHeld.li, "test/m/")
	if len(e1) != 0 || len(e2) != 0 {
		t.Errorf("an incomplete walk bound %d / %d paths; want 0 (nothing is bound before the walk completes)", len(e1), len(e2))
	}
}

// Nodes an envelope omits because they are unchanged from the target are
// nodes of a trie the caller reads at the target, so they are readable
// (Amendment 3 item 5): a merge of the target's own trie, root only, reads
// every binding and skips each as already bound.
func TestA67_MergeInteriorNodeOfTheTargetIsReadable(t *testing.T) {
	r := newA67Rig(t)
	caller := r.capOn("get", "put", "merge")
	var bs []Binding
	for i := 0; i < 120; i++ {
		e := makeEntity(t, "test/doc", fmt.Sprintf("target leaf %d", i))
		r.cs.Put(e)
		rel := fmt.Sprintf("k%03d", i)
		r.li.Set("test/m/"+rel, e.ContentHash)
		bs = append(bs, Binding{Path: rel, Hash: e.ContentHash})
	}
	// The caller's copy of the target trie: built on its side, root only sent.
	env := rootOnlyEnvelope2(t, bs)
	p, _ := types.MergeRequestData{SourceEnvelope: env, TargetPrefix: "test/m/"}.ToEntity()
	resp := r.do(t, "merge", p, caller, nil, nil)
	if resp.Status != 200 {
		t.Fatalf("merge of the target's own trie: status %d %s", resp.Status, shape(t, resp))
	}
	res, _ := types.MergeResultDataFromEntity(resp.Result)
	if res.Skipped != 120 || res.Applied != 0 {
		t.Errorf("merge of the target's own trie, root only: applied %d skipped %d; want 0 and 120 (every node readable at the target)", res.Applied, res.Skipped)
	}
}

func rootOnlyEnvelope2(t *testing.T, bs []Binding) cbor.RawMessage {
	t.Helper()
	scratch := store.NewMemoryContentStore()
	root, err := BuildTrie(scratch, bs)
	if err != nil {
		t.Fatal(err)
	}
	rootNode, _ := scratch.Get(root)
	snapEnt, _ := types.SnapshotData{Root: root}.ToEntity()
	envEnt, _ := (entity.Envelope{Root: snapEnt, Included: map[hash.Hash]entity.Entity{root: rootNode}}).ToEntity()
	raw, err := ecf.Encode(envEnt)
	if err != nil {
		t.Fatal(err)
	}
	return cbor.RawMessage(raw)
}
