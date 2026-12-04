package tree

// A-67 / core -L, TREE §5.4 merge `included` staging (entity-system-architecture
// PROPOSAL-A-BINDING-ADMITS-ONLY-WHAT-ITS-CALLER-SUPPLIED-OR-COULD-ALREADY-READ
// DRAFT 3 Amendment 1 §13.1, [MUST]; §13.3's row "a refused merge, and a
// dry_run, carrying N bytes in included: the store holds none of them
// afterwards"). The rig is a67_rig_test.go's.

import (
	"testing"

	"github.com/fxamacker/cbor/v2"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// stagedEnvelope builds an extract-shaped envelope binding each rel to a fresh
// entity, carrying the trie nodes AND the leaves, and returns every hash it
// carries.
func stagedEnvelope(t *testing.T, rels ...string) (cbor.RawMessage, map[hash.Hash]entity.Entity) {
	t.Helper()
	scratch := store.NewMemoryContentStore()
	var bs []Binding
	carried := make(map[hash.Hash]entity.Entity)
	for _, rel := range rels {
		e := makeEntity(t, "test/doc", "staged bytes for "+rel)
		scratch.Put(e)
		carried[e.ContentHash] = e
		bs = append(bs, Binding{Path: rel, Hash: e.ContentHash})
	}
	root, err := BuildTrie(scratch, bs)
	if err != nil {
		t.Fatal(err)
	}
	CollectTrieEntitiesExcept(scratch, root, nil, carried)
	snapEnt, _ := types.SnapshotData{Root: root}.ToEntity()
	envEnt, _ := (entity.Envelope{Root: snapEnt, Included: carried}).ToEntity()
	raw, err := ecf.Encode(envEnt)
	if err != nil {
		t.Fatal(err)
	}
	all := make(map[hash.Hash]entity.Entity, len(carried)+1)
	for h, e := range carried {
		all[h] = e
	}
	all[snapEnt.ContentHash] = snapEnt
	return cbor.RawMessage(raw), all
}

func assertNoneHeld(t *testing.T, cs store.ContentStore, carried map[hash.Hash]entity.Entity, what string) {
	t.Helper()
	n := 0
	for h := range carried {
		if cs.Has(h) {
			n++
		}
	}
	if n != 0 {
		t.Errorf("%s: the store holds %d of the %d entities the request carried; want none", what, n, len(carried))
	}
}

func TestA67_MergeStagesIncluded_DryRunPersistsNothing(t *testing.T) {
	r := newA67Rig(t)
	caller := r.capOn("get", "put", "merge")
	env, carried := stagedEnvelope(t, "one", "two", "three")
	dry := true
	p, _ := types.MergeRequestData{SourceEnvelope: env, TargetPrefix: "test/d/", DryRun: &dry}.ToEntity()
	resp := r.do(t, "merge", p, caller, nil, nil)
	if resp.Status != 200 {
		t.Fatalf("dry_run merge: status %d, want 200", resp.Status)
	}
	res, _ := types.MergeResultDataFromEntity(resp.Result)
	if res.Applied != 3 {
		t.Errorf("dry_run applied = %d, want 3 (an honest preview)", res.Applied)
	}
	assertNoneHeld(t, r.cs, carried, "dry_run")
}

func TestA67_MergeStagesIncluded_RefusedPersistsNothing(t *testing.T) {
	r := newA67Rig(t)
	caller := r.capOn("get", "put", "merge")
	env, carried := stagedEnvelope(t, "one", "two")
	// The caller may not put under private/: the whole merge is 403.
	p, _ := types.MergeRequestData{SourceEnvelope: env, TargetPrefix: "private/x/"}.ToEntity()
	if resp := r.do(t, "merge", p, caller, nil, nil); resp.Status != 403 {
		t.Fatalf("merge into private/x/: status %d, want 403", resp.Status)
	}
	assertNoneHeld(t, r.cs, carried, "refused merge (source_envelope)")

	// The same, with the snapshot and its bytes in the request's included.
	_, reqCarried := stagedEnvelope(t, "three")
	var snapHash hash.Hash
	for h, e := range reqCarried {
		if e.Type == types.TypeTreeSnapshot {
			snapHash = h
		}
	}
	p2, _ := types.MergeRequestData{Source: snapHash, TargetPrefix: "private/y/"}.ToEntity()
	if resp := r.do(t, "merge", p2, caller, nil, reqCarried); resp.Status != 403 {
		t.Fatalf("merge (included) into private/y/: status %d, want 403", resp.Status)
	}
	assertNoneHeld(t, r.cs, reqCarried, "refused merge (included)")
}

// A merge that binds persists exactly what it binds: the leaves. The source
// trie's nodes and its snapshot were staged and are not kept.
func TestA67_MergeStagesIncluded_PersistsOnlyWhatItBinds(t *testing.T) {
	r := newA67Rig(t)
	caller := r.capOn("get", "put", "merge")
	env, carried := stagedEnvelope(t, "one", "two")
	p, _ := types.MergeRequestData{SourceEnvelope: env, TargetPrefix: "test/p/"}.ToEntity()
	if resp := r.do(t, "merge", p, caller, nil, nil); resp.Status != 200 {
		t.Fatalf("merge: status %d, want 200", resp.Status)
	}
	for rel := range map[string]bool{"one": true, "two": true} {
		h, ok := r.li.Get("test/p/" + rel)
		if !ok {
			t.Fatalf("test/p/%s not bound", rel)
		}
		if !r.cs.Has(h) {
			t.Errorf("test/p/%s is bound to an entity the store does not hold", rel)
		}
	}
	for h, e := range carried {
		if e.Type == types.TypeTreeSnapshot || e.Type == types.TypeTreeSnapshotNode {
			if r.cs.Has(h) {
				t.Errorf("a staged %s was persisted; merge persists only what it binds", e.Type)
			}
		}
	}
}
