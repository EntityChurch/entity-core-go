package tree

import (
	"testing"

	"github.com/fxamacker/cbor/v2"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
)

// TestExtract_HasNoSince — EXTENSION-TREE 4.19 §6.1: a `since` parameter was
// added in v3.14 and "withdrawn in v3.15 ... `tree:extract` filters by `paths`
// only"; incremental transport is REVISION `fetch-diff` (arch -09-q §5; the
// binding-admits draft's TREE `since` row is withdrawn, -10-a §1, Am. 6).
// extract-request declares prefix, tree_id and paths, so a `since` member is
// an unknown member of params.data and is ignored (core §2: implementations
// MUST NOT reject because of unknown fields). The answer to a request that
// carries one is the answer to the same request without it, whatever hash it
// names: one this peer never held, one it holds, and a root of the prefix.
//
// Shown red before the fix: the never-held arm answered 404 since_not_found,
// and the held arms answered a closure short of the full one.
func TestExtract_HasNoSince(t *testing.T) {
	r := newA67Rig(t)
	caller := r.capOn("get")
	a := makeEntity(t, "test/doc", "a")
	b := makeEntity(t, "test/doc", "b")
	r.cs.Put(a)
	r.cs.Put(b)
	r.li.Set("test/e/a", a.ContentHash)
	r.li.Set("test/e/b", b.ContentHash)
	// A root holding a alone, which a since-mode closure would have skipped.
	aRoot, err := BuildTrie(r.cs, []Binding{{Path: "a", Hash: a.ContentHash}})
	if err != nil {
		t.Fatal(err)
	}

	extract := func(since *hash.Hash) (uint, string, entity.Envelope) {
		m := map[string]interface{}{"prefix": "test/e/"}
		if since != nil {
			m["since"] = *since
		}
		data, err := ecf.Encode(m)
		if err != nil {
			t.Fatal(err)
		}
		params, _ := entity.NewEntity(types.TypeTreeExtractRequest, cbor.RawMessage(data))
		resp := r.do(t, "extract", params, caller, &types.ResourceTarget{Targets: []string{"test/e/"}}, nil)
		var env entity.Envelope
		if resp.Status != 200 {
			e, _ := types.ErrorDataFromEntity(resp.Result)
			return resp.Status, e.Code, env
		}
		if err := ecf.Decode(resp.Result.Data, &env); err != nil {
			t.Fatal(err)
		}
		return resp.Status, "", env
	}

	st, code, full := extract(nil)
	if st != 200 || len(full.Included) == 0 {
		t.Fatalf("control: extract with no since answered %d %q, %d included", st, code, len(full.Included))
	}
	for name, since := range map[string]hash.Hash{
		"never held":            r.absent.ContentHash,
		"held, bound elsewhere": r.x.ContentHash,
		"a root of the prefix":  aRoot,
	} {
		since := since
		st, code, env := extract(&since)
		if st != 200 {
			t.Errorf("since %s: answered %d %q, want 200 — tree:extract has no since (TREE 4.19 §6.1)", name, st, code)
			continue
		}
		if env.Root.ContentHash != full.Root.ContentHash || len(env.Included) != len(full.Included) {
			t.Errorf("since %s: root %s with %d included, want the full extract's root %s with %d", name,
				env.Root.ContentHash, len(env.Included), full.Root.ContentHash, len(full.Included))
		}
		for h := range full.Included {
			if _, ok := env.Included[h]; !ok {
				t.Errorf("since %s: the closure omits %s, which the extract without since carries", name, h)
			}
		}
	}
}
