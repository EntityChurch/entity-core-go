package revision

// Per-file §4: `resolve` does one of a person's writes in one act, over the
// record the live tree transcribes (§11.2). The peer-local store is retired
// (§6.1). py found go's per-file resolve still reading it (py -18-a P-18a-2).

import (
	"context"
	"testing"

	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
)

func (o *pfOne) resolve(path string, resolved *hash.Hash) (uint, string, uint64) {
	o.t.Helper()
	p := types.RevisionResolveParamsData{Prefix: "data/", Path: path, Resolved: resolved}
	resp, err := o.h.Handle(context.Background(), makeRequest(o.t, o.hctx, "resolve", p))
	if err != nil {
		o.t.Fatal(err)
	}
	if resp.Status != 200 {
		return resp.Status, errCode(o.t, resp), 0
	}
	res, err := types.RevisionResolveResultDataFromEntity(resp.Result)
	if err != nil {
		o.t.Fatal(err)
	}
	return 200, "", res.RemainingConflicts
}

func (o *pfOne) conflicts() uint64 {
	o.t.Helper()
	resp, err := o.h.Handle(context.Background(), makeRequest(o.t, o.hctx, "status", types.RevisionStatusParamsData{Prefix: "data/"}))
	if err != nil || resp.Status != 200 {
		o.t.Fatalf("status: %v %v", resp, err)
	}
	st, err := types.RevisionStatusDataFromEntity(resp.Result)
	if err != nil {
		o.t.Fatal(err)
	}
	return st.Conflicts
}

func (o *pfOne) commitLive() hash.Hash {
	o.t.Helper()
	resp, err := o.h.Handle(context.Background(), makeRequest(o.t, o.hctx, "commit", types.RevisionCommitParamsData{Prefix: "data/"}))
	if err != nil || resp.Status != 200 {
		o.t.Fatalf("commit: %v %v", resp, err)
	}
	head, _ := o.hctx.LocationIndex.Get(headPath(testPH(o.hctx, "data/")))
	return head
}

func (o *pfOne) live(rel string) (hash.Hash, bool) {
	return o.hctx.LocationIndex.Get(resolvePrefix("data/", string(o.hctx.LocalPeerID)) + rel)
}

// Take the other one: a keep-both merge leaves doc open with b's entity kept
// beside. resolve names the kept copy's entity: doc binds it, the record and
// the copy are unbound, and the next commit closes the conflict with the
// marker at .conflicts/doc (§13.2). A hash bound at neither doc nor a kept
// copy is not admitted, and a second resolve finds no conflict. Red under
// mut_pfresolveretired (resolve and status read the retired store: 404
// no_conflict, and status counts none).
func TestPerFile_ResolveWritesTheUnitInOneAct(t *testing.T) {
	needSpike(t)
	o := newPfOne(t)
	other := o.ent(map[string]any{"elsewhere": 1})
	base := o.commit(hash.Hash{}, map[string]hash.Hash{"doc": o.ent(map[string]any{"v": 0}), "q": other, mergeRulePath: o.rule("keep-both", "")})
	ea, eb := o.ent(map[string]any{"v": "a"}), o.ent(map[string]any{"v": "b"})
	a := o.commit(base, map[string]hash.Hash{"doc": ea})
	b := o.commit(base, map[string]hash.Hash{"doc": eb})
	o.checkout(a)
	if _, w, c := o.merge(b, false); w != "merged_with_conflicts" || len(c) != 1 || c[0] != "doc" {
		t.Fatalf("rig: %s %v, want merged_with_conflicts [doc]", w, c)
	}
	rec, ok := o.live(conflictsDir + "doc")
	if !ok {
		t.Fatal("rig: the merge left no record in the live tree")
	}
	shown, _ := o.live("doc")
	kept := ea
	if shown == ea {
		kept = eb
	}
	if h, ok := o.live(keepBothName("doc", kept)); !ok || h != kept {
		t.Fatal("rig: keep-both kept no copy in the live tree")
	}

	if n := o.conflicts(); n != 1 {
		t.Fatalf("status counts %d conflicts after the merge, want 1", n)
	}
	if st, code, _ := o.resolve("doc", &other); st != 404 || code != "resolved_not_found" {
		t.Fatalf("a hash bound at neither doc nor a kept copy: %d %s, want 404 resolved_not_found", st, code)
	}
	// A principal that may resolve but not `get` the copy is not admitted
	// by it (A-67 §1's row, read over the unit).
	noGet, err := types.CapabilityTokenData{Grants: []types.GrantEntry{{
		Handlers:   types.CapabilityScope{Include: []string{"system/revision"}},
		Operations: types.CapabilityScope{Include: []string{"*"}},
		Resources:  types.CapabilityScope{Include: []string{"data/*"}},
	}}, CreatedAt: 1001}.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	own := o.hctx.CallerCapability
	o.hctx.CallerCapability = noGet
	if st, code, _ := o.resolve("doc", &kept); st != 404 || code != "resolved_not_found" {
		t.Fatalf("the kept copy's hash, without get: %d %s, want 404 resolved_not_found", st, code)
	}
	// status answers per path (A-67 §15.3): a reader of data/ that may not
	// get data/doc is not told doc is in conflict.
	partial, err := types.CapabilityTokenData{Grants: []types.GrantEntry{{
		Handlers:   types.CapabilityScope{Include: []string{"system/revision"}},
		Operations: types.CapabilityScope{Include: []string{"*"}},
		Resources:  types.CapabilityScope{Include: []string{"data/*"}},
	}, {
		Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
		Operations: types.CapabilityScope{Include: []string{"get"}},
		Resources:  types.CapabilityScope{Include: []string{"data/*"}, Exclude: []string{"data/doc"}},
	}}, CreatedAt: 1002}.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	o.hctx.CallerCapability = partial
	if n := o.conflicts(); n != 0 {
		t.Fatalf("status for a principal that may not get doc counts %d conflicts, want 0", n)
	}
	o.hctx.CallerCapability = own

	st, code, remaining := o.resolve("doc", &kept)
	if st != 200 {
		t.Fatalf("resolve to the kept copy: %d %s, want 200", st, code)
	}
	if remaining != 0 || o.conflicts() != 0 {
		t.Fatalf("remaining_conflicts %d, status %d, want 0 and 0", remaining, o.conflicts())
	}
	if h, _ := o.live("doc"); h != kept {
		t.Fatal("doc does not bind the entity resolve named")
	}
	if _, ok := o.live(conflictsDir + "doc"); ok {
		t.Fatal("the record is still in the live tree")
	}
	if _, ok := o.live(keepBothName("doc", kept)); ok {
		t.Fatal("the kept copy is still in the live tree")
	}
	if !o.cs.Has(rec) {
		t.Fatal("the record's entity left the store: versions bind it")
	}

	head := o.commitLive()
	if o.at(head, "doc") != kept {
		t.Fatal("the next version does not bind the resolution at doc")
	}
	if o.record(head, "doc") != nil {
		t.Fatal("the next version still records the conflict")
	}
	if !o.at(head, keepBothName("doc", kept)).IsZero() {
		t.Fatal("the next version still binds the kept copy")
	}
	if st, code, _ := o.resolve("doc", nil); st != 404 || code != "no_conflict" {
		t.Fatalf("a second resolve: %d %s, want 404 no_conflict", st, code)
	}
}

// Accept by unbinding: resolve with no entity unbinds doc and the unit. The
// next version binds the marker at doc, and records nothing.
func TestPerFile_ResolveWithNoEntityUnbinds(t *testing.T) {
	needSpike(t)
	o := newPfOne(t)
	base := o.commit(hash.Hash{}, map[string]hash.Hash{"doc": o.ent(map[string]any{"v": 0}), mergeRulePath: o.rule("manual", "")})
	a := o.commit(base, map[string]hash.Hash{"doc": o.ent(map[string]any{"v": "a"})})
	b := o.commit(base, map[string]hash.Hash{"doc": o.ent(map[string]any{"v": "b"})})
	o.checkout(a)
	if _, w, _ := o.merge(b, false); w != "merged_with_conflicts" {
		t.Fatalf("rig: %s, want merged_with_conflicts", w)
	}
	if st, code, _ := o.resolve("doc", nil); st != 200 {
		t.Fatalf("resolve, no entity: %d %s", st, code)
	}
	if _, ok := o.live("doc"); ok {
		t.Fatal("doc is still bound")
	}
	head := o.commitLive()
	if !o.at(head, "doc").IsZero() || o.record(head, "doc") != nil {
		t.Fatal("the next version binds doc or still records the conflict")
	}
}
