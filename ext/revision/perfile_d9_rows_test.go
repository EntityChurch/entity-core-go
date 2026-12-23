package revision

// Per-file DRAFT 9 §16.1, through the merge operation: the word a merge
// answers, and its dry run's, count only the conflicts it computes.

import (
	"context"
	"slices"
	"testing"

	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/tree"
	"go.entitychurch.org/entity-core-go/core/types"
)

// pfOne is one peer's handler over a rig on its own store, with the live
// tree under data/ bound as the head v.
type pfOne struct {
	*pfRig
	h    *Handler
	hctx *handler.HandlerContext
}

func newPfOne(t *testing.T) *pfOne {
	t.Helper()
	hctx := newTestContext()
	cs, ok := hctx.Store.(*store.MemoryContentStore)
	if !ok {
		t.Fatal("rig: the store is not a memory store")
	}
	return &pfOne{pfRig: &pfRig{t: t, cs: cs, cache: &pfCache{base: map[hash.Hash]hash.Hash{}, checked: map[hash.Hash]bool{}}}, h: NewHandler(), hctx: hctx}
}

func (o *pfOne) checkout(v hash.Hash) {
	o.t.Helper()
	ph := testPH(o.hctx, "data/")
	all, err := tree.CollectAllBindings(o.cs, o.entryOf(v).Root, "")
	if err != nil {
		o.t.Fatal(err)
	}
	for k, h := range all {
		if err := o.hctx.LocationIndex.Set(resolvePrefix("data/", string(o.hctx.LocalPeerID))+k, h); err != nil {
			o.t.Fatal(err)
		}
	}
	if err := o.hctx.LocationIndex.Set(headPath(ph), v); err != nil {
		o.t.Fatal(err)
	}
}

// merge answers the word and the paths a merge of remote names.
func (o *pfOne) merge(remote hash.Hash, dry bool) (uint, string, []string) {
	o.t.Helper()
	// A tag reaches remote, so the merge admits it as a version this peer reads.
	if err := o.hctx.LocationIndex.Set(tagListPrefix(testPH(o.hctx, "data/"))+"remote", remote); err != nil {
		o.t.Fatal(err)
	}
	p := types.RevisionMergeParamsData{Prefix: "data/", RemoteVersion: remote}
	if dry {
		p.DryRun = &dry
	}
	resp, err := o.h.Handle(context.Background(), makeRequest(o.t, o.hctx, "merge", p))
	if err != nil {
		o.t.Fatal(err)
	}
	if resp.Status != 200 {
		return resp.Status, errCode(o.t, resp), nil
	}
	res, err := types.RevisionMergeResultDataFromEntity(resp.Result)
	if err != nil {
		o.t.Fatal(err)
	}
	return resp.Status, res.Status, res.Conflicts
}

// §16.1: a merge whose version holds a conflict open at a path it computes
// answers merged_with_conflicts naming it, and its dry run would_conflict;
// a conflict every member already records is inherited and not counted, and
// .conflicts/ still shows it. Red under mut_pfwordinherited (the inherited
// conflict counted: what go answered before DRAFT 9, and rust by reading).
func TestPerFile_D9_TheWordCountsWhatTheMergeComputes(t *testing.T) {
	needSpike(t)
	o := newPfOne(t)
	base := o.commit(hash.Hash{}, map[string]hash.Hash{"doc": o.ent(map[string]any{"v": 0}), mergeRulePath: o.rule("manual", "")})
	a := o.commit(base, map[string]hash.Hash{"doc": o.ent(map[string]any{"v": "a"})})
	b := o.commit(base, map[string]hash.Hash{"doc": o.ent(map[string]any{"v": "b"})})

	// Computed: the members differ at doc.
	o.checkout(a)
	if _, w, c := o.merge(b, true); w != "would_conflict" || !slices.Equal(c, []string{"doc"}) {
		t.Fatalf("dry run, edit against edit: %s %v, want would_conflict [doc]", w, c)
	}
	if _, w, c := o.merge(b, false); w != "merged_with_conflicts" || !slices.Equal(c, []string{"doc"}) {
		t.Fatalf("edit against edit: %s %v, want merged_with_conflicts [doc]", w, c)
	}

	// Inherited: both members carry the one open record at doc.
	s := o.goIn(a, b)
	if o.record(s, "doc") == nil {
		t.Fatal("rig: the sync merge of two edits records no conflict")
	}
	c := o.commit(s, map[string]hash.Hash{"q": o.ent(map[string]any{"q": 1})})
	d := o.commit(s, map[string]hash.Hash{"r": o.ent(map[string]any{"r": 1})})
	o.checkout(c)
	if _, w, n := o.merge(d, true); w != "would_merge" || len(n) != 0 {
		t.Fatalf("dry run over an inherited conflict: %s %v, want would_merge and nothing named", w, n)
	}
	_, w, n := o.merge(d, false)
	if w != "merged" || len(n) != 0 {
		t.Fatalf("a merge over an inherited conflict: %s %v, want merged and nothing named (§16.1)", w, n)
	}
	head, _ := o.hctx.LocationIndex.Get(headPath(testPH(o.hctx, "data/")))
	if o.record(head, "doc") == nil {
		t.Fatal("the inherited conflict is gone from .conflicts/: the word, not the version, was to leave it out")
	}
}

// §16.1: a dry run answers by the merge's own test, so what the merge
// refuses the dry run refuses. A remote whose derived version does not
// recompute is 409 derived_mismatch either way (§9.2). Red under
// mut_pfdryrun321 (the dry run answered by 3.21's merge, which checks no
// mark).
func TestPerFile_D9_ADryRunIsTheMergesTest(t *testing.T) {
	needSpike(t)
	o := newPfOne(t)
	base := o.commit(hash.Hash{}, map[string]hash.Hash{"p": o.ent(map[string]any{"p": 0})})
	a := o.commit(base, map[string]hash.Hash{"a": o.ent(map[string]any{"a": 1})})
	b := o.commit(base, map[string]hash.Hash{"b": o.ent(map[string]any{"b": 1})})
	c := o.commit(base, map[string]hash.Hash{"c": o.ent(map[string]any{"c": 1})})
	forged := o.version(o.root(map[string]hash.Hash{"p": o.ent(map[string]any{"p": "forged"})}), true, tree.SortedParents([]hash.Hash{a, b})...)
	o.checkout(c)
	for _, dry := range []bool{true, false} {
		if st, code, _ := o.merge(forged, dry); st != 409 || code != "derived_mismatch" {
			t.Fatalf("dry=%v: a derived version that does not recompute answered %d %s, want 409 derived_mismatch", dry, st, code)
		}
	}
}

// §9.2's durable mark (checkMarks): written only for a version that passed,
// and never by a dry run. A forged derived version leaves no mark at either;
// a sound history going in is marked by the written merge alone.
func TestPerFile_ACheckMarkIsWrittenOnlyForAPassAndNeverByADryRun(t *testing.T) {
	needSpike(t)
	o := newPfOne(t)
	ph := testPH(o.hctx, "data/")
	marked := func(v hash.Hash) bool {
		h, ok := o.hctx.LocationIndex.Get(checkedPath(ph, v))
		return ok && h == v
	}
	base := o.commit(hash.Hash{}, map[string]hash.Hash{"p": o.ent(map[string]any{"p": 0})})
	a := o.commit(base, map[string]hash.Hash{"a": o.ent(map[string]any{"a": 1})})
	b := o.commit(base, map[string]hash.Hash{"b": o.ent(map[string]any{"b": 1})})
	c := o.commit(base, map[string]hash.Hash{"c": o.ent(map[string]any{"c": 1})})

	forged := o.version(o.root(map[string]hash.Hash{"p": o.ent(map[string]any{"p": "forged"})}), true, tree.SortedParents([]hash.Hash{a, b})...)
	o.checkout(c)
	for _, dry := range []bool{true, false} {
		if st, _, _ := o.merge(forged, dry); st != 409 {
			t.Fatalf("rig: dry=%v: the forged version answered %d", dry, st)
		}
	}
	if marked(forged) {
		t.Fatal("a derived version that does not recompute is marked checked")
	}

	sound := o.goIn(a, b)
	o.checkout(c)
	if _, w, _ := o.merge(sound, true); w != "would_merge" {
		t.Fatalf("rig: dry run of a sound derived version: %s", w)
	}
	if marked(sound) {
		t.Fatal("a dry run wrote a check mark")
	}
	o.checkout(c)
	if st, _, _ := o.merge(sound, false); st != 200 {
		t.Fatalf("rig: the written merge answered %d", st)
	}
	if !marked(sound) {
		t.Fatal("a derived version that went in and passed is not marked checked")
	}
}
