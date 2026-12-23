package revision

// Per-file §5, a merge a person asks for (perfile_asked.go), in process on
// the spike's model. Each row names the reading it holds; the wire row is
// validate's rev_pf_asked_merge_decides.

import (
	"context"
	"slices"
	"testing"

	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/tree"
	"go.entitychurch.org/entity-core-go/core/types"
)

// asked is goIn with a per-call value: the version a merge asked for ends on
// (zero where it decided nothing), and what it leaves open.
func (r *pfRig) asked(local, remote hash.Hash, call pfCall) (hash.Hash, []string) {
	r.t.Helper()
	w := newPfWalk(r.cs, r.cache)
	m := w.syncMerge([]hash.Hash{local, remote})
	if w.err != nil {
		r.t.Fatal(w.err)
	}
	v, open := w.askedMerge(m, local, remote, call)
	if w.err != nil {
		r.t.Fatal(w.err)
	}
	return v, open
}

// rawAt is what v's root binds at path, the marker included.
func (r *pfRig) rawAt(v hash.Hash, path string) hash.Hash {
	h, _ := newPfWalk(r.cs, nil).raw(r.entryOf(v).Root, path)
	return h
}

func (r *pfRig) entryOf(v hash.Hash) types.RevisionEntryData {
	r.t.Helper()
	e, ok := loadVersionFromStore(r.cs, v)
	if !ok {
		r.t.Fatalf("version %s not held", v)
	}
	return e
}

// REV-ASKED-MERGE-DECIDES: source-wins takes the remote's write, target-wins
// the local one; each is a writing version on the cover that binds the
// marker at the record, and the sync merge of the same writes going in after
// it reopens nothing.
func TestPerFile_AskedMergeDecides(t *testing.T) {
	r := newPfRig(t)
	base := r.commit(hash.Hash{}, map[string]hash.Hash{"doc": r.ent(map[string]any{"v": 0}), mergeRulePath: r.rule("manual", "")})
	ea, eb := r.ent(map[string]any{"v": "a"}), r.ent(map[string]any{"v": "b"})
	a := r.commit(base, map[string]hash.Hash{"doc": ea})
	b := r.commit(base, map[string]hash.Hash{"doc": eb})
	sync := r.goIn(a, b)
	if r.record(sync, "doc") == nil {
		t.Fatal("rig: the sync merge of two edits records no conflict")
	}
	for _, c := range []struct {
		strategy string
		want     hash.Hash
	}{{"source-wins", eb}, {"target-wins", ea}} {
		v, open := r.asked(a, b, pfCall{strategy: c.strategy})
		if v.IsZero() || len(open) != 0 {
			t.Fatalf("%s: decided nothing (open %v)", c.strategy, open)
		}
		e := r.entryOf(v)
		if e.Derived || !slices.Equal(e.Parents, tree.SortedParents([]hash.Hash{a, b})) {
			t.Fatalf("%s: parents %v derived %v, want the cover, writing", c.strategy, e.Parents, e.Derived)
		}
		if got := r.at(v, "doc"); got != c.want {
			t.Fatalf("%s: doc binds %s, want %s", c.strategy, got, c.want)
		}
		if got := r.rawAt(v, conflictsDir+"doc"); !types.IsDeletionMarker(got) {
			t.Fatalf("%s: .conflicts/doc binds %s, want the marker (§15.2)", c.strategy, got)
		}
		if back := r.goIn(v, sync); back != v {
			t.Fatalf("%s: the sync merge going in after the decision moved the head to %s", c.strategy, back)
		}
	}
}

// PF-ASKED-SIDE, the empty side: every frontier write is reachable from the
// local head, so source-wins has no write to take, and nothing is minted.
func TestPerFile_AskedMergeNoSideStaysOpen(t *testing.T) {
	r := newPfRig(t)
	base := r.commit(hash.Hash{}, map[string]hash.Hash{"doc": r.ent(map[string]any{"v": 0}), mergeRulePath: r.rule("manual", "")})
	a := r.commit(base, map[string]hash.Hash{"doc": r.ent(map[string]any{"v": "a"})})
	b := r.commit(base, map[string]hash.Hash{"doc": r.ent(map[string]any{"v": "b"})})
	local := r.goIn(a, b) // holds both writes, doc open
	c := r.commit(base, map[string]hash.Hash{"q": r.ent(map[string]any{"q": 1})})
	v, open := r.asked(local, c, pfCall{strategy: "source-wins"})
	if !v.IsZero() || !slices.Equal(open, []string{"doc"}) {
		t.Fatalf("source-wins with no remote-side write at doc: version %s, open %v; want none, [doc]", v, open)
	}
}

// PF-ASKED-SIDE, several entities: the remote side's writes at doc bind two
// entities, so there is no one write to take.
func TestPerFile_AskedMergeTwoOnTheSideStaysOpen(t *testing.T) {
	r := newPfRig(t)
	base := r.commit(hash.Hash{}, map[string]hash.Hash{"doc": r.ent(map[string]any{"v": 0}), mergeRulePath: r.rule("manual", "")})
	a := r.commit(base, map[string]hash.Hash{"doc": r.ent(map[string]any{"v": "a"})})
	b := r.commit(base, map[string]hash.Hash{"doc": r.ent(map[string]any{"v": "b"})})
	c := r.commit(base, map[string]hash.Hash{"doc": r.ent(map[string]any{"v": "c"})})
	remote := r.goIn(b, c)
	v, open := r.asked(a, remote, pfCall{strategy: "source-wins"})
	if !v.IsZero() || !slices.Equal(open, []string{"doc"}) {
		t.Fatalf("source-wins over two remote-side entities: version %s, open %v; want none, [doc]", v, open)
	}
}

// PF-ASKED-OTHER-VALUES: a per-call deletion_resolution outranks the rule
// record's; where it decides without a record, the decision is a write.
func TestPerFile_AskedMergeOtherValueDecides(t *testing.T) {
	r := newPfRig(t)
	base := r.commit(hash.Hash{}, map[string]hash.Hash{"doc": r.ent(map[string]any{"v": 0}), mergeRulePath: r.rule("manual", "three-way-fallthrough")})
	d := r.commit(base, map[string]hash.Hash{"doc": {}})
	e := r.commit(base, map[string]hash.Hash{"doc": r.ent(map[string]any{"v": "e"})})
	if r.record(r.goIn(d, e), "doc") == nil {
		t.Fatal("rig: under manual + three-way-fallthrough a delete against an edit records no conflict")
	}
	v, open := r.asked(d, e, pfCall{deletion: "deletion-wins"})
	if v.IsZero() || len(open) != 0 {
		t.Fatalf("a per-call deletion-wins decided nothing (open %v)", open)
	}
	if got := r.rawAt(v, "doc"); !types.IsDeletionMarker(got) {
		t.Fatalf("doc binds %s, want the marker (deletion-wins)", got)
	}
	if got := r.rawAt(v, conflictsDir+"doc"); !types.IsDeletionMarker(got) {
		t.Fatalf(".conflicts/doc binds %s, want the marker", got)
	}
	// A value under which the rule still leaves a record decides nothing.
	if v, open := r.asked(d, e, pfCall{strategy: "manual"}); !v.IsZero() || !slices.Equal(open, []string{"doc"}) {
		t.Fatalf("a per-call manual: version %s, open %v; want none, [doc]", v, open)
	}
}

// PF-ASKED-COPIES: a decided unit's kept copies end with its record.
func TestPerFile_AskedMergeEndsTheCopies(t *testing.T) {
	r := newPfRig(t)
	base := r.commit(hash.Hash{}, map[string]hash.Hash{"doc": r.ent(map[string]any{"v": 0}), mergeRulePath: r.rule("keep-both", "")})
	ea, eb := r.ent(map[string]any{"v": "a"}), r.ent(map[string]any{"v": "b"})
	a := r.commit(base, map[string]hash.Hash{"doc": ea})
	b := r.commit(base, map[string]hash.Hash{"doc": eb})
	sync := r.goIn(a, b)
	var copies []string
	for _, e := range []hash.Hash{ea, eb} {
		if c := keepBothName("doc", e); !r.at(sync, c).IsZero() {
			copies = append(copies, c)
		}
	}
	if len(copies) != 1 {
		t.Fatalf("rig: keep-both shows %d copies, want 1", len(copies))
	}
	v, _ := r.asked(a, b, pfCall{strategy: "source-wins"})
	if v.IsZero() {
		t.Fatal("source-wins decided nothing")
	}
	e := r.entryOf(v)
	if _, found := newPfWalk(r.cs, nil).raw(e.Root, copies[0]); found {
		t.Fatalf("the decided unit's copy %s is still bound", copies[0])
	}
	if got := r.at(v, "doc"); got != eb {
		t.Fatalf("doc binds %s, want the remote's %s", got, eb)
	}
}

// §5's side is the writes reachable from one head AND NOT the other: a write
// both heads hold is no one's side. Local holds a and has gone on; remote
// holds a and b. source-wins takes b alone; read without the "not", it sees
// two entities and leaves doc open.
func TestPerFile_AskedMergeSideIsWhatOnlyOneHeadHolds(t *testing.T) {
	r := newPfRig(t)
	base := r.commit(hash.Hash{}, map[string]hash.Hash{"doc": r.ent(map[string]any{"v": 0}), mergeRulePath: r.rule("manual", "")})
	eb := r.ent(map[string]any{"v": "b"})
	a := r.commit(base, map[string]hash.Hash{"doc": r.ent(map[string]any{"v": "a"})})
	b := r.commit(base, map[string]hash.Hash{"doc": eb})
	remote := r.goIn(a, b)
	local := r.commit(a, map[string]hash.Hash{"q": r.ent(map[string]any{"q": 1})})
	v, open := r.asked(local, remote, pfCall{strategy: "source-wins"})
	if v.IsZero() || len(open) != 0 {
		t.Fatalf("source-wins where only b is the remote's side decided nothing (open %v)", open)
	}
	if got := r.at(v, "doc"); got != eb {
		t.Fatalf("doc binds %s, want b's %s", got, eb)
	}
}

// §5 on a one-member cover (rust -18-a §1): the local head a is behind a
// writing version c that carries doc open between a's write and b's. The
// sync merge is the fast-forward to c, and it leaves doc open; source-wins
// takes b's write, the one reachable from c and not from a, in a writing
// version whose parent is c. target-wins has no write of its own side (a's
// is reachable from c), so nothing is minted and the answer is the
// fast-forward's. Through the merge operation. Red under mut_pfaskedtwoonly
// (go before rust -18-a: a one-member cover decided nothing).
func TestPerFile_AskedMergeDecidesOnAFastForward(t *testing.T) {
	needSpike(t)
	for _, c := range []struct {
		strategy string
		decides  bool
	}{{"source-wins", true}, {"target-wins", false}} {
		t.Run(c.strategy, func(t *testing.T) {
			o := newPfOne(t)
			base := o.commit(hash.Hash{}, map[string]hash.Hash{"doc": o.ent(map[string]any{"v": 0}), mergeRulePath: o.rule("manual", "")})
			eb := o.ent(map[string]any{"v": "b"})
			a := o.commit(base, map[string]hash.Hash{"doc": o.ent(map[string]any{"v": "a"})})
			b := o.commit(base, map[string]hash.Hash{"doc": eb})
			remote := o.commit(o.goIn(a, b), map[string]hash.Hash{"q": o.ent(map[string]any{"q": 1})})
			if o.record(remote, "doc") == nil {
				t.Fatal("rig: the remote does not carry doc open")
			}
			o.checkout(a)
			if err := o.hctx.LocationIndex.Set(tagListPrefix(testPH(o.hctx, "data/"))+"remote", remote); err != nil {
				t.Fatal(err)
			}
			resp, err := o.h.Handle(context.Background(), makeRequest(t, o.hctx, "merge",
				types.RevisionMergeParamsData{Prefix: "data/", RemoteVersion: remote, Strategy: c.strategy}))
			if err != nil || resp.Status != 200 {
				t.Fatalf("merge: %v %v", resp, err)
			}
			head, _ := o.hctx.LocationIndex.Get(headPath(testPH(o.hctx, "data/")))
			if !c.decides {
				if head != remote {
					t.Fatalf("nothing to decide: head %s, want the fast-forward to %s", head, remote)
				}
				return
			}
			e := o.entryOf(head)
			if head == remote || e.Derived || !slices.Equal(e.Parents, []hash.Hash{remote}) {
				t.Fatalf("head %s parents %v derived %v: want a writing version whose one parent is the remote", head, e.Parents, e.Derived)
			}
			if o.at(head, "doc") != eb {
				t.Fatal("source-wins did not take the write only the remote reaches")
			}
			if !types.IsDeletionMarker(o.rawAt(head, conflictsDir+"doc")) {
				t.Fatal(".conflicts/doc does not bind the marker (§15.2)")
			}
		})
	}
}
