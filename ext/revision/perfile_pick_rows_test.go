package revision

// Per-file DRAFT 10 §18.3: a pick is a person's write, and leaves nothing
// open. cherry-pick and revert mint one writing version or none, bind no
// record and write no kept copy; where the caller must decide, its per-call
// strategy decides, or the pick answers undecided and writes nothing.

import (
	"context"
	"testing"

	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
)

type pickAnswer struct {
	status    uint
	code      string
	word      string
	version   hash.Hash
	conflicts []string
}

// pick runs cherry-pick or revert of v with strategy ("" for none).
func (o *pfOne) pick(op string, v hash.Hash, strategy string) pickAnswer {
	o.t.Helper()
	if err := o.hctx.LocationIndex.Set(tagListPrefix(testPH(o.hctx, "data/"))+"picked", v); err != nil {
		o.t.Fatal(err)
	}
	var p any = types.RevisionCherryPickParamsData{Prefix: "data/", Version: v, Strategy: strategy}
	if op == "revert" {
		p = types.RevisionRevertParamsData{Prefix: "data/", Version: v, Strategy: strategy}
	}
	resp, err := o.h.Handle(context.Background(), makeRequest(o.t, o.hctx, op, p))
	if err != nil {
		o.t.Fatal(err)
	}
	if resp.Status != 200 {
		return pickAnswer{status: resp.Status, code: errCode(o.t, resp)}
	}
	if op == "revert" {
		r, err := types.RevisionRevertResultDataFromEntity(resp.Result)
		if err != nil {
			o.t.Fatal(err)
		}
		return pickAnswer{status: 200, word: r.Status, version: r.Version, conflicts: r.Conflicts}
	}
	r, err := types.RevisionCherryPickResultDataFromEntity(resp.Result)
	if err != nil {
		o.t.Fatal(err)
	}
	return pickAnswer{status: 200, word: r.Status, version: r.Version, conflicts: r.Conflicts}
}

func (o *pfOne) head() hash.Hash {
	h, _ := o.hctx.LocationIndex.Get(headPath(testPH(o.hctx, "data/")))
	return h
}

// noStoreRecords fails if the retired peer-local store holds anything.
func (o *pfOne) noStoreRecords(what string) {
	o.t.Helper()
	if n := o.hctx.LocationIndex.LenPrefix("system/revision/" + testPH(o.hctx, "data/") + "/conflicts/"); n != 0 {
		o.t.Fatalf("%s: %d conflicts in system/revision/{H}/conflicts/, the retired store", what, n)
	}
}

// REV-PICK-DECIDES-OR-WRITES-NOTHING. The picked change wrote doc, and the
// local head has since written doc differently. With no strategy: undecided
// naming doc, no version, head unmoved, no record anywhere. source-wins binds
// what the pick applies, target-wins leaves the head's binding, and neither
// binds a record. The same for revert. A path only the pick wrote needs no
// decision.
func TestPerFile_RevPickDecidesOrWritesNothing(t *testing.T) {
	needSpike(t)
	type rig struct {
		o              *pfOne
		picked         hash.Hash
		applies, local hash.Hash // what the pick binds at doc; what the head binds
	}
	setups := map[string]func(t *testing.T) rig{
		"cherry-pick": func(t *testing.T) rig {
			o := newPfOne(t)
			v0, vc, vl := o.ent(map[string]any{"v": 0}), o.ent(map[string]any{"v": "c"}), o.ent(map[string]any{"v": "l"})
			base := o.commit(hash.Hash{}, map[string]hash.Hash{"doc": v0, mergeRulePath: o.rule("keep-both", "")})
			c := o.commit(base, map[string]hash.Hash{"doc": vc})
			o.checkout(o.commit(base, map[string]hash.Hash{"doc": vl}))
			return rig{o, c, vc, vl}
		},
		"revert": func(t *testing.T) rig {
			o := newPfOne(t)
			v0, vc, vl := o.ent(map[string]any{"v": 0}), o.ent(map[string]any{"v": "c"}), o.ent(map[string]any{"v": "l"})
			base := o.commit(hash.Hash{}, map[string]hash.Hash{"doc": v0, mergeRulePath: o.rule("keep-both", "")})
			c := o.commit(base, map[string]hash.Hash{"doc": vc})
			o.checkout(o.commit(c, map[string]hash.Hash{"doc": vl}))
			return rig{o, c, v0, vl}
		},
	}
	for op, setup := range setups {
		t.Run(op+"/none", func(t *testing.T) {
			r := setup(t)
			before := r.o.head()
			a := r.o.pick(op, r.picked, "")
			if a.status != 200 || a.word != "undecided" || len(a.conflicts) != 1 || a.conflicts[0] != "doc" {
				t.Fatalf("%d %s %s %v, want 200 undecided [doc]", a.status, a.code, a.word, a.conflicts)
			}
			if !a.version.IsZero() {
				t.Fatal("undecided carries a version")
			}
			if r.o.head() != before {
				t.Fatal("undecided moved head")
			}
			if h, _ := r.o.live("doc"); h != r.local {
				t.Fatal("undecided wrote doc")
			}
			if _, ok := r.o.live(conflictsDir + "doc"); ok {
				t.Fatal("undecided bound a record under .conflicts/")
			}
			r.o.noStoreRecords("undecided")
		})
		for _, s := range []string{"source-wins", "target-wins"} {
			t.Run(op+"/"+s, func(t *testing.T) {
				r := setup(t)
				before := r.o.head()
				a := r.o.pick(op, r.picked, s)
				want := r.applies
				if s == "target-wins" {
					// DRAFT 11 §19.5 (py P-18d-1): target-wins decides the
					// only changed path, so the pick writes nothing and
					// mints nothing.
					applied := map[string]string{"cherry-pick": "cherry_picked", "revert": "reverted"}[op]
					if a.status != 200 || a.word != applied || !a.version.IsZero() || len(a.conflicts) != 0 {
						t.Fatalf("%d %s %s %v version %s, want 200 %s, no version and no conflicts", a.status, a.code, a.word, a.conflicts, a.version, applied)
					}
					if r.o.head() != before {
						t.Fatal("target-wins wrote nothing and still moved head")
					}
					if h, _ := r.o.live("doc"); h != r.local {
						t.Fatal("target-wins moved doc")
					}
					r.o.noStoreRecords(s)
					return
				}
				if a.status != 200 || a.version.IsZero() || len(a.conflicts) != 0 {
					t.Fatalf("%d %s %s %v, want 200 with a version and no conflicts", a.status, a.code, a.word, a.conflicts)
				}
				if h, _ := r.o.live("doc"); h != want {
					t.Fatalf("%s: doc does not bind what it decides", s)
				}
				if r.o.at(a.version, "doc") != want {
					t.Fatalf("%s: the version does not bind what it decides at doc", s)
				}
				if r.o.record(a.version, "doc") != nil {
					t.Fatal("the pick's version binds a record")
				}
				if _, ok := r.o.live(conflictsDir + "doc"); ok {
					t.Fatal("the pick bound a record in the live tree")
				}
				r.o.noStoreRecords(s)
			})
		}
	}

	t.Run("cherry-pick/clean", func(t *testing.T) {
		o := newPfOne(t)
		v0, vn := o.ent(map[string]any{"v": 0}), o.ent(map[string]any{"v": "n"})
		base := o.commit(hash.Hash{}, map[string]hash.Hash{"doc": v0})
		c := o.commit(base, map[string]hash.Hash{"new": vn})
		o.checkout(o.commit(base, map[string]hash.Hash{"doc": o.ent(map[string]any{"v": "l"})}))
		a := o.pick("cherry-pick", c, "")
		if a.status != 200 || a.word != "cherry_picked" || a.version.IsZero() {
			t.Fatalf("%d %s %s, want 200 cherry_picked with a version", a.status, a.code, a.word)
		}
		if h, _ := o.live("new"); h != vn {
			t.Fatal("a path only the pick wrote was not applied")
		}
	})

	t.Run("invalid", func(t *testing.T) {
		r := setups["cherry-pick"](t)
		for _, s := range []string{"keep-both", "manual", "caller-perspective", "nonsense"} {
			if a := r.o.pick("cherry-pick", r.picked, s); a.status != 400 || a.code != "invalid_strategy" {
				t.Fatalf("strategy %q: %d %s, want 400 invalid_strategy", s, a.status, a.code)
			}
		}
	})
}

// REV-PICK-OVER-AN-OPEN-CONFLICT. The local head holds doc open. A pick of a
// change to doc: with no strategy, undecided; source-wins writes the unit,
// and the next reader sees no conflict at doc; target-wins leaves doc open.
// The second arm picks a change whose ancestor binds what the head shows, so
// the open conflict alone is what makes the path need a decision.
func TestPerFile_RevPickOverAnOpenConflict(t *testing.T) {
	needSpike(t)
	setup := func(t *testing.T) (o *pfOne, offBase, offHead, vc hash.Hash) {
		o = newPfOne(t)
		base := o.commit(hash.Hash{}, map[string]hash.Hash{"doc": o.ent(map[string]any{"v": 0}), mergeRulePath: o.rule("keep-both", "")})
		a := o.commit(base, map[string]hash.Hash{"doc": o.ent(map[string]any{"v": "a"})})
		b := o.commit(base, map[string]hash.Hash{"doc": o.ent(map[string]any{"v": "b"})})
		vc = o.ent(map[string]any{"v": "c"})
		offBase = o.commit(base, map[string]hash.Hash{"doc": vc})
		o.checkout(a)
		if _, w, _ := o.merge(b, false); w != "merged_with_conflicts" {
			t.Fatalf("rig: %s, want merged_with_conflicts", w)
		}
		if o.record(o.head(), "doc") == nil {
			t.Fatal("rig: the merge's version records no conflict at doc")
		}
		offHead = o.commit(o.head(), map[string]hash.Hash{"doc": vc})
		return o, offBase, offHead, vc
	}
	for _, arm := range []string{"off-base", "off-head"} {
		pickOf := func(offBase, offHead hash.Hash) hash.Hash {
			if arm == "off-head" {
				return offHead
			}
			return offBase
		}
		t.Run(arm+"/none", func(t *testing.T) {
			o, ob, oh, _ := setup(t)
			before := o.head()
			a := o.pick("cherry-pick", pickOf(ob, oh), "")
			if a.status != 200 || a.word != "undecided" || len(a.conflicts) != 1 || a.conflicts[0] != "doc" {
				t.Fatalf("%d %s %s %v, want 200 undecided [doc]", a.status, a.code, a.word, a.conflicts)
			}
			if o.head() != before {
				t.Fatal("undecided moved head")
			}
			if _, ok := o.live(conflictsDir + "doc"); !ok {
				t.Fatal("undecided closed the open conflict")
			}
		})
		t.Run(arm+"/source-wins", func(t *testing.T) {
			o, ob, oh, vc := setup(t)
			var copies []string
			if rec := o.record(o.head(), "doc"); rec != nil {
				for _, m := range rec.Frontier {
					if c := keepBothName("doc", m.Entity); !m.Entity.IsZero() && m.Entity != rec.Shown && o.at(o.head(), c) == m.Entity {
						copies = append(copies, c)
					}
				}
			}
			if len(copies) == 0 {
				t.Fatal("rig: the open unit at doc has no kept copy, so this arm proves nothing about copies")
			}
			a := o.pick("cherry-pick", pickOf(ob, oh), "source-wins")
			if a.status != 200 || a.version.IsZero() {
				t.Fatalf("%d %s %s, want 200 with a version", a.status, a.code, a.word)
			}
			if o.at(a.version, "doc") != vc {
				t.Fatal("source-wins: doc does not bind the picked entity")
			}
			if o.record(a.version, "doc") != nil {
				t.Fatal("source-wins wrote the unit, and its version still records the conflict")
			}
			if _, ok := o.live(conflictsDir + "doc"); ok {
				t.Fatal("source-wins: the record is still in the live tree")
			}
			if n := o.conflicts(); n != 0 {
				t.Fatalf("status counts %d conflicts after source-wins, want 0", n)
			}
			// The pick closed the unit; its kept copies end with it, as an
			// asked merge's do (§11.3, PF-ASKED-COPIES; rust PF-PICK-COPIES).
			for _, c := range copies {
				if !o.at(a.version, c).IsZero() {
					t.Fatalf("source-wins closed the unit at doc and its version still binds the kept copy %s", c)
				}
				if _, ok := o.live(c); ok {
					t.Fatalf("source-wins closed the unit at doc and the live tree still holds the kept copy %s", c)
				}
			}
		})
		t.Run(arm+"/target-wins", func(t *testing.T) {
			o, ob, oh, _ := setup(t)
			shown, _ := o.live("doc")
			before := o.head()
			a := o.pick("cherry-pick", pickOf(ob, oh), "target-wins")
			// DRAFT 11 §19.5 (py P-18d-1): the only changed path is decided
			// target-wins, so nothing is written and nothing is minted.
			if a.status != 200 || a.word != "cherry_picked" || !a.version.IsZero() {
				t.Fatalf("%d %s %s version %s, want 200 cherry_picked and no version", a.status, a.code, a.word, a.version)
			}
			if o.head() != before {
				t.Fatal("target-wins wrote nothing and still moved head")
			}
			if h, _ := o.live("doc"); h != shown {
				t.Fatal("target-wins moved doc")
			}
			if o.record(o.head(), "doc") == nil {
				t.Fatal("target-wins closed the conflict: doc must stay open")
			}
			if n := o.conflicts(); n != 1 {
				t.Fatalf("status counts %d conflicts after target-wins, want 1", n)
			}
		})
	}
}

// A pick does not carry a record or a kept copy the picked change made: the
// picked version binds both (built directly, as a version received from
// another peer would be), and the pick applies only its file.
func TestPerFile_PickCarriesNoRecordOrCopy(t *testing.T) {
	needSpike(t)
	o := newPfOne(t)
	v0, vc, kept := o.ent(map[string]any{"v": 0}), o.ent(map[string]any{"v": "c"}), o.ent(map[string]any{"v": "k"})
	base := o.commit(hash.Hash{}, map[string]hash.Hash{"doc": v0})
	// The copy is the unit's: the record's frontier names kept (§18.1), so
	// the picked version holds it as a unit copy, not as a file.
	rec, err := FrontierConflict{Path: "doc", Shown: vc, Frontier: []FrontierMember{{Version: base, Entity: vc}, {Version: base, Entity: kept}}}.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	recHash, _ := o.cs.Put(rec)
	c := o.version(o.root(map[string]hash.Hash{
		"doc":                     vc,
		conflictsDir + "doc":      recHash,
		keepBothName("doc", kept): kept,
	}), false, base)
	o.checkout(base)
	a := o.pick("cherry-pick", c, "")
	if a.status != 200 || a.word != "cherry_picked" || a.version.IsZero() {
		t.Fatalf("%d %s %s %v, want 200 cherry_picked", a.status, a.code, a.word, a.conflicts)
	}
	if o.at(a.version, "doc") != vc {
		t.Fatal("the pick did not apply doc")
	}
	if !o.at(a.version, conflictsDir+"doc").IsZero() {
		t.Fatal("the pick carried the picked change's record")
	}
	if !o.at(a.version, keepBothName("doc", kept)).IsZero() {
		t.Fatal("the pick carried the picked change's kept copy")
	}
	if _, ok := o.live(keepBothName("doc", kept)); ok {
		t.Fatal("the pick wrote a kept copy in the live tree")
	}
}

// A change to an edited kept copy is a change to an ordinary file (§18.1), and
// a pick applies it (py SA-PY-190). The path has a kept copy's name, but no
// unit holds it: nothing in the ancestor or the picked version records a
// conflict whose frontier entity it binds.
func TestPerFile_PickAppliesAChangeToAnEditedCopy(t *testing.T) {
	needSpike(t)
	o := newPfOne(t)
	v0, gone, mine, theirs := o.ent(map[string]any{"v": 0}), o.ent(map[string]any{"v": "x"}), o.ent(map[string]any{"v": "mine"}), o.ent(map[string]any{"v": "edited"})
	q := keepBothName("doc", gone)
	if _, ok := keptCopyOwner(q); !ok {
		t.Fatal("rig: q does not have a kept copy's shape")
	}
	base := o.commit(hash.Hash{}, map[string]hash.Hash{"doc": v0, q: mine})
	c := o.commit(base, map[string]hash.Hash{q: theirs})
	o.checkout(base)
	a := o.pick("cherry-pick", c, "")
	if a.status != 200 || a.word != "cherry_picked" || a.version.IsZero() {
		t.Fatalf("%d %s %s %v, want 200 cherry_picked with a version", a.status, a.code, a.word, a.conflicts)
	}
	if o.at(a.version, q) != theirs {
		t.Fatalf("the pick dropped the change to %s, an ordinary file with a kept copy's name", q)
	}
}
