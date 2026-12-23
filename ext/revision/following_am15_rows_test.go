package revision

// FOLLOWING Amendment 15 §26.4, as EXTENSION-REVISION 4.0 restates it
// (§11.2a): a derived version's place in history is its cover, at `since` and
// at the relationship. The rows ran on 3.20 cross-links and skipped under
// per-file; they now run on derived versions. Each names the mutation it is
// red under (mut_sinceone, mut_relancestry).

import (
	"testing"

	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
)

// crossLinks is three writing versions with one root, A, B and C, each by
// its own history from base, and the derived versions X1 = {A, B} and
// X2 = {A, B, C} (4.0 §3.6), each as going in mints it. b1 and c1 are B's
// and C's parents.
func crossLinks(r *pfRig) (base, A, B, C, b1, c1, X1, X2 hash.Hash) {
	one := map[string]hash.Hash{"a": r.ent(map[string]any{"a": 1}), "b": r.ent(map[string]any{"b": 1})}
	base = r.commit(hash.Hash{}, map[string]hash.Hash{"z": r.ent(map[string]any{"z": 0})})
	A = r.commit(base, one)
	b1 = r.commit(base, map[string]hash.Hash{"b": one["b"]})
	B = r.commit(b1, map[string]hash.Hash{"a": one["a"]})
	c1 = r.commit(base, map[string]hash.Hash{"a": one["a"]})
	C = r.commit(c1, map[string]hash.Hash{"b": one["b"]})
	root := r.rootOf(A)
	if r.rootOf(B) != root || r.rootOf(C) != root {
		r.t.Fatal("rig: A, B and C must have one root")
	}
	X1 = r.goIn(A, B)
	X2 = r.goIn(X1, C)
	if r.rootOf(X1) != root || r.rootOf(X2) != root {
		r.t.Fatal("rig: the derived versions must keep the one root")
	}
	return
}

// REV-SINCE-IS-UNDER: F follows P at X1. P learns C, moves to X2 and commits
// E. F's next pull passes {A, B} and is served only E, X2, C and C's history
// above base (c1): nothing under X1. Red under mut_sinceone: the pointer X1
// alone, which P cannot place, so the whole history is served.
func TestFollowingAm15_RevSinceIsUnder(t *testing.T) {
	p := newRevPair(t)
	r, setHead := remoteRig(t, p)
	_, A, B, C, _, c1, X1, X2 := crossLinks(r)
	setHead(X1)
	if resp := p.pull(t, nil); resp.Status != 200 {
		t.Fatalf("first pull: %d %s", resp.Status, errCode(t, resp))
	}
	if ptr, _ := p.remoteRef(t); ptr != X1 {
		t.Fatalf("the remote pointer is %s, want X1 %s", ptr, X1)
	}
	E := r.commit(X2, map[string]hash.Hash{"e": r.ent(map[string]any{"e": 1})})
	setHead(E)

	var since, served []hash.Hash
	p.wrap = func(op string, params entity.Entity, resp *handler.Response) *handler.Response {
		if op == "fetch" {
			_, since, _ = decodeFetchParams(params.Data)
			fr, _ := fetchResultOf(t, resp)
			served = append(served, fr.Versions...)
		}
		return resp
	}
	if resp := p.pull(t, nil); resp.Status != 200 {
		t.Fatalf("second pull: %d %s", resp.Status, errCode(t, resp))
	}
	if !sameSet(since, []hash.Hash{A, B}) {
		t.Errorf("the pull passed since %v, want the content versions under X1, {A, B}", since)
	}
	if !sameSet(served, []hash.Hash{E, X2, C, c1}) {
		t.Fatalf("the remote served %d versions %v, want only E, X2, C and c1", len(served), served)
	}
}

// REV-RELATIONSHIP-IS-UNDER: local at X2, remote at X1: ahead; the other way
// behind; a follower at X1 fast-forwards to X2, then to a head above it. go's
// push answers 501 (FOLLOWING R-8), so the push half runs at the first
// kernel that serves push. Red under mut_relancestry: diverged both ways,
// and the pull merges instead of fast-forwarding.
func TestFollowingAm15_RevRelationshipIsUnder(t *testing.T) {
	r := newPfRig(t)
	_, _, _, C, _, _, X1, X2 := crossLinks(r)
	if rel, _ := Relationship(r.cs, X2, X1); rel != relAhead {
		t.Errorf("X2 against X1 is %q, want ahead: every content version under X1 is under X2", rel)
	}
	if rel, _ := Relationship(r.cs, X1, X2); rel != relBehind {
		t.Errorf("X1 against X2 is %q, want behind", rel)
	}
	if rel, _ := Relationship(r.cs, X1, C); rel != relDiverged {
		t.Errorf("X1 against C is %q, want diverged: C is not under X1, nor A under C", rel)
	}

	p := newRevPair(t)
	rr, setHead := remoteRig(t, p)
	_, _, _, _, _, _, x1, x2 := crossLinks(rr)
	setHead(x1)
	if resp := p.pull(t, nil); resp.Status != 200 {
		t.Fatalf("first pull: %d %s", resp.Status, errCode(t, resp))
	}
	// 3.21's row: a follower at X1 fast-forwards to X2 itself.
	setHead(x2)
	resp := p.pull(t, nil)
	if resp.Status != 200 {
		t.Fatalf("pull of X2: %d %s", resp.Status, errCode(t, resp))
	}
	if st := mergeStatus(t, resp); st != "fast_forward" {
		t.Fatalf("a follower at X1 pulling X2 answered %q, want fast_forward", st)
	}
	if h, _ := p.local.LocationIndex.Get(headPath(testPH(p.local, "data/"))); h != x2 {
		t.Fatalf("the follower's head is %s, want X2 %s", h, x2)
	}
	setHead(rr.commit(x2, map[string]hash.Hash{"e": rr.ent(map[string]any{"e": 1})}))
	resp = p.pull(t, nil)
	if resp.Status != 200 {
		t.Fatalf("third pull: %d %s", resp.Status, errCode(t, resp))
	}
	if st := mergeStatus(t, resp); st != "fast_forward" {
		t.Fatalf("a follower at X2 pulling a head above it answered %q, want fast_forward", st)
	}
}
