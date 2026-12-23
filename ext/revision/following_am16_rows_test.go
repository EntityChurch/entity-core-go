package revision

// FOLLOWING Amendment 16 §28.4: `since` names what the caller holds, so it
// excludes by ancestry (§28.1), and a version asked for in `frontier` is
// served even when it is behind `since` (§28.2). Each row names the mutation
// it is red under (mut_sinceatorbehind, mut_frontierskip, mut_checkoutbind).

import (
	"context"
	"testing"

	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/tree"
	"go.entitychurch.org/entity-core-go/core/types"
)

// sinceBehindRig is §28.4's history at the responder: X1 = {A, B} and
// X2 = {A, B, C} (crossLinks), the head W a commit on X1, and M a commit on
// X2 that the responder holds under a branch, so `since = [M]` is a member
// it can place.
func sinceBehindRig(t *testing.T) (p *revPair, A, B, C, X1, X2, W, M hash.Hash) {
	t.Helper()
	needDefault(t)
	p = newRevPair(t)
	r, setHead := remoteRig(t, p)
	_, A, B, C, _, _, X1, X2 = crossLinks(r)
	W = r.commit(X1, map[string]hash.Hash{"w": r.ent(map[string]any{"w": 1})})
	M = r.commit(X2, map[string]hash.Hash{"m": r.ent(map[string]any{"m": 1})})
	setHead(W)
	if err := p.remote.LocationIndex.Set(branchListPrefix(testPH(p.remote, "data/"))+"m", M); err != nil {
		t.Fatal(err)
	}
	return
}

func (p *revPair) fetchAt(t *testing.T, since []hash.Hash, frontier []hash.Hash) types.RevisionFetchResultData {
	t.Helper()
	resp := p.do(t, p.remoteH, p.remote, "fetch", types.RevisionFetchParamsData{Prefix: "data/", Since: types.SinceList(since), Frontier: frontier})
	if resp.Status != 200 {
		t.Fatalf("fetch since %v frontier %v: %d %s", since, frontier, resp.Status, errCode(t, resp))
	}
	fr, _ := fetchResultOf(t, resp)
	return fr
}

// REV-SINCE-BEHIND: the caller holds M and fetches since [M]: X1 is returned
// with W, and no ancestor of M is. X1 is at or behind M (every content
// version under it is under M), and the caller does not hold it. A frontier
// page at X1 under the same since returns X1. Red under mut_sinceatorbehind:
// X1 withheld, and the walk serves W alone.
func TestFollowingAm16_RevSinceBehind(t *testing.T) {
	p, A, B, C, X1, X2, W, M := sinceBehindRig(t)
	fr := p.fetchAt(t, []hash.Hash{M}, nil)
	if !sameSet(fr.Versions, []hash.Hash{W, X1}) {
		t.Fatalf("fetch since [M] returned %v, want W %s and X1 %s: X1 is no ancestor of M, so the caller does not hold it (§28.1)", fr.Versions, W, X1)
	}
	for name, v := range map[string]hash.Hash{"M": M, "X2": X2, "A": A, "B": B, "C": C} {
		for _, got := range fr.Versions {
			if got == v {
				t.Errorf("fetch since [M] returned %s, which is behind M", name)
			}
		}
	}
	fr = p.fetchAt(t, []hash.Hash{M}, []hash.Hash{X1})
	if !sameSet(fr.Versions, []hash.Hash{X1}) {
		t.Errorf("a frontier page at X1 since [M] returned %v, want X1 alone (A and B are behind M)", fr.Versions)
	}
}

// REV-FRONTIER-BEHIND-SINCE: since [M], frontier [X2], X2 a strict ancestor
// of M: X2 is returned, and no ancestor of X2 is; has_more is false, as
// nothing listed or outside since went unreturned. Red under
// mut_frontierskip: nothing returned.
func TestFollowingAm16_RevFrontierBehindSince(t *testing.T) {
	p, A, _, _, _, X2, _, M := sinceBehindRig(t)
	fr := p.fetchAt(t, []hash.Hash{M}, []hash.Hash{X2})
	if !sameSet(fr.Versions, []hash.Hash{X2}) {
		t.Fatalf("fetch since [M] frontier [X2] returned %v, want X2 %s alone: a listed version is served even behind since, and its walk stops at since (§28.2)", fr.Versions, X2)
	}
	if fr.HasMore == nil || *fr.HasMore {
		t.Errorf("has_more %v, want false: every listed version was returned and the rest is behind since", fr.HasMore)
	}
	// Two listed, both behind since: both returned, neither's ancestors.
	fr = p.fetchAt(t, []hash.Hash{M}, []hash.Hash{X2, A})
	if !sameSet(fr.Versions, []hash.Hash{X2, A}) {
		t.Errorf("fetch since [M] frontier [X2, A] returned %v, want X2 and A", fr.Versions)
	}
	// Control: without a frontier, nothing behind M is served.
	fr = p.fetchAt(t, []hash.Hash{M}, nil)
	for _, v := range fr.Versions {
		if v == X2 || v == A {
			t.Errorf("fetch since [M] with no frontier returned %s, which is behind M", v)
		}
	}
}

// REV-CHECKOUT-LEAVES-A-LIVE-WRITE (§28.3, §28.4): the committed head binds
// e1 at p, the target binds e2, and an uncommitted put has bound e3: after
// checkout the live tree binds e3 at p, and the next version records it.
// Control: a path with no live write is the target's. Red under
// mut_checkoutbind (e2 bound). TestRevCheckoutLeavesALiveWrite is the same
// rule at the other seam: a put landing between checkout's read and its bind.
func TestFollowingAm16_RevCheckoutLeavesALiveWrite(t *testing.T) {
	h := NewHandler()
	hctx := newTestContext()
	commit := func() types.RevisionCommitResultData {
		t.Helper()
		resp, _ := h.Handle(context.Background(), makeRequest(t, hctx, "commit", types.RevisionCommitParamsData{Prefix: "data/"}))
		if resp.Status != 200 {
			t.Fatalf("commit answered %d %s", resp.Status, errCode(t, resp))
		}
		cr, err := types.RevisionCommitResultDataFromEntity(resp.Result)
		if err != nil {
			t.Fatal(err)
		}
		return cr
	}
	put := func(path, v string) hash.Hash {
		return storeEntity(t, hctx, "data/"+path, "test/document", map[string]string{"v": v})
	}
	e2, q2 := put("p", "e2"), put("q", "q2")
	target := commit()
	put("p", "e1")
	put("q", "q1")
	commit()
	e3 := put("p", "e3")

	resp, _ := h.Handle(context.Background(), makeRequest(t, hctx, "checkout", types.RevisionCheckoutParamsData{Prefix: "data/", Version: target.Version}))
	if resp.Status != 200 {
		t.Fatalf("checkout with an uncommitted change answered %d %s; checkout MUST NOT refuse for it (§28.3)", resp.Status, errCode(t, resp))
	}
	if got, ok := hctx.LocationIndex.Get("data/p"); !ok || got != e3 {
		t.Fatalf("after checkout data/p is %v (bound=%v), want the live write e3 %s; e2 is %s (§28.3)", got, ok, e3, e2)
	}
	if got, ok := hctx.LocationIndex.Get("data/q"); !ok || got != q2 {
		t.Errorf("control: data/q, with no live write, is %v (bound=%v), want the target's %s", got, ok, q2)
	}
	next := commit()
	cs := hctx.Store
	if got, found, err := tree.TrieGet(cs, next.Root, "p"); err != nil || !found || got != e3 {
		t.Errorf("the next version binds p to %v (found=%v, %v), want the live write e3 %s", got, found, err, e3)
	}
}
