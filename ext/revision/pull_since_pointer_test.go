package revision

// REV-PULL-SINCE-POINTER, in process (PROPOSAL-A-KEPT-VERSION-KEEPS-EVERY-
// BYTE-IT-NAMES-AND-A-CONFIG-DELETE-NAMES-ITS-PREFIX §3k.2, H-15 [MUST]): a
// pull with no `since` walks from the last head it took from that remote, and
// a `fetch` whose `since` is not a version of the prefix's history walks as if
// none were given. go passed the caller's `since` through, none included, and
// cut the walk at any `since` it held, until 2026-12-10.

import (
	"context"
	"testing"

	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
)

func TestPullSince_WalksFromTheLastHeadTakenFromThatRemote(t *testing.T) {
	p := newRevPair(t)
	storeEntity(t, p.remote, "data/a", "test/document", map[string]string{"k": "1"})
	v1 := p.commitRemote(t)
	pull := func(since hash.Hash) {
		t.Helper()
		resp := p.do(t, p.h, p.local, "pull", types.RevisionPullParamsData{Prefix: "data/", Remote: p.remoteID(), Since: sl(since)})
		if resp.Status != 200 {
			t.Fatalf("pull: %d %s", resp.Status, errCode(t, resp))
		}
	}
	pull(hash.Hash{})
	if ptr, _ := p.remoteRef(t); ptr != v1 {
		t.Fatalf("fixture: the pointer is %s after the first pull, want v1", ptr)
	}

	storeEntity(t, p.remote, "data/b", "test/document", map[string]string{"k": "2"})
	v2 := p.commitRemote(t)
	storeEntity(t, p.remote, "data/c", "test/document", map[string]string{"k": "3"})
	v3 := p.commitRemote(t)

	var sent hash.Hash
	var served []hash.Hash
	p.wrap = func(op string, params entity.Entity, resp *handler.Response) *handler.Response {
		if op == "fetch" {
			// Either form (per-file DRAFT 5 §12.4: a list under the spike).
			_, list, _ := decodeFetchParams(params.Data)
			sent = hash.Hash{}
			if len(list) == 1 {
				sent = list[0]
			}
			fr, _ := fetchResultOf(t, resp)
			served = fr.Versions
		}
		return resp
	}
	pull(hash.Hash{})
	if sent != v1 {
		t.Errorf("a pull with no since sent since=%s, want the pointer v1 %s", sent, v1)
	}
	if !sameSet(served, []hash.Hash{v3, v2}) {
		t.Errorf("the remote served %v, want only v3 and v2 (what is new since v1)", served)
	}

	// Control and the second MUST: the follower edits, so its own head is a
	// version the remote does not hold. Passed as since, the remote cannot
	// place it and walks its whole history: an answer, never a refusal.
	storeEntity(t, p.local, "data/d", "test/document", map[string]string{"k": "local"})
	own := commitPrefix(t, p.h, p.local, "data/")
	pull(own)
	if sent != own {
		t.Fatalf("a caller's own since was replaced: sent %s, want %s", sent, own)
	}
	if !sameSet(served, []hash.Hash{v3, v2, v1}) {
		t.Errorf("an unheld since served %v, want the whole history v3, v2, v1", served)
	}
}

func sameSet(a, b []hash.Hash) bool {
	if len(a) != len(b) {
		return false
	}
	m := map[hash.Hash]int{}
	for _, h := range a {
		m[h]++
	}
	for _, h := range b {
		if m[h] == 0 {
			return false
		}
		m[h]--
	}
	return true
}

// The responder half: a `since` the remote holds, but not as a version of
// this prefix's history (a version entry no reference of data/ reaches, whose
// parent is in data/'s history), is a watermark the remote cannot place. The
// walk runs as if none were given; before, it cut that entry's ancestors out
// of data/'s answer.
func TestFetchSince_AVersionOutsideThisHistoryIsNoWatermark(t *testing.T) {
	p := newRevPair(t)
	storeEntity(t, p.remote, "data/a", "test/document", map[string]string{"k": "1"})
	v1 := p.commitRemote(t)
	storeEntity(t, p.remote, "data/b", "test/document", map[string]string{"k": "2"})
	v2 := p.commitRemote(t)
	storeEntity(t, p.remote, "data/c", "test/document", map[string]string{"k": "3"})
	v3 := p.commitRemote(t)
	rv, _ := loadVersion(p.remote, v2)
	stray, err := types.RevisionEntryData{Root: rv.Root, Parents: []hash.Hash{v2}}.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.remote.Store.Put(stray); err != nil {
		t.Fatal(err)
	}

	fr, _ := fetchResultOf(t, p.do(t, p.remoteH, p.remote, "fetch", types.RevisionFetchParamsData{Prefix: "data/", Since: sl(stray.ContentHash)}))
	if !sameSet(fr.Versions, []hash.Hash{v3, v2, v1}) {
		t.Errorf("fetch with a since outside data/'s history served %v, want the whole history", fr.Versions)
	}
	// Control: a since in the history still cuts the walk.
	fr, _ = fetchResultOf(t, p.do(t, p.remoteH, p.remote, "fetch", types.RevisionFetchParamsData{Prefix: "data/", Since: sl(v1)}))
	if !sameSet(fr.Versions, []hash.Hash{v3, v2}) {
		t.Errorf("fetch since v1 served %v, want v3 and v2", fr.Versions)
	}
}

// REV-PULL-SINCE-POINTER as 3.21 lands it: A and B both edit and each pulls
// the other once; A edits again; B pulls A with no since. B's since is the
// content versions under the head it last took from A (A1), and A's fetch
// returns only the versions after it. Control: B passes its own head, one A
// does not hold, and the walk returns the whole history. (After B pulls A
// and A pulls B, A holds B's merge; go reads the control's "own head" as
// B's head after a further local edit, the only one A cannot place.)
func TestPullSince_EachPullsTheOtherOnce(t *testing.T) {
	p := newRevPair(t) // local is B, remote is A
	p.remote.Execute = func(ctx context.Context, uri, op string, params entity.Entity, _ ...handler.ExecuteOption) (*handler.Response, error) {
		return p.h.Handle(ctx, &handler.Request{Operation: op, Params: params, Context: p.local})
	}
	storeEntity(t, p.remote, "data/a", "test/document", map[string]string{"k": "a1"})
	a1 := p.commitRemote(t)
	storeEntity(t, p.local, "data/b", "test/document", map[string]string{"k": "b1"})
	b1 := commitPrefix(t, p.h, p.local, "data/")

	if r := p.pull(t, nil); r.Status != 200 {
		t.Fatalf("B pulls A: %d %s", r.Status, errCode(t, r))
	}
	mb, _ := p.local.LocationIndex.Get(headPath(testPH(p.local, "data/")))
	r := p.do(t, p.remoteH, p.remote, "pull", types.RevisionPullParamsData{Prefix: "data/", Remote: string(p.local.LocalPeerID)})
	if r.Status != 200 {
		t.Fatalf("A pulls B: %d %s", r.Status, errCode(t, r))
	}
	storeEntity(t, p.remote, "data/a", "test/document", map[string]string{"k": "a2"})
	a2 := p.commitRemote(t)
	if ptr, _ := p.remoteRef(t); ptr != a1 {
		t.Fatalf("rig: B's pointer for A is %s, want A1 %s, the head it last took", ptr, a1)
	}

	var sent []hash.Hash
	var served []hash.Hash
	p.wrap = func(op string, params entity.Entity, resp *handler.Response) *handler.Response {
		if op == "fetch" {
			_, sent, _ = decodeFetchParams(params.Data)
			fr, _ := fetchResultOf(t, resp)
			served = fr.Versions
		}
		return resp
	}
	if r := p.pull(t, nil); r.Status != 200 {
		t.Fatalf("B pulls A again: %d %s", r.Status, errCode(t, r))
	}
	if len(sent) != 1 || sent[0] != a1 {
		t.Errorf("B's since is %v; want the content versions under the head it last took from A: [A1 %s]", sent, a1)
	}
	for _, v := range served {
		if v == a1 {
			t.Errorf("A served A1 %s, the since itself", a1)
		}
	}
	got := map[hash.Hash]bool{}
	for _, v := range served {
		got[v] = true
	}
	if !got[a2] || !got[mb] || !got[b1] || len(served) != 3 {
		t.Errorf("A served %v; want only the versions after A1: A2 %s, B's merge %s, B1 %s", served, a2, mb, b1)
	}

	// Control: B's own head, one A does not hold.
	storeEntity(t, p.local, "data/b", "test/document", map[string]string{"k": "b2"})
	own := commitPrefix(t, p.h, p.local, "data/")
	resp := p.do(t, p.h, p.local, "pull", types.RevisionPullParamsData{Prefix: "data/", Remote: p.remoteID(), Since: sl(own)})
	if resp.Status != 200 {
		t.Fatalf("control pull: %d %s", resp.Status, errCode(t, resp))
	}
	if len(sent) != 1 || sent[0] != own {
		t.Fatalf("control: B's own since was replaced: sent %v, want [%s]", sent, own)
	}
	got = map[hash.Hash]bool{}
	for _, v := range served {
		got[v] = true
	}
	if !got[a1] || !got[a2] || !got[mb] || !got[b1] {
		t.Errorf("control: a since A cannot place served %v; want the whole history (A1, B1, B's merge, A2)", served)
	}
}
