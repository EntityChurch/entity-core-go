package revision

// The REVISION transfer rulings of arch -21-r §2 that are not codes:
//
//   - G-20d-1 ② (core -L Amendment 5 item 1; A-67 DRAFT 3 Amendment 2
//     §14.1, "what is admitted before the reference"): the remote-tracking
//     reference — and for pull, the merge — waits on the trie of EVERY
//     version it makes reachable, ancestors included.
//   - G-20d-2 (PROPOSAL-A-KEPT-VERSION-KEEPS-EVERY-BYTE-IT-NAMES-AND-A-CONFIG-DELETE-NAMES-ITS-PREFIX
//     §3f.4): fetch-params' `frontier` cursor, has_more as defined there, and
//     pull's paging by it — with no page cap and no doubling.

import (
	"testing"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// putVersion stores a version entry {root, parents} at hctx and returns it.
func putVersion(t *testing.T, hctx *handler.HandlerContext, root hash.Hash, parents ...hash.Hash) entity.Entity {
	t.Helper()
	if parents == nil {
		parents = []hash.Hash{}
	}
	e, err := types.RevisionEntryData{Root: root, Parents: parents}.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := hctx.Store.Put(e); err != nil {
		t.Fatal(err)
	}
	return e
}

func fetchResultOf(t *testing.T, resp *handler.Response) (types.RevisionFetchResultData, map[hash.Hash]entity.Entity) {
	t.Helper()
	root, inc := unwrapEnvelope(t, resp)
	var fr types.RevisionFetchResultData
	if err := ecf.Decode(root.Data, &fr); err != nil {
		t.Fatal(err)
	}
	return fr, inc
}

// TestTransfer_AParentRootedInAnotherPrincipalsTrieWritesNoReference —
// G-20d-1 ②. The remote's head H is rooted in a trie the remote really
// holds, so H's own trie arrives whole; H's PARENT is rooted in other/'s trie,
// held here for another principal. Two shapes of the parent: one the remote
// sends, and one already held here in other/'s history (the remote sends only
// H). Either way the reference would make the parent — and its trie —
// readable through data/'s history, so the follower asks the remote for the
// parent's trie; the remote does not have it in its history and answers
// fetch-entities 404 snapshot_not_found, and the transfer answers
// 502 remote_refused carrying that status and code (KEPT §3k.1, H-14;
// remote_fetch_failed until 2026-12-10): no reference, no merge, and nothing received is
// persisted (A-67 §15.1: an incomplete transfer keeps nothing it received).
// Without the row, only H's root was walked, the reference was written, and
// pull merged.
func TestTransfer_AParentRootedInAnotherPrincipalsTrieWritesNoReference(t *testing.T) {
	for _, shape := range []string{"parent sent by the remote", "parent held here for another history"} {
		for _, op := range []string{"pull", "fetch"} {
			t.Run(shape+"/"+op, func(t *testing.T) {
				p := newRevPair(t)
				foreign, secret := p.foreignRoot(t)
				var parent entity.Entity
				if shape == "parent sent by the remote" {
					parent = evilVersion(t, foreign)
				} else {
					v, ok := p.local.LocationIndex.Get(headPath(testPH(p.local, "other/")))
					if !ok {
						t.Fatal("other/'s head not bound")
					}
					parent, _ = p.local.Store.Get(v)
				}
				p.local.CallerCapability = dataReaderCap(t)
				storeEntity(t, p.remote, "data/a", "test/document", map[string]string{"k": "the remote's"})
				real := p.commitRemote(t)
				rv, _ := loadVersion(p.remote, real)
				rootNode, _ := p.remote.Store.Get(rv.Root)
				head, _ := types.RevisionEntryData{Root: rv.Root, Parents: []hash.Hash{parent.ContentHash}}.ToEntity()
				p.wrap = func(o string, _ entity.Entity, resp *handler.Response) *handler.Response {
					if o != "fetch" {
						return resp
					}
					inc := map[hash.Hash]entity.Entity{head.ContentHash: head, rv.Root: rootNode}
					vs := []hash.Hash{head.ContentHash}
					if shape == "parent sent by the remote" {
						inc[parent.ContentHash] = parent
						vs = append(vs, parent.ContentHash)
					}
					r, _ := types.RevisionFetchResultData{Head: head.ContentHash, Versions: vs}.ToEntity()
					env, _ := entity.Envelope{Root: r, Included: inc}.ToEntity()
					return &handler.Response{Status: 200, Result: env}
				}
				var resp *handler.Response
				if op == "pull" {
					resp = p.do(t, p.h, p.local, "pull", types.RevisionPullParamsData{Prefix: "data/", Remote: p.remoteID()})
				} else {
					resp = p.fetch(t)
				}
				ed, _ := types.ErrorDataFromEntity(resp.Result)
				if resp.Status != 502 || ed.Code != "remote_refused" || ed.RemoteStatus == nil || *ed.RemoteStatus != 404 || ed.RemoteCode != "snapshot_not_found" {
					t.Errorf("%s: %d %+v, want 502 remote_refused carrying the remote's 404 snapshot_not_found", op, resp.Status, ed)
				}
				if _, ok := p.remoteRef(t); ok {
					t.Error("a remote-tracking reference now reaches a parent rooted in another principal's trie")
				}
				if _, ok := p.local.LocationIndex.Get(headPath(testPH(p.local, "data/"))); ok {
					t.Error("the transfer merged")
				}
				if _, ok := p.local.LocationIndex.Get("data/secret"); ok {
					t.Error("the other principal's binding was bound under data/")
				}
				if store.DurableContent(p.local.Store).Has(head.ContentHash) {
					t.Error("an incomplete transfer persisted the version it received (A-67 §15.1)")
				}
				// The reference never written, the other principal's
				// entity reads nowhere in data/'s history.
				if rootAdmitted(p.local, "data/", testPH(p.local, "data/"), foreign) {
					t.Error("other/'s trie is admitted in data/'s history")
				}
				_ = secret
			})
		}
	}
}

// TestTransfer_ReceivedAncestorsAreAdmittedBeforeTheReference — control for
// the row above: the same shape with H's parent rooted in a trie the remote
// HOLDS (its own committed version): the parent's trie is fetched like the
// head's, and the reference is written.
func TestTransfer_ReceivedAncestorsAreAdmittedBeforeTheReference(t *testing.T) {
	p := newRevPair(t)
	p.local.CallerCapability = dataReaderCap(t)
	first := storeEntity(t, p.remote, "data/a", "test/document", map[string]string{"k": "v1"})
	v1 := p.commitRemote(t)
	storeEntity(t, p.remote, "data/a", "test/document", map[string]string{"k": "v2"})
	storeEntity(t, p.remote, "data/b", "test/document", map[string]string{"k": "b"})
	v2 := p.commitRemote(t)
	var askedFor []hash.Hash
	p.wrap = func(o string, params entity.Entity, resp *handler.Response) *handler.Response {
		if o == "fetch-entities" {
			fe, _ := types.RevisionFetchEntitiesParamsDataFromEntity(params)
			askedFor = append(askedFor, fe.Snapshot)
		}
		return resp
	}
	if resp := p.fetch(t); resp.Status != 200 {
		t.Fatalf("fetch: %d %s", resp.Status, errCode(t, resp))
	}
	if ref, ok := p.remoteRef(t); !ok || ref != v2 {
		t.Fatalf("remotes/{peer} = %v (%v), want the head", ref, ok)
	}
	if !p.local.Store.Has(first) {
		t.Error("the parent version's trie was not received before the reference")
	}
	pv, _ := loadVersion(p.remote, v1)
	asked := false
	for _, s := range askedFor {
		asked = asked || s == pv.Root
	}
	if !asked {
		t.Error("the parent version's trie was never asked for")
	}
}

// TestFetch_FrontierStartsTheWalkAtEachVersionInclusive — §3f.4 at the
// responder: the walk begins AT each frontier version, inclusive, instead of
// the head, and still stops at `since`. A frontier version not of the
// prefix's history answers 404 version_not_found, as not held.
func TestFetch_FrontierStartsTheWalkAtEachVersionInclusive(t *testing.T) {
	p := newRevPair(t)
	var vs []hash.Hash
	for i, name := range []string{"data/a", "data/b", "data/c"} {
		storeEntity(t, p.remote, name, "test/document", map[string]int{"n": i})
		vs = append(vs, p.commitRemote(t))
	}
	fetch := func(params types.RevisionFetchParamsData) *handler.Response {
		params.Prefix = "data/"
		return p.do(t, p.remoteH, p.remote, "fetch", params)
	}
	eq := func(got, want []hash.Hash) bool {
		if len(got) != len(want) {
			return false
		}
		for i := range got {
			if got[i] != want[i] {
				return false
			}
		}
		return true
	}

	fr, _ := fetchResultOf(t, fetch(types.RevisionFetchParamsData{Frontier: []hash.Hash{vs[1]}}))
	if !eq(fr.Versions, []hash.Hash{vs[1], vs[0]}) {
		t.Errorf("frontier [v1]: versions %v, want [v1 v0] (inclusive, toward older)", fr.Versions)
	}
	if fr.Head != vs[2] {
		t.Errorf("frontier read answers head %v, want the prefix head", fr.Head)
	}
	fr, _ = fetchResultOf(t, fetch(types.RevisionFetchParamsData{Frontier: []hash.Hash{vs[2]}, Since: sl(vs[0])}))
	if !eq(fr.Versions, []hash.Hash{vs[2], vs[1]}) {
		t.Errorf("frontier [v2] since v0: versions %v, want [v2 v1]", fr.Versions)
	}

	// Not of the prefix's history: not held, and held for another prefix.
	absent, _ := entity.NewEntity(types.TypeRevisionEntry, []byte{0xa0})
	storeEntity(t, p.remote, "other/x", "test/document", map[string]string{"k": "x"})
	resp := p.do(t, p.remoteH, p.remote, "commit", types.RevisionCommitParamsData{Prefix: "other/"})
	otherV, _ := types.RevisionCommitResultDataFromEntity(resp.Result)
	for name, f := range map[string]hash.Hash{"not held": absent.ContentHash, "another prefix's version": otherV.Version} {
		resp := fetch(types.RevisionFetchParamsData{Frontier: []hash.Hash{vs[2], f}})
		if resp.Status != 404 || errCode(t, resp) != "version_not_found" {
			t.Errorf("frontier naming a version %s: %d %s, want 404 version_not_found", name, resp.Status, errCode(t, resp))
		}
	}
}

// TestFetch_HasMoreIsExact — §3f.4: has_more is true exactly when a version
// reachable from the walk's start, and not at `since`, was not returned. A
// history of exactly `depth` versions has nothing more (it answered true:
// "the page is full").
func TestFetch_HasMoreIsExact(t *testing.T) {
	p := newRevPair(t)
	var vs []hash.Hash
	for i, name := range []string{"data/a", "data/b", "data/c"} {
		storeEntity(t, p.remote, name, "test/document", map[string]int{"n": i})
		vs = append(vs, p.commitRemote(t))
	}
	for _, c := range []struct {
		depth uint64
		since hash.Hash
		want  bool
	}{{3, hash.Hash{}, false}, {2, hash.Hash{}, true}, {2, vs[0], false}, {1, vs[0], true}} {
		d := c.depth
		fr, _ := fetchResultOf(t, p.do(t, p.remoteH, p.remote, "fetch", types.RevisionFetchParamsData{Prefix: "data/", Depth: &d, Since: sl(c.since)}))
		if fr.HasMore == nil || *fr.HasMore != c.want {
			t.Errorf("depth %d since-set %v: has_more %v, want %v", c.depth, !c.since.IsZero(), fr.HasMore, c.want)
		}
	}
}

// mergeHistory builds, on the remote, a history with merges whose every
// page boundary at depth 1 cuts two branches:
//
//	c1 ← c2 ← a ← m ← a2 ← m2 (head)
//	      ↖ b ↙   ↖ b2 ↙
//
// a, b, m, a2, b2, m2 reuse c1's and c2's roots (a version is its root and
// parents), so every trie is one the remote holds.
func mergeHistory(t *testing.T, p *revPair) (head hash.Hash, all []hash.Hash) {
	t.Helper()
	storeEntity(t, p.remote, "data/x", "test/document", map[string]string{"k": "1"})
	c1 := p.commitRemote(t)
	storeEntity(t, p.remote, "data/y", "test/document", map[string]string{"k": "2"})
	c2 := p.commitRemote(t)
	r1, _ := loadVersion(p.remote, c1)
	r2, _ := loadVersion(p.remote, c2)
	a := putVersion(t, p.remote, r1.Root, c2)
	b := putVersion(t, p.remote, r2.Root, c2)
	m := putVersion(t, p.remote, r2.Root, a.ContentHash, b.ContentHash)
	a2 := putVersion(t, p.remote, r1.Root, m.ContentHash)
	b2 := putVersion(t, p.remote, r2.Root, m.ContentHash)
	m2 := putVersion(t, p.remote, r1.Root, a2.ContentHash, b2.ContentHash)
	if err := p.remote.LocationIndex.Set(headPath(testPH(p.remote, "data/")), m2.ContentHash); err != nil {
		t.Fatal(err)
	}
	return m2.ContentHash, []hash.Hash{c1, c2, a.ContentHash, b.ContentHash, m.ContentHash, a2.ContentHash, b2.ContentHash, m2.ContentHash}
}

// TestPull_PagesByFrontierAcrossMerges — G-20d-2 at the follower: a depth-1
// pull of a history with merges reads every page by `frontier` — the
// parents of what it received that are neither received nor here, more
// than one at a time where a page cuts two branches — with the caller's
// depth on every page (no doubling), and ends holding every version, the
// reference at the head, and the same head as a one-page pull.
func TestPull_PagesByFrontierAcrossMerges(t *testing.T) {
	run := func(t *testing.T, depth *uint64) (pages []types.RevisionFetchParamsData, p *revPair, head hash.Hash, all []hash.Hash) {
		p = newRevPair(t)
		head, all = mergeHistory(t, p)
		p.wrap = func(op string, params entity.Entity, resp *handler.Response) *handler.Response {
			if op == "fetch" {
				var fp types.RevisionFetchParamsData
				if err := ecf.Decode(params.Data, &fp); err == nil {
					pages = append(pages, fp)
				}
			}
			return resp
		}
		resp := p.do(t, p.h, p.local, "pull", types.RevisionPullParamsData{Prefix: "data/", Remote: p.remoteID(), Depth: depth})
		if resp.Status != 200 {
			t.Fatalf("pull: %d %s", resp.Status, errCode(t, resp))
		}
		return pages, p, head, all
	}
	one := uint64(1)
	pages, p, head, all := run(t, &one)
	if len(pages) < 2 {
		t.Fatalf("a depth-1 pull of an 8-version history read %d page(s)", len(pages))
	}
	wide := false
	for i, pg := range pages {
		if pg.Depth == nil || *pg.Depth != 1 {
			t.Errorf("page %d asked depth %v, want the caller's 1 on every page (no doubling)", i, pg.Depth)
		}
		if i == 0 && len(pg.Frontier) != 0 {
			t.Error("the first page carried a frontier")
		}
		if i > 0 && len(pg.Frontier) == 0 {
			t.Errorf("page %d carried no frontier: it would answer page one again", i)
		}
		wide = wide || len(pg.Frontier) > 1
	}
	if !wide {
		t.Error("no page carried more than one frontier version, though page boundaries cut two branches")
	}
	for _, v := range all {
		if !p.local.Store.Has(v) {
			t.Errorf("version %v not received", v)
		}
	}
	if ref, ok := p.remoteRef(t); !ok || ref != head {
		t.Errorf("remotes/{peer} = %v (%v), want the head", ref, ok)
	}
	_, short, shortHead, _ := run(t, nil)
	got, _ := p.local.LocationIndex.Get(headPath(testPH(p.local, "data/")))
	want, _ := short.local.LocationIndex.Get(headPath(testPH(short.local, "data/")))
	if got != want || got != head || shortHead != head {
		t.Errorf("paged pull head %v, one-page pull head %v, want both %v", got, want, head)
	}
}

// TestPull_HasNoPageCap — §3f.4: "a page cap is not a code". go answered
// 502 incomplete_fetch after 32 pages; a depth-1 pull of a 40-version
// history now reads every page and merges.
func TestPull_HasNoPageCap(t *testing.T) {
	p := newRevPair(t)
	var head hash.Hash
	for i := 0; i < 40; i++ {
		storeEntity(t, p.remote, "data/n", "test/document", map[string]int{"n": i})
		head = p.commitRemote(t)
	}
	pages := 0
	p.wrap = func(op string, _ entity.Entity, resp *handler.Response) *handler.Response {
		if op == "fetch" {
			pages++
		}
		return resp
	}
	one := uint64(1)
	resp := p.do(t, p.h, p.local, "pull", types.RevisionPullParamsData{Prefix: "data/", Remote: p.remoteID(), Depth: &one})
	if resp.Status != 200 {
		t.Fatalf("depth-1 pull of 40 versions: %d %s, want 200", resp.Status, errCode(t, resp))
	}
	if pages != 40 {
		t.Errorf("read %d pages, want 40 (one version each)", pages)
	}
	if got, _ := p.local.LocationIndex.Get(headPath(testPH(p.local, "data/"))); got != head {
		t.Error("the pull did not reach the remote head")
	}
}

// TestPull_HasMoreWithNothingNewIsAFailedFetch — the paging loop's end, with
// no cap: a remote that answers has_more on every page and never adds a
// version at the frontier did not serve what its own history declares:
// 502 incomplete_walk naming the parent it withheld and the version that
// declared it (KEPT §3k.1's fourth row), not an endless loop, and nothing is
// referenced.
func TestPull_HasMoreWithNothingNewIsAFailedFetch(t *testing.T) {
	p := newRevPair(t)
	storeEntity(t, p.remote, "data/a", "test/document", map[string]string{"k": "1"})
	v1 := p.commitRemote(t)
	storeEntity(t, p.remote, "data/b", "test/document", map[string]string{"k": "2"})
	v2 := p.commitRemote(t)
	ent2, _ := p.remote.Store.Get(v2)
	calls := 0
	p.wrap = func(op string, _ entity.Entity, resp *handler.Response) *handler.Response {
		if op != "fetch" {
			return resp
		}
		calls++
		if calls > 100 {
			t.Fatal("the paging loop did not end")
		}
		more := true
		r, _ := types.RevisionFetchResultData{Head: v2, Versions: []hash.Hash{v2}, HasMore: &more}.ToEntity()
		env, _ := entity.Envelope{Root: r, Included: map[hash.Hash]entity.Entity{v2: ent2}}.ToEntity()
		return &handler.Response{Status: 200, Result: env}
	}
	resp := p.do(t, p.h, p.local, "pull", types.RevisionPullParamsData{Prefix: "data/", Remote: p.remoteID()})
	ed, _ := types.ErrorDataFromEntity(resp.Result)
	if resp.Status != 502 || ed.Code != "incomplete_walk" || ed.MissingHash != v1 || ed.DeclaredBy != v2 {
		t.Errorf("has_more with nothing new: %d %+v, want 502 incomplete_walk missing v1 declared by v2", resp.Status, ed)
	}
	if _, ok := p.remoteRef(t); ok {
		t.Error("a reference was written")
	}
}
