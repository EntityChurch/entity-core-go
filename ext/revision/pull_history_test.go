package revision

import (
	"math/rand"
	"testing"

	"github.com/fxamacker/cbor/v2"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/tree"
	"go.entitychurch.org/entity-core-go/core/types"
)

// countingMem counts reads, keeping the memory store's every interface
// (retention included), which countingStore's embedded interface hides.
type countingMem struct {
	*store.MemoryContentStore
	gets int
}

func (c *countingMem) Get(h hash.Hash) (entity.Entity, bool) {
	c.gets++
	return c.MemoryContentStore.Get(h)
}

// both puts e into each store.
type both [2]store.ContentStore

func (b both) put(t *testing.T, e entity.Entity) hash.Hash {
	t.Helper()
	var h hash.Hash
	for _, cs := range b {
		var err error
		if h, err = cs.Put(e); err != nil {
			t.Fatal(err)
		}
	}
	return h
}

// chainVersion is a version binding one file, f, to a document tagged i,
// with parent, held in each store; it answers the version and the document.
func (b both) chainVersion(t *testing.T, i int, parent hash.Hash) (hash.Hash, hash.Hash) {
	t.Helper()
	raw, _ := ecf.Encode(map[string]int{"i": i})
	doc, err := entity.NewEntity("test/doc", cbor.RawMessage(raw))
	if err != nil {
		t.Fatal(err)
	}
	d := b.put(t, doc)
	var root hash.Hash
	for _, cs := range b {
		if root, err = tree.BuildTrie(cs, []tree.Binding{{Path: "f", Hash: d}}); err != nil {
			t.Fatal(err)
		}
	}
	var parents []hash.Hash
	if !parent.IsZero() {
		parents = []hash.Hash{parent}
	}
	ve, err := types.RevisionEntryData{Root: root, Parents: parents}.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	return b.put(t, ve), d
}

// A5, the puller's half: a follower one version behind on a long history
// pulls the one version. What it reads of its own store is bounded by what
// the pull asks about, not by the history (the responder's half is
// TestBehind_ANearlyCurrentCallerReadsAHandful). Red under
// mut_historywhole (the history built whole, as before).
func TestPull_ANearlyCurrentFollowerReadsAHandful(t *testing.T) {
	const n = 3000
	p := newRevPair(t)
	b := both{p.remote.Store, p.local.Store}
	vs := make([]hash.Hash, n)
	docs := make([]hash.Hash, n)
	for i := range vs {
		var parent hash.Hash
		if i > 0 {
			parent = vs[i-1]
		}
		vs[i], docs[i] = b.chainVersion(t, i, parent)
	}
	rph, lph := testPH(p.remote, "data/"), testPH(p.local, "data/")
	set := func(li store.LocationIndex, path string, h hash.Hash) {
		t.Helper()
		if err := li.Set(path, h); err != nil {
			t.Fatal(err)
		}
	}
	remoteAt := func(i int) {
		set(p.remote.LocationIndex, headPath(rph), vs[i])
		set(p.remote.LocationIndex, resolvePrefix("data/", p.remoteID())+"f", docs[i])
	}
	set(p.local.LocationIndex, headPath(lph), vs[n-3])
	set(p.local.LocationIndex, remotePath(lph, p.remoteID()), vs[n-3])
	set(p.local.LocationIndex, resolvePrefix("data/", string(p.local.LocalPeerID))+"f", docs[n-3])
	// A follower that has been following: one pull before the one counted,
	// so what this process keeps between operations (generations, and under
	// per-file the versions already checked, §9.2) is what a running peer
	// has. The first operation after a start walks the history once; that
	// is not this row.
	remoteAt(n - 2)
	if resp := p.pull(t, nil); resp.Status != 200 {
		t.Fatalf("the earlier pull: %d %s", resp.Status, errCode(t, resp))
	}
	remoteAt(n - 1)

	cs := &countingMem{MemoryContentStore: p.local.Store.(*store.MemoryContentStore)}
	p.local.Store = cs
	resp := p.pull(t, nil)
	if resp.Status != 200 {
		t.Fatalf("pull one version behind: %d %s %s", resp.Status, errCode(t, resp), resp.Result.Data)
	}
	if head, _ := p.local.LocationIndex.Get(headPath(lph)); head != vs[n-1] {
		t.Fatalf("head %s, want the remote's %s", head, vs[n-1])
	}
	t.Logf("a pull one version behind on %d versions: %d reads of the follower's store", n, cs.gets)
	if cs.gets > 64 {
		t.Fatalf("a pull one version behind on %d versions read %d entities of the follower's store: the local history is walked whole", n, cs.gets)
	}
}

// A5, the puller's half: the bounded history answers exactly what the whole
// set does, for held versions, versions not held (a shallow store), a stray
// held version no reference reaches, and the zero hash; asked in any order
// on one set. Under a small admitWalkLimit it may answer less, never more:
// it fails closed.
func TestLocalHistory_AgreesWithTheWholeSet(t *testing.T) {
	for seed := int64(1); seed <= 60; seed++ {
		rng := rand.New(rand.NewSource(seed))
		full := store.NewMemoryContentStore()
		var vs []hash.Hash
		for i := range 50 {
			var parents []hash.Hash
			if i > 0 && rng.Intn(8) != 0 {
				for range 1 + rng.Intn(3) {
					parents = append(parents, vs[rng.Intn(len(vs))])
				}
			}
			vs = append(vs, behindVersion(t, full, int(seed)*1000+i, parents...))
		}
		cs := store.NewMemoryContentStore()
		for _, v := range vs {
			if rng.Intn(6) == 0 {
				continue
			}
			e, _ := full.Get(v)
			if _, err := cs.Put(e); err != nil {
				t.Fatal(err)
			}
		}
		stray := behindVersion(t, cs, -int(seed))
		asked := append(append([]hash.Hash{}, vs...), stray, hash.Hash{})
		for _, st := range []store.ContentStore{full, cs} {
			for range 6 {
				var anchors []hash.Hash
				for range rng.Intn(4) {
					anchors = append(anchors, vs[rng.Intn(len(vs))])
				}
				want := historySet(st, anchors)
				l := newLocalHistory(st, anchors)
				for _, i := range rng.Perm(len(asked)) {
					if got := l.has(asked[i]); got != want[asked[i]] {
						t.Fatalf("seed %d: history from %v has(%s) = %v, whole = %v", seed, anchors, asked[i], got, want[asked[i]])
					}
				}
				func() {
					defer func(n int) { admitWalkLimit = n }(admitWalkLimit)
					admitWalkLimit = 1 + rng.Intn(6)
					l := newLocalHistory(st, anchors)
					for _, i := range rng.Perm(len(asked)) {
						if l.has(asked[i]) && !want[asked[i]] {
							t.Fatalf("seed %d: bound %d: has(%s) true outside the history", seed, admitWalkLimit, asked[i])
						}
					}
				}()
			}
		}
	}
}

// A5, after a restart: under per-file, §9.2's check of every derived version
// not yet checked is remembered in the location index, so a restarted
// follower does not re-check the history it went in to before. A restart is
// a new handler and no generations kept; the store and the location index
// survive. What remains is the generations, computed once over the history
// (one read a version). Red under mut_checkednodurable (the check remembered
// per process: ~24,000 reads on 3,000 versions).
func TestPull_ARestartedFollowerDoesNotRecheckTheHistory(t *testing.T) {
	needSpike(t)
	const n = 3000
	p := newRevPair(t)
	b := both{p.remote.Store, p.local.Store}
	vs := make([]hash.Hash, n)
	docs := make([]hash.Hash, n)
	for i := range vs {
		var parent hash.Hash
		if i > 0 {
			parent = vs[i-1]
		}
		vs[i], docs[i] = b.chainVersion(t, i, parent)
	}
	rph, lph := testPH(p.remote, "data/"), testPH(p.local, "data/")
	set := func(li store.LocationIndex, path string, h hash.Hash) {
		t.Helper()
		if err := li.Set(path, h); err != nil {
			t.Fatal(err)
		}
	}
	remoteAt := func(i int) {
		set(p.remote.LocationIndex, headPath(rph), vs[i])
		set(p.remote.LocationIndex, resolvePrefix("data/", p.remoteID())+"f", docs[i])
	}
	set(p.local.LocationIndex, headPath(lph), vs[n-3])
	set(p.local.LocationIndex, remotePath(lph, p.remoteID()), vs[n-3])
	set(p.local.LocationIndex, resolvePrefix("data/", string(p.local.LocalPeerID))+"f", docs[n-3])
	remoteAt(n - 2)
	if resp := p.pull(t, nil); resp.Status != 200 {
		t.Fatalf("the pull before the restart: %d %s", resp.Status, errCode(t, resp))
	}

	// The restart.
	p.h = NewHandler()
	genCache.Lock()
	genCache.m = map[hash.Hash]int{}
	genCache.Unlock()

	remoteAt(n - 1)
	cs := &countingMem{MemoryContentStore: p.local.Store.(*store.MemoryContentStore)}
	p.local.Store = cs
	if resp := p.pull(t, nil); resp.Status != 200 {
		t.Fatalf("the pull after the restart: %d %s", resp.Status, errCode(t, resp))
	}
	if head, _ := p.local.LocationIndex.Get(headPath(lph)); head != vs[n-1] {
		t.Fatalf("head %s, want the remote's %s", head, vs[n-1])
	}
	t.Logf("a restarted follower pulling one version on %d versions: %d reads of its store", n, cs.gets)
	if cs.gets > 2*n {
		t.Fatalf("a restarted follower read %d entities pulling one version on %d versions: the history was checked again (§9.2)", cs.gets, n)
	}
}
