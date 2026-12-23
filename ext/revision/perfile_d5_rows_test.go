package revision

// The per-file DRAFT 5 rows (§12.5). The rows that read the sync merge or a
// version run in every build. The rows that pull between two handlers need
// the spike's going-in and run under -tags spike_perfile; elsewhere they
// skip. Each names the mutation it is red under (mutations.go).

import (
	"os"
	"strings"
	"testing"

	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/tree"
	"go.entitychurch.org/entity-core-go/core/types"
)

// remoteRig builds versions by hand in a pair's remote store, and moves the
// remote's head.
func remoteRig(t *testing.T, p *revPair) (*pfRig, func(hash.Hash)) {
	t.Helper()
	cs, ok := p.remote.Store.(*store.MemoryContentStore)
	if !ok {
		t.Fatal("rig: the remote's store is not a memory store")
	}
	r := &pfRig{t: t, cs: cs, cache: &pfCache{base: map[hash.Hash]hash.Hash{}, checked: map[hash.Hash]bool{}}}
	ph := testPH(p.remote, "data/")
	return r, func(v hash.Hash) {
		t.Helper()
		if err := p.remote.LocationIndex.Set(headPath(ph), v); err != nil {
			t.Fatal(err)
		}
	}
}

// fourWriters is a base and three writing versions on it, each writing its
// own path: A writes a, B b, C c.
func fourWriters(r *pfRig) (base, A, B, C hash.Hash) {
	base = r.commit(hash.Hash{}, map[string]hash.Hash{"a": r.ent(map[string]any{"a": 0})})
	A = r.commit(base, map[string]hash.Hash{"a": r.ent(map[string]any{"a": 1})})
	B = r.commit(base, map[string]hash.Hash{"b": r.ent(map[string]any{"b": 1})})
	C = r.commit(base, map[string]hash.Hash{"c": r.ent(map[string]any{"c": 1})})
	return
}

func (p *revPair) pull(t *testing.T, depth *uint64) *handler.Response {
	t.Helper()
	return p.do(t, p.h, p.local, "pull", types.RevisionPullParamsData{Prefix: "data/", Remote: p.remoteID(), Depth: depth})
}

func mergeStatus(t *testing.T, resp *handler.Response) string {
	t.Helper()
	res, err := types.RevisionMergeResultDataFromEntity(resp.Result)
	if err != nil {
		t.Fatal(err)
	}
	return res.Status
}

func needSpike(t *testing.T) {
	if !perFile {
		t.Skip("pulls through the spike's going-in: -tags spike_perfile")
	}
}

// REV-PULL-RACES-GOING-IN (§12.4 site 1): F reads P's head D1, and P goes in
// again before F fetches. F's pull completes, no fetch-entities request
// names D1's root, and F's remote pointer is D1. Red under
// mut_pfderivedfetch (D1's tree fetched: 404 snapshot_not_found, 502
// remote_refused), which is G-16j-4 as S8 met it.
func TestPerFile_RevPullRacesGoingIn(t *testing.T) {
	needSpike(t)
	p := newRevPair(t)
	r, setHead := remoteRig(t, p)
	_, A, B, C := fourWriters(r)
	d1 := r.goIn(A, B)
	setHead(d1)
	d1e, _ := loadVersionFromStore(r.cs, d1)

	moved := false
	var asked []hash.Hash
	p.wrap = func(op string, params entity.Entity, resp *handler.Response) *handler.Response {
		switch op {
		case "fetch":
			if !moved {
				moved = true
				setHead(r.goIn(d1, C))
			}
		case "fetch-entities":
			fe, _ := types.RevisionFetchEntitiesParamsDataFromEntity(params)
			asked = append(asked, fe.Snapshot)
		}
		return resp
	}
	resp := p.pull(t, nil)
	if resp.Status != 200 {
		t.Fatalf("the pull racing the remote's going-in answered %d %s", resp.Status, errCode(t, resp))
	}
	for _, s := range asked {
		if s == d1e.Root {
			t.Fatal("a fetch-entities request named the derived version's root: its tree was fetched, not computed")
		}
	}
	if ptr, _ := p.remoteRef(t); ptr != d1 {
		t.Fatalf("the remote pointer is %s, want D1 %s, the head the pull read", ptr, d1)
	}
	// D1 was computed on receipt, which is its §9.2 check: marked durably,
	// so a restart does not check it again (checkMarks).
	if h, ok := p.local.LocationIndex.Get(checkedPath(testPH(p.local, "data/"), d1)); !ok || h != d1 {
		t.Fatal("D1, checked on receipt, carries no durable check mark")
	}
}

// REV-SINCE-IS-A-COVER (§12.4 site 2): F's pointer is D1; P goes in to D2,
// then commits once. F's next pull is served no version under D1's cover:
// only D2, the commit, and the history C brought (C alone: its parent is
// under A). Red under mut_pfsinceone (the pointer alone, which P cannot
// place: the whole history served).
func TestPerFile_RevSinceIsACover(t *testing.T) {
	needSpike(t)
	p := newRevPair(t)
	r, setHead := remoteRig(t, p)
	_, A, B, C := fourWriters(r)
	d1 := r.goIn(A, B)
	setHead(d1)
	if resp := p.pull(t, nil); resp.Status != 200 {
		t.Fatalf("first pull: %d %s", resp.Status, errCode(t, resp))
	}
	d2 := r.goIn(d1, C)
	E := r.commit(d2, map[string]hash.Hash{"e": r.ent(map[string]any{"e": 1})})
	setHead(E)

	var since []hash.Hash
	var served []hash.Hash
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
		t.Errorf("the pull passed since %v, want D1's cover {A, B}", since)
	}
	if !sameSet(served, []hash.Hash{E, d2, C}) {
		t.Fatalf("the remote served %d versions %v, want only E, D2 and C", len(served), served)
	}
}

// REV-PUSH-OVER-A-DERIVED-HEAD (§12.4 site 3), at go's surfaces: go's push
// does not send (501, FOLLOWING R-8), so the row runs on what push reads,
// check_relationship, and on merge's fast-forward. D2 covers D1's writes:
// D1 is behind D2 and D2 ahead of D1, and a follower at D1 pulling D2
// fast-forwards. Red under mut_pfrelancestry (diverged both ways, and the
// follower recomputes D2: merged, not fast_forward).
func TestPerFile_RevPushOverADerivedHead(t *testing.T) {
	r := newPfRig(t)
	_, A, B, C := fourWriters(r)
	d1 := r.goIn(A, B)
	d2 := r.goIn(d1, C)
	if perFile {
		if rel, _ := Relationship(r.cs, d1, d2); rel != relBehind {
			t.Errorf("D1 against D2 is %q, want behind: every member of D1's cover is under D2", rel)
		}
		if rel, _ := Relationship(r.cs, d2, d1); rel != relAhead {
			t.Errorf("D2 against D1 is %q, want ahead", rel)
		}
		if rel, _ := Relationship(r.cs, d1, C); rel != relDiverged {
			t.Errorf("D1 against C is %q, want diverged: C is not under D1, nor A under C", rel)
		}
	}

	needSpike(t)
	p := newRevPair(t)
	rr, setHead := remoteRig(t, p)
	_, A, B, C = fourWriters(rr)
	d1 = rr.goIn(A, B)
	setHead(d1)
	if resp := p.pull(t, nil); resp.Status != 200 {
		t.Fatalf("first pull: %d %s", resp.Status, errCode(t, resp))
	}
	setHead(rr.goIn(d1, C))
	resp := p.pull(t, nil)
	if resp.Status != 200 {
		t.Fatalf("second pull: %d %s", resp.Status, errCode(t, resp))
	}
	if st := mergeStatus(t, resp); st != "fast_forward" {
		t.Fatalf("a follower at D1 pulling D2 answered %q, want fast_forward", st)
	}
}

// REV-SHALLOW-REREAD (§12.4, the one case left to a retry): a depth-1
// follower holds no parent of the remote's derived head, so it cannot
// compute the tree and fetches it. The remote replaces its head between
// fetch and fetch-entities: the transfer re-reads and completes. Refused
// four times running, it answers 502 remote_refused, after three re-reads.
// At go the depth-1 follower is client-mode fetch: pull reads every page, so
// it holds every parent and computes. Red under mut_pfnoreread (the first
// refusal is the answer).
func TestPerFile_RevShallowReread(t *testing.T) {
	needSpike(t)
	for _, tc := range []struct {
		name  string
		moves int // fetches after which the remote goes in again
		ok    bool
	}{{"once", 1, true}, {"four times", 4, false}} {
		t.Run(tc.name, func(t *testing.T) {
			p := newRevPair(t)
			r, setHead := remoteRig(t, p)
			base, A, B, _ := fourWriters(r)
			head := r.goIn(A, B)
			setHead(head)
			fetches := 0
			var named []hash.Hash
			p.wrap = func(op string, params entity.Entity, resp *handler.Response) *handler.Response {
				if op != "fetch" {
					return resp
				}
				fr, _ := fetchResultOf(t, resp)
				named = append(named, fr.Head)
				fetches++
				if fetches <= tc.moves {
					c := r.commit(base, map[string]hash.Hash{"c": r.ent(map[string]any{"c": fetches})})
					head = r.goIn(head, c)
					setHead(head)
				}
				return resp
			}
			rereads := 0
			pullRereads = func() { rereads++ }
			defer func() { pullRereads = nil }()
			one := uint64(1)
			resp := p.do(t, p.h, p.local, "fetch", types.RevisionFetchParamsData{
				Prefix: "data/", RemotePrefix: "/" + p.remoteID() + "/data/", Remote: p.remoteID(), Depth: &one})
			if !tc.ok {
				if resp.Status != 502 || errCode(t, resp) != "remote_refused" || rereads != 3 {
					t.Fatalf("refused four times: %d %s after %d re-reads, want 502 remote_refused after 3", resp.Status, errCode(t, resp), rereads)
				}
				return
			}
			if resp.Status != 200 {
				t.Fatalf("a shallow fetch whose remote went in once answered %d %s (%d re-reads), want it to re-read and complete", resp.Status, errCode(t, resp), rereads)
			}
			if rereads != 1 {
				t.Errorf("%d re-reads, want 1", rereads)
			}
			if ptr, _ := p.remoteRef(t); len(named) < 2 || ptr != named[1] {
				t.Errorf("the remote pointer is %s, want the head the re-read named", ptr)
			}
		})
	}
}

// REV-AGREED-PATH-STANDS (§12.2): an edit against a delete at p under
// preserve-on-conflict goes in as the edit, with no record. The rule record
// then changes to deletion-wins, and a concurrent write to q makes a
// two-member cover: p keeps the edit, at either order. A later write to p,
// concurrent with a delete, is decided under the new rule. Red under
// mut_pfagreedread (the frontier re-read where the members agree: p deleted
// under the new rule, though every input shows the edit).
func TestPerFile_RevAgreedPathStands(t *testing.T) {
	r := newPfRig(t)
	base := r.commit(hash.Hash{}, map[string]hash.Hash{"p": r.ent(map[string]any{"x": 0}), "q": r.ent(map[string]any{"q": 0}),
		mergeRulePath: r.rule("manual", "preserve-on-conflict")})
	edit := r.ent(map[string]any{"x": 1})
	d := r.goIn(r.commit(base, map[string]hash.Hash{"p": edit}), r.commit(base, map[string]hash.Hash{"p": {}}))
	if r.at(d, "p") != edit || r.record(d, "p") != nil {
		t.Fatal("rig: preserve-on-conflict does not keep the edit with no record")
	}
	W := r.commit(d, map[string]hash.Hash{mergeRulePath: r.rule("manual", "deletion-wins")})
	Q := r.commit(d, map[string]hash.Hash{"q": r.ent(map[string]any{"q": 1})})
	m := r.goIn(W, Q)
	if m2 := r.goIn(Q, W); m2 != m {
		t.Fatalf("one cover, two versions: %s, %s", m, m2)
	}
	if r.at(m, "p") != edit {
		t.Fatalf("p binds %s after a write elsewhere, want the edit every input shows", r.at(m, "p"))
	}
	if r.record(m, "p") != nil {
		t.Fatal("a path every input binds alike was given a record")
	}
	e2 := r.ent(map[string]any{"x": 2})
	later := r.goIn(r.commit(m, map[string]hash.Hash{"p": e2}), r.commit(m, map[string]hash.Hash{"p": {}}))
	if !r.at(later, "p").IsZero() {
		t.Fatalf("a later edit against a delete binds %s at p, want the delete: the new rule decides it", r.at(later, "p"))
	}
}

// REV-WRITER-RECORDS (§12.3): a writing version binds under .conflicts/
// exactly its base state's records, less those of the units it writes, and
// is refused on receipt otherwise: 409 derived_mismatch naming the version
// and the first differing path. Four shapes. The writer's half, binding the
// base state's record where the live tree holds other bytes, is
// TestPerFile_WriterRestoresTheBaseRecord, red under mut_pfwriterdrop.
func TestPerFile_RevWriterRecords(t *testing.T) {
	r := newPfRig(t)
	d, _, _, rec := openRecord(r)
	de, _ := loadVersionFromStore(r.cs, d)
	q := r.ent(map[string]any{"q": 1})
	other := r.ent(map[string]any{"not": "the record"})
	withRoot := func(bs ...tree.Binding) hash.Hash {
		t.Helper()
		_ = putMarker(r.cs, bs)
		root, err := tree.TriePutAll(r.cs, de.Root, bs)
		if err != nil {
			t.Fatal(err)
		}
		return r.version(root, false, d)
	}
	for _, tc := range []struct {
		name string
		v    hash.Hash
		bad  string // the path refused, "" = accepted
	}{
		{"a record the base state does not bind", withRoot(tree.Binding{Path: "q", Hash: q}, tree.Binding{Path: conflictsDir + "q", Hash: rec}), conflictsDir + "q"},
		{"other bytes at the base state's record", withRoot(tree.Binding{Path: "q", Hash: q}, tree.Binding{Path: conflictsDir + "p", Hash: other}), conflictsDir + "p"},
		{"the record kept where the unit is written", withRoot(tree.Binding{Path: "p", Hash: q}), conflictsDir + "p"},
		{"no binding where the base state binds one", r.omit(d, conflictsDir+"p"), conflictsDir + "p"},
		{"the base state's record, a write elsewhere", r.commit(d, map[string]hash.Hash{"q": q}), ""},
		{"the marker, an accept", r.commit(d, map[string]hash.Hash{conflictsDir + "p": {}}), ""},
		{"the unit written, the record dropped", r.commit(d, map[string]hash.Hash{"p": q}), ""},
	} {
		w := newPfWalk(r.cs, nil)
		bad := w.checkHistory(tc.v)
		switch {
		case tc.bad == "" && bad != nil:
			t.Errorf("%s: refused at %s", tc.name, bad.path)
		case tc.bad != "" && (bad == nil || bad.version != tc.v || bad.path != tc.bad):
			t.Errorf("%s: %+v, want refused naming the version at %s", tc.name, bad, tc.bad)
		case tc.bad != "":
			resp := derivedMismatchResponse(bad)
			if ed, _ := types.ErrorDataFromEntity(resp.Result); resp.Status != 409 || ed.Code != "derived_mismatch" {
				t.Errorf("%s: answered %d %s, want 409 derived_mismatch", tc.name, resp.Status, ed.Code)
			}
		}
	}
}

// A read the walk cannot make fails it, never reads as an absence (go -16-l).
// A writing version W above d writes p; d binds p's record. With the record
// not held (as at a receiver that has not yet computed d's tree), W's write
// set left out the record's unit (its kept copies), the walk went on, and
// the cache kept that set: a derived version minted on it was refused
// derived_mismatch by every other peer (S5/5, 3/10). The rule record is read
// the same way: one not held is not the default rule.
func TestPerFile_AMissingReadFailsTheWalk(t *testing.T) {
	r := newPfRig(t)
	d, _, _, rec := openRecord(r)
	W := r.commit(d, map[string]hash.Hash{"p": r.ent(map[string]any{"x": 9})})
	cache := &pfCache{base: map[hash.Hash]hash.Hash{}, checked: map[hash.Hash]bool{}}
	w := newPfWalk(hidingStore{ContentStore: r.cs, hide: map[hash.Hash]bool{rec: true}}, cache)
	w.writeSet(W)
	if _, ok := w.err.(*tree.IncompleteWalkError); !ok {
		t.Fatalf("a write set read over a record not held: err %v, want incomplete_walk naming it", w.err)
	}
	if _, kept := cache.writes[W]; kept {
		t.Fatal("a write set read short of its record was cached")
	}

	de, _ := loadVersionFromStore(r.cs, d)
	ruleHash := newPfWalk(r.cs, nil).at(de.Root, mergeRulePath)
	w = newPfWalk(newScratchContent(hidingStore{ContentStore: r.cs, hide: map[hash.Hash]bool{ruleHash: true}}), nil)
	w.syncMerge([]hash.Hash{W, r.commit(d, map[string]hash.Hash{"q": r.ent(map[string]any{"q": 1})})})
	if _, ok := w.err.(*tree.IncompleteWalkError); !ok {
		t.Fatalf("a sync merge over a rule record not held: err %v, want incomplete_walk (never the default rule)", w.err)
	}
}

// The gate for the class (PROTOCOL-WIRE-INVARIANTS "A read that failed is not
// an absence", second bite): every content read in the per-file walk goes
// through pfWalk.get, which fails the walk on a miss. A plain Get in
// perfile.go outside get reads a miss as absent, and the walk's result is
// then content-addressed garbage that every other peer refuses.
func TestPerFile_EveryWalkReadIsChecked(t *testing.T) {
	src, err := os.ReadFile("perfile.go")
	if err != nil {
		t.Fatalf("read perfile.go: %v (the gate cannot run without its input)", err)
	}
	in := ""
	n := 0
	for i, line := range strings.Split(string(src), "\n") {
		if strings.HasPrefix(line, "func ") {
			in = line
		}
		if strings.Contains(line, "cs.Get(") {
			n++
			if !strings.HasPrefix(in, "func (w *pfWalk) get(") {
				t.Errorf("perfile.go:%d: a content read outside pfWalk.get (%s): a miss would read as absent", i+1, strings.TrimSpace(line))
			}
		}
	}
	if n == 0 {
		t.Fatal("no content read found in perfile.go: the gate matched nothing, so it checked nothing")
	}
}
