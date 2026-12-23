package revision

// REV-FF-RECORDS-OWN-CONFLICT (PROPOSAL-A-KEPT-VERSION-KEEPS-EVERY-BYTE-IT-
// NAMES-AND-A-CONFIG-DELETE-NAMES-ITS-PREFIX §3f.2 [MUST], H-10 replaced;
// arch -21-r §3), two peers. The follower's edit is reachable through its
// conflict entity, its tip equals the merge version, and no version is
// minted. A later fast-forward that rebinds the path settles it; one that
// does not leaves it.

import (
	"context"
	"testing"

	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// ffPeer is one peer of a two-peer rig sharing a content store (the bytes a
// transfer would carry are held by both).
type ffPeer struct {
	h    *Handler
	hctx *handler.HandlerContext
	ph   string
}

func newFFPeer(cs store.ContentStore) *ffPeer {
	li, pid := newNamespacedLI()
	hctx := &handler.HandlerContext{
		Origin:         handler.OriginPeer,
		Store:          cs,
		LocationIndex:  li,
		LocalPeerID:    pid,
		HandlerPattern: "system/revision",
		Included:       make(map[hash.Hash]entity.Entity),
	}
	return &ffPeer{h: NewHandler(), hctx: hctx, ph: PrefixHash(resolvePrefix("data/", string(pid)))}
}

// take merges v into the peer's data/ with v supplied, as a pull's merge is.
func (p *ffPeer) take(t *testing.T, v hash.Hash, strategy string) types.RevisionMergeResultData {
	t.Helper()
	resp, err := p.h.merge(context.Background(), makeRequest(t, p.hctx, "merge",
		types.RevisionMergeParamsData{Prefix: "data/", RemoteVersion: v, Strategy: strategy}), supplied{v: {}})
	if err != nil {
		t.Fatal(err)
	}
	if resp.Status != 200 {
		t.Fatalf("merge answered %d", resp.Status)
	}
	res, err := types.RevisionMergeResultDataFromEntity(resp.Result)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func (p *ffPeer) write(t *testing.T, path string, h hash.Hash) {
	t.Helper()
	if err := p.hctx.LocationIndex.Set("data/"+path, h); err != nil {
		t.Fatal(err)
	}
}

func (p *ffPeer) conflict(t *testing.T, path string) (types.RevisionConflictData, bool) {
	t.Helper()
	ch, ok := p.hctx.LocationIndex.Get(conflictPath(p.ph, path))
	if !ok {
		return types.RevisionConflictData{}, false
	}
	ent, ok := p.hctx.Store.Get(ch)
	if !ok {
		t.Fatalf("conflict entity %s not held", ch)
	}
	c, err := types.RevisionConflictDataFromEntity(ent)
	if err != nil {
		t.Fatal(err)
	}
	return c, true
}

func TestRevFFRecordsOwnConflict(t *testing.T) {
	sides := map[string]bool{}
	for _, edits := range [][2]string{{"edit A", "edit B"}, {"edit B", "edit A"}} {
		cs := store.NewMemoryContentStore()
		doc := func(v string) hash.Hash { return storeTestEntity(t, cs, "app/doc", map[string]string{"c": v}) }
		leader, follower := newFFPeer(cs), newFFPeer(cs)

		base := doc("base")
		leader.write(t, "doc", base)
		v0 := commitPrefix(t, leader.h, leader.hctx, "data/")
		if r := follower.take(t, v0, ""); r.Status != "fast_forward" {
			t.Fatalf("rig: the follower took v0 as %q", r.Status)
		}

		mine := doc(edits[1])
		leader.write(t, "doc", doc(edits[0]))
		commitPrefix(t, leader.h, leader.hctx, "data/")
		follower.write(t, "doc", mine)
		vF := commitPrefix(t, follower.h, follower.hctx, "data/")

		// The leader merges the follower's version and leaves doc open.
		m := leader.take(t, vF, "manual")
		if m.Status != "merged_with_conflicts" {
			t.Fatalf("rig: the leader's merge is %q, want merged_with_conflicts", m.Status)
		}
		vM := m.Version

		// The follower fast-forwards over a merge naming its own head.
		r := follower.take(t, vM, "manual")
		if r.Status != "fast_forward" || r.Version != vM {
			t.Fatalf("the follower took the merge as %q %s, want fast_forward %s", r.Status, r.Version, vM)
		}
		if head, _ := follower.hctx.LocationIndex.Get(headPath(follower.ph)); head != vM {
			t.Errorf("the follower's tip is %s, want the merge version %s: a version was minted", head, vM)
		}
		c, ok := follower.conflict(t, "doc")
		if !ok {
			t.Fatalf("edits=%v: the follower recorded no conflict at doc; its own edit lost silently", edits)
		}
		named := c.Local
		switch c.CallerSide {
		case types.ConflictSideLocal:
		case types.ConflictSideRemote:
			named = c.Remote
		default:
			t.Fatalf("caller_side is %q, want local or remote", c.CallerSide)
		}
		if named != mine {
			t.Errorf("edits=%v: caller_side=%q names %s, want the follower's own edit %s", edits, c.CallerSide, named, mine)
		}
		sides[c.CallerSide] = true

		// A fast-forward that does not rebind doc leaves the conflict.
		leader.write(t, "other", doc("other"))
		vO := commitPrefix(t, leader.h, leader.hctx, "data/")
		if r := follower.take(t, vO, ""); r.Status != "fast_forward" {
			t.Fatalf("rig: the follower took vO as %q", r.Status)
		}
		if _, ok := follower.conflict(t, "doc"); !ok {
			t.Errorf("edits=%v: a fast-forward that did not rebind doc settled its conflict", edits)
		}

		// One that rebinds doc, by a version that is not a merge, settles it.
		leader.write(t, "doc", doc("settled"))
		vS := commitPrefix(t, leader.h, leader.hctx, "data/")
		if r := follower.take(t, vS, ""); r.Status != "fast_forward" {
			t.Fatalf("rig: the follower took vS as %q", r.Status)
		}
		if _, ok := follower.conflict(t, "doc"); ok {
			t.Errorf("edits=%v: a fast-forward that rebound doc left its conflict unsettled", edits)
		}
	}
	if !sides[types.ConflictSideLocal] || !sides[types.ConflictSideRemote] {
		t.Errorf("the two orders gave caller_side %v; one must be local and the other remote", sides)
	}
}

// TestRevFFSettlesAnyConflictAtARebindPath — REVISION 3.18 §11.2a
// REV-FF-SETTLES-REBIND (TestRevFFRecordsOwnConflict's "one that does not
// rebind leaves it" is REV-FF-KEEPS-BOUND-SIDE). KEPT §3g.3 (arch -22-a
// G-21b-7 ②): a fast-forward that rebinds a path settles *a* conflict
// recorded there, not only one a follower recorded. The leader's own
// three-way merge leaves doc open; the follower takes the merge, edits doc
// and commits; the leader fast-forwards onto that version, made by someone
// who held the conflict's head and chose a value, and its own conflict at
// doc is settled.
func TestRevFFSettlesAnyConflictAtARebindPath(t *testing.T) {
	cs := store.NewMemoryContentStore()
	doc := func(v string) hash.Hash { return storeTestEntity(t, cs, "app/doc", map[string]string{"c": v}) }
	leader, follower := newFFPeer(cs), newFFPeer(cs)

	leader.write(t, "doc", doc("base"))
	v0 := commitPrefix(t, leader.h, leader.hctx, "data/")
	follower.take(t, v0, "")
	leader.write(t, "doc", doc("leader's"))
	commitPrefix(t, leader.h, leader.hctx, "data/")
	follower.write(t, "doc", doc("follower's"))
	vF := commitPrefix(t, follower.h, follower.hctx, "data/")

	m := leader.take(t, vF, "manual")
	if m.Status != "merged_with_conflicts" {
		t.Fatalf("rig: the leader's merge is %q, want merged_with_conflicts", m.Status)
	}
	if _, ok := leader.conflict(t, "doc"); !ok {
		t.Fatal("rig: the leader's own merge recorded no conflict at doc")
	}
	if r := follower.take(t, m.Version, "manual"); r.Status != "fast_forward" {
		t.Fatalf("rig: the follower took the merge as %q", r.Status)
	}
	follower.write(t, "doc", doc("chosen"))
	vS := commitPrefix(t, follower.h, follower.hctx, "data/")

	if r := leader.take(t, vS, ""); r.Status != "fast_forward" {
		t.Fatalf("rig: the leader took vS as %q, want fast_forward", r.Status)
	}
	if _, ok := leader.conflict(t, "doc"); ok {
		t.Error("a fast-forward that rebound doc left the leader's own conflict there unsettled")
	}
}
