package revision

// EXTENSION-REVISION 3.17 H-11 (PROPOSAL-A-KEPT-VERSION-KEEPS-EVERY-BYTE-IT-
// NAMES-AND-A-CONFIG-DELETE-NAMES-ITS-PREFIX §3e.3 [MUST]): one act is one
// version. REV-ONE-ACT-ONE-VERSION and the recovery of an apply that stopped
// partway (REV-APPLY-RECOVERS, through the applyStopHook seam).

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"

	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/tree"
	"go.entitychurch.org/entity-core-go/core/types"
)

// headWrite is one write of a prefix's head: the version it names, and the
// tracked root of the prefix at that moment (after auto-version ran).
type headWrite struct {
	version hash.Hash
	tracked hash.Hash
}

type headWatch struct {
	mu     sync.Mutex
	writes []headWrite
}

func (w *headWatch) take() []headWrite {
	w.mu.Lock()
	defer w.mu.Unlock()
	out := w.writes
	w.writes = nil
	return out
}

// watchHead records every write of prefix's head. It runs after the root
// tracker and auto-version, so `tracked` is the root the live tree has when
// head moves.
func watchHead(f *autoVersionFixture, prefix string) *headWatch {
	w := &headWatch{}
	hp := headPath(f.prefixHash(prefix))
	abs := resolvePrefix(prefix, f.nsID)
	f.notifying.AddNamedSyncHook("h11-head-watch", func(evt store.TreeChangeEvent) *store.ConsumerResult {
		if _, bare := store.SplitNamespace(evt.Path); bare != hp || evt.Hash.IsZero() {
			return nil
		}
		root, _ := f.tracker.CurrentRoot(abs)
		w.mu.Lock()
		w.writes = append(w.writes, headWrite{version: evt.Hash, tracked: root})
		w.mu.Unlock()
		return nil
	})
	return w
}

// drain keeps the fixture's async event channel from saturating.
func drain(t *testing.T, f *autoVersionFixture) {
	stop := make(chan struct{})
	go func() {
		for {
			select {
			case <-f.events:
			case <-stop:
				return
			}
		}
	}()
	t.Cleanup(func() { close(stop) })
}

// remoteVersion builds a version of prefix binding n new paths (and every
// binding of base's trie, when base is set), with the given parents.
func remoteVersion(t *testing.T, f *autoVersionFixture, tag string, n int, base hash.Hash, parents ...hash.Hash) (hash.Hash, map[string]hash.Hash) {
	t.Helper()
	var bindings []tree.Binding
	if !base.IsZero() {
		for p, h := range mustCollectBindings(f.cs, f.loadVersion(t, base).Root, "") {
			bindings = append(bindings, tree.Binding{Path: p, Hash: h})
		}
	}
	added := map[string]hash.Hash{}
	for i := 0; i < n; i++ {
		h := f.putEntity(t, "", "app/doc", map[string]string{"v": fmt.Sprintf("%s-%d", tag, i)})
		p := fmt.Sprintf("%s-%03d", tag, i)
		bindings = append(bindings, tree.Binding{Path: p, Hash: h})
		added[p] = h
	}
	root, err := tree.BuildTrie(f.cs, bindings)
	if err != nil {
		t.Fatal(err)
	}
	ent, err := types.RevisionEntryData{Root: root, Parents: tree.SortedParents(parents)}.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	vh, err := f.cs.Put(ent)
	if err != nil {
		t.Fatal(err)
	}
	return vh, added
}

// runWithin fails the test instead of hanging when op deadlocks.
func runWithin(t *testing.T, what string, op func() *handler.Response) *handler.Response {
	t.Helper()
	got := make(chan *handler.Response, 1)
	go func() { got <- op() }()
	select {
	case r := <-got:
		return r
	case <-time.After(10 * time.Second):
		t.Fatalf("%s did not return within 10s (deadlock: the operation holds the prefix while auto-version waits on it)", what)
		return nil
	}
}

// assertOneVersion checks the head moved exactly once, from old to want,
// and that when it moved the tracked root already equalled want's root.
func assertOneVersion(t *testing.T, f *autoVersionFixture, writes []headWrite, old, want hash.Hash) {
	t.Helper()
	if len(writes) != 1 {
		t.Fatalf("head was written %d times; one act is one version (writes: %v)", len(writes), writes)
	}
	if writes[0].version != want {
		t.Errorf("head moved to %s, want %s", writes[0].version, want)
	}
	v := f.loadVersion(t, want)
	if writes[0].tracked != v.Root {
		t.Errorf("when head moved the tracked root was %s, but the version claims %s: head advanced before the last binding landed", writes[0].tracked, v.Root)
	}
	if !old.IsZero() {
		found := false
		for _, p := range v.Parents {
			found = found || p == old
		}
		if !found && want != old {
			t.Errorf("the new head's parents %v do not include the old head %s: a version stands between them", v.Parents, old)
		}
	}
}

func assertBound(t *testing.T, f *autoVersionFixture, prefix string, want map[string]hash.Hash) {
	t.Helper()
	for p, h := range want {
		if got, ok := f.li.Get(prefix + p); !ok || got != h {
			t.Errorf("%s%s is %v (bound=%v), want %s", prefix, p, got, ok, h)
		}
	}
}

// TestRevOneActOneVersion — REV-ONE-ACT-ONE-VERSION: a merge (and the pull
// that wraps it) of N new paths into a copy under auto-version advances head
// once, to a version whose root equals the tracked root, with no version
// between the old head and it. The three-way, cherry-pick and revert rows are
// the same rule on the other transcriptions H-11 names.
func TestRevOneActOneVersion(t *testing.T) {
	const n = 60
	setup := func(t *testing.T) (*autoVersionFixture, *Handler, *handler.HandlerContext, *headWatch) {
		f := newAutoVersionFixture(t)
		drain(t, f)
		f.enableTracking(t, "data/")
		f.enableAutoVersion(t, "data/", nil)
		h := NewHandler()
		h.SetAutoVersioner(f.av)
		return f, h, newTestContextWithFixture(f), watchHead(f, "data/")
	}
	do := func(t *testing.T, h *Handler, hctx *handler.HandlerContext, op string, params any) *handler.Response {
		return runWithin(t, op, func() *handler.Response {
			resp, err := h.Handle(context.Background(), makeRequest(t, hctx, op, params))
			if err != nil {
				t.Errorf("%s: %v", op, err)
			}
			return resp
		})
	}

	t.Run("fast-forward into an empty copy", func(t *testing.T) {
		f, h, hctx, w := setup(t)
		v, added := remoteVersion(t, f, "remote", n, hash.Hash{})
		if resp := mergeSupplied(t, h, hctx, "data/", v); resp.Status != 200 {
			t.Fatalf("merge answered %d", resp.Status)
		}
		assertOneVersion(t, f, w.take(), hash.Hash{}, v)
		assertBound(t, f, "data/", added)
	})

	t.Run("three-way into a copy with its own file", func(t *testing.T) {
		f, h, hctx, w := setup(t)
		f.putEntity(t, "data/own", "app/doc", map[string]string{"v": "own"})
		old, _ := f.head("data/")
		w.take()
		v, added := remoteVersion(t, f, "remote", n, hash.Hash{})
		resp := mergeSupplied(t, h, hctx, "data/", v)
		res, _ := types.RevisionMergeResultDataFromEntity(resp.Result)
		if resp.Status != 200 || res.Status != "merged" {
			t.Fatalf("merge answered %d %q", resp.Status, res.Status)
		}
		assertOneVersion(t, f, w.take(), old, res.Version)
		assertBound(t, f, "data/", added)
		// No version binds a deletion marker: nothing was deleted.
		for p, hh := range mustCollectBindings(f.cs, f.loadVersion(t, res.Version).Root, "") {
			if types.IsDeletionMarker(hh) {
				t.Errorf("the merge version binds %s to the deletion marker", p)
			}
		}
	})

	t.Run("cherry-pick", func(t *testing.T) {
		f, h, hctx, w := setup(t)
		f.putEntity(t, "data/own", "app/doc", map[string]string{"v": "own"})
		old, _ := f.head("data/")
		w.take()
		picked, added := remoteVersion(t, f, "picked", n, old, old)
		keepOnBranch(t, hctx, "data/", "side", picked)
		resp := do(t, h, hctx, "cherry-pick", types.RevisionCherryPickParamsData{Prefix: "data/", Version: picked})
		res, _ := types.RevisionCherryPickResultDataFromEntity(resp.Result)
		if resp.Status != 200 || res.Status != "cherry_picked" {
			t.Fatalf("cherry-pick answered %d %q", resp.Status, res.Status)
		}
		assertOneVersion(t, f, w.take(), old, res.Version)
		assertBound(t, f, "data/", added)
	})

	t.Run("revert", func(t *testing.T) {
		f, h, hctx, w := setup(t)
		f.putEntity(t, "data/own", "app/doc", map[string]string{"v": "own"})
		base, _ := f.head("data/")
		// A version that deleted "own" (a marker), now at head; reverting it
		// brings "own" back with N writes' worth of nothing else to do.
		ownHash, _ := f.li.Get("data/own")
		delRoot, err := tree.BuildTrie(f.cs, []tree.Binding{{Path: "own", Hash: types.CanonicalDeletionMarkerHash()}})
		if err != nil {
			t.Fatal(err)
		}
		delEnt, _ := types.RevisionEntryData{Root: delRoot, Parents: []hash.Hash{base}}.ToEntity()
		del, _ := f.cs.Put(delEnt)
		if err := f.li.Set(headPath(f.prefixHash("data/")), del); err != nil {
			t.Fatal(err)
		}
		if _, _, err := f.li.Remove("data/own"); err != nil {
			t.Fatal(err)
		}
		old, _ := f.head("data/")
		w.take()
		resp := do(t, h, hctx, "revert", types.RevisionRevertParamsData{Prefix: "data/", Version: del})
		res, _ := types.RevisionRevertResultDataFromEntity(resp.Result)
		if resp.Status != 200 || res.Status != "reverted" {
			t.Fatalf("revert answered %d %q", resp.Status, res.Status)
		}
		assertOneVersion(t, f, w.take(), old, res.Version)
		assertBound(t, f, "data/", map[string]hash.Hash{"own": ownHash})
	})
}

// TestRevApplyRecovers — REV-APPLY-RECOVERS through the applyStopHook seam:
// an apply that stops partway leaves head at the old version and the record
// at system/revision/{H}/applying; at the next start (AutoVersioner.Load)
// the apply completes before anything is served, and head advances once, to
// the version applied. Each stop point is driven: before a binding midway,
// after the last binding and before head moves, and after head moves but
// before the record is removed.
func TestRevApplyRecovers(t *testing.T) {
	const n = 40
	for _, stop := range []struct {
		at string
		i  int
	}{{"bind", n / 2}, {"head", -1}, {"record", -1}} {
		for _, road := range []string{"restart", "next merge", "next write"} {
			t.Run(fmt.Sprintf("%s/%s", stop.at, road), func(t *testing.T) {
				f := newAutoVersionFixture(t)
				drain(t, f)
				f.enableTracking(t, "data/")
				f.enableAutoVersion(t, "data/", nil)
				h := NewHandler()
				h.SetAutoVersioner(f.av)
				hctx := newTestContextWithFixture(f)
				w := watchHead(f, "data/")
				ph := f.prefixHash("data/")

				v, added := remoteVersion(t, f, "remote", n, hash.Hash{})
				applyStopHook = func(at string, i int) bool { return at == stop.at && (stop.i < 0 || i == stop.i) }
				resp, err := h.merge(context.Background(), makeRequest(t, f.underApplier(t, hctx), "merge", suppliedMerge("data/", v)), suppliedWhole(t, f.cs, v))
				applyStopHook = nil
				if err != nil || resp.Status != 500 {
					t.Fatalf("the stopped merge answered %v / %d, want 500", err, resp.Status)
				}
				if rec, ok := f.applying(t, ph); !ok || rec.Version != v {
					t.Fatalf("after the stop the apply record is %v (bound=%v), want %s", rec, ok, v)
				}
				before := w.take()
				if stop.at != "record" && len(before) != 0 {
					t.Fatalf("head moved %d times before the apply finished", len(before))
				}

				switch road {
				case "restart":
					f.av.Load()
				case "next merge":
					// The same version again: the pending apply completes
					// first, and the merge then finds the copy in sync.
					resp := runWithin(t, "merge", func() *handler.Response {
						r, _ := h.merge(context.Background(), makeRequest(t, hctx, "merge", suppliedMerge("data/", v)), supplied{v: {}})
						return r
					})
					res, _ := types.RevisionMergeResultDataFromEntity(resp.Result)
					if resp.Status != 200 || res.Status != "already_in_sync" {
						t.Fatalf("the next merge answered %d %q, want 200 already_in_sync", resp.Status, res.Status)
					}
				case "next write":
					// A running peer: another writer's write reaches
					// auto-version, which completes the apply before it
					// emits. The half-applied tree is never a version.
					f.putEntity(t, "data/zz-other-writer", "app/doc", map[string]string{"v": "w"})
					writes := w.take()
					if stop.at == "record" {
						// head had already moved; only the emit for the write.
						if len(writes) != 1 {
							t.Fatalf("head written %d times after the write, want 1 (the write's emit)", len(writes))
						}
					} else if len(writes) != 2 || writes[0].version != v {
						t.Fatalf("after the write head moved %d times (%v); want the applied version first, then the write's emit", len(writes), writes)
					}
					last := writes[len(writes)-1]
					lv := f.loadVersion(t, last.version)
					if len(lv.Parents) != 1 || lv.Parents[0] != v {
						t.Errorf("the write's version has parents %v, want [%s]: a version stands between the apply and it", lv.Parents, v)
					}
					// (The tracked root when head reached v already held the
					// write, which landed before its cascade completed the
					// apply, so it is not compared here.)
					if _, ok := f.li.Get(applyingPath(ph)); ok {
						t.Errorf("the apply record survived the write's emit")
					}
					assertBound(t, f, "data/", added)
					return
				}

				if _, ok := f.li.Get(applyingPath(ph)); ok {
					t.Errorf("the apply record survived the recovery")
				}
				if got, _ := f.head("data/"); got != v {
					t.Errorf("after recovery head is %s, want the version applied %s", got, v)
				}
				writes := append(before, w.take()...)
				assertOneVersion(t, f, writes, hash.Hash{}, v)
				assertBound(t, f, "data/", added)
			})
		}
	}
}
