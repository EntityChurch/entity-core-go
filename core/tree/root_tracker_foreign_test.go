package tree

import (
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// TestRootTrackerNeverBuildsOnARootItDidNotWrite: a binding at the tracked
// root path that reached the index without the tracker seeing it (no sync
// hook fired — a restored store, a write below the hooks) is not taken as the
// base of the next incremental root, and is never reported by Root. Before
// 2026-11-24 applyEventBody TriePut onto whatever the path bound, so a forged
// node's buckets entered every later root (arch -24-a §2.4).
func TestRootTrackerNeverBuildsOnARootItDidNotWrite(t *testing.T) {
	kp, _ := crypto.Generate()
	pid := string(kp.PeerID())
	id, _ := kp.IdentityEntity()
	cs := store.NewMemoryContentStore()
	raw := store.NewMemoryLocationIndex()
	events := make(chan store.TreeChangeEvent, 512)
	done := make(chan struct{})
	defer close(done)
	notifying := store.NewNotifyingLocationIndex(raw, events, done)
	tr := NewRootTracker(cs, pid, nil)
	notifying.AddNamedSyncHook("root-tracker", tr.OnTreeChange)
	li := store.NewNamespacedIndex(notifying, pid)
	tr.SetLocationIndex(li)
	installSignedTreeGrant(t, cs, li, kp)
	tr.SetLocalPeerID(pid, id.ContentHash)
	tr.Load()

	const prefix = "system/"
	cfg, _ := types.TrackingConfigData{Prefix: prefix, Enabled: true}.ToEntity()
	_, _ = cs.Put(cfg)
	if err := li.Set("system/tree/tracking-config/test", cfg.ContentHash); err != nil {
		t.Fatal(err)
	}
	put := func(path, body string) hash.Hash {
		t.Helper()
		b, _ := ecf.Encode(map[string]string{"body": body})
		e, _ := entity.NewEntity("test/doc", cbor.RawMessage(b))
		_, _ = cs.Put(e)
		if err := li.Set(path, e.ContentHash); err != nil {
			t.Fatal(err)
		}
		return e.ContentHash
	}
	put("system/test/a", "a")
	legit, ok := tr.Root(prefix)
	if !ok {
		t.Fatal("setup: no tracked root")
	}

	secret := put("data/secret", "not under the prefix")
	forged, err := TriePut(cs, legit, "leak", secret)
	if err != nil {
		t.Fatal(err)
	}
	// Below the hooks: the tracker never sees this write.
	if err := raw.Set(store.QualifyPath(pid, RootStoragePath(prefix, pid)), forged); err != nil {
		t.Fatal(err)
	}
	if h, ok := tr.Root(prefix); ok && h == forged {
		t.Error("Root reports a binding the tracker did not write")
	}
	if tr.Wrote(prefix, forged) {
		t.Error("Wrote reports a root the tracker did not write")
	}

	put("system/test/b", "b")
	next, ok := tr.Root(prefix)
	if !ok {
		t.Fatal("no tracked root after a change")
	}
	if _, in := CollectNodeClosure(cs, next)[secret]; in {
		t.Fatal("the tracker built its next root on a node it did not write")
	}
}

// TestRootTrackerTwoSpellingsOfOnePrefixShareTheirRoot: "system/" and
// "/{peer}/system/" are one prefix at one storage path (RootStoragePath). A
// write the tracker makes for either is its own write for both. When the
// root it wrote was recorded per spelling, each spelling's write read as
// foreign to the other, and the repair, run inside the write that held the
// other's prefix lock, deadlocked the write (the gate's
// auto_version.rev_reqexcl_prefix_frame, a published root at system/ beside
// a revision config at /{peer}/system/, timed out).
func TestRootTrackerTwoSpellingsOfOnePrefixShareTheirRoot(t *testing.T) {
	kp, _ := crypto.Generate()
	pid := string(kp.PeerID())
	id, _ := kp.IdentityEntity()
	cs := store.NewMemoryContentStore()
	events := make(chan store.TreeChangeEvent, 512)
	done := make(chan struct{})
	defer close(done)
	notifying := store.NewNotifyingLocationIndex(store.NewMemoryLocationIndex(), events, done)
	tr := NewRootTracker(cs, pid, nil)
	notifying.AddNamedSyncHook("root-tracker", tr.OnTreeChange)
	li := store.NewNamespacedIndex(notifying, pid)
	tr.SetLocationIndex(li)
	installSignedTreeGrant(t, cs, li, kp)
	tr.SetLocalPeerID(pid, id.ContentHash)
	tr.Load()

	finished := make(chan struct{})
	go func() {
		defer close(finished)
		for i, prefix := range []string{"system/", "/" + pid + "/system/"} {
			cfg, _ := types.TrackingConfigData{Prefix: prefix, Enabled: true}.ToEntity()
			_, _ = cs.Put(cfg)
			_ = li.Set("system/tree/tracking-config/spelling-"+string(rune('a'+i)), cfg.ContentHash)
		}
		for i := 0; i < 5; i++ {
			b, _ := ecf.Encode(map[string]int{"n": i})
			e, _ := entity.NewEntity("test/doc", cbor.RawMessage(b))
			_, _ = cs.Put(e)
			_ = li.Set("system/test/doc", e.ContentHash)
		}
	}()
	select {
	case <-finished:
	case <-time.After(5 * time.Second):
		t.Fatal("a write under a prefix tracked in two spellings did not complete: the tracker's own write read as foreign")
	}
	a, okA := tr.Root("system/")
	b, okB := tr.Root("/" + pid + "/system/")
	if !okA || !okB || a != b {
		t.Errorf("one storage path, two answers: %s (%v) and %s (%v)", a, okA, b, okB)
	}
}
