package revision

import (
	"testing"
	"time"

	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/tree"
)

// TestHeadSection_ATranscriptionsWriteIntoAnotherHeldPrefixIsVersioned is
// R18-2 across nested prefixes (rust -14-n R-14n-1). A transcription of
// data/sub/ writes data/sub/y while a transcription of data/ holds data/.
// The write is not data/'s own transcription's, so data/'s config versions it
// (§6.1: only "a write made by a transcription of this prefix" is skipped).
// And the two must not deadlock: each one's writes reach the other's prefix.
func TestHeadSection_ATranscriptionsWriteIntoAnotherHeldPrefixIsVersioned(t *testing.T) {
	f := newAutoVersionFixture(t)
	f.enableTracking(t, "data/")
	f.enableTracking(t, "data/sub/")
	f.enableAutoVersion(t, "data/", nil)
	f.enableAutoVersion(t, "data/sub/", nil)
	f.putEntity(t, "data/sub/seed", "test/doc", map[string]string{"v": "seed"})

	outer := resolvePrefix("data/", f.nsID)
	inner := resolvePrefix("data/sub/", f.nsID)
	x := f.putEntity(t, "", "test/doc", map[string]string{"v": "x"})
	y := f.putEntity(t, "", "test/doc", map[string]string{"v": "y"})
	ctx := func(op string) *store.MutationContext {
		return &store.MutationContext{HandlerPattern: handlerPattern, Operation: op}
	}

	outerHeld := make(chan struct{})
	innerDone := make(chan struct{})
	outerDone := make(chan struct{})
	go func() {
		end := f.av.BeginTranscription(outer)
		close(outerHeld)
		// Give the inner transcription the chance to run inside this one.
		time.Sleep(50 * time.Millisecond)
		if _, err := f.li.(*store.NamespacedIndex).SetWithContext("data/sub/x", x, ctx("merge")); err != nil {
			t.Error(err)
		}
		end()
		close(outerDone)
	}()
	go func() {
		<-outerHeld
		end := f.av.BeginTranscription(inner)
		if _, err := f.li.(*store.NamespacedIndex).SetWithContext("data/sub/y", y, ctx("merge")); err != nil {
			t.Error(err)
		}
		end()
		close(innerDone)
	}()
	for _, c := range []chan struct{}{outerDone, innerDone} {
		select {
		case <-c:
		case <-time.After(5 * time.Second):
			t.Fatal("deadlock: two transcriptions of nested prefixes did not finish")
		}
	}

	head, ok := f.head("data/")
	if !ok {
		t.Fatal("data/ has no head")
	}
	v := f.loadVersion(t, head)
	got, found, err := tree.TrieGet(f.cs, v.Root, "sub/y")
	if err != nil {
		t.Fatal(err)
	}
	if !found || got != y {
		t.Fatalf("data/'s head does not bind sub/y, the inner transcription's write (found %v)", found)
	}
}

// TestHeadSection_CommitWaitsForTheSection is R18-2's second head writer at
// go: commit reads head and binds it, and an emit landed between the two
// would be orphaned. It runs in the head section, so while another head
// writer holds it, commit waits, and once released it chains from that
// writer's head.
func TestHeadSection_CommitWaitsForTheSection(t *testing.T) {
	f := newAutoVersionFixture(t)
	drain(t, f)
	h := NewHandler()
	h.SetAutoVersioner(f.av)
	hctx := newTestContextWithFixture(f)
	f.putEntity(t, "data/a", "test/doc", map[string]string{"v": "a"})
	before := commitPrefix(t, h, hctx, "data/")

	// Another head writer holds the section, and moves head while it does.
	end := f.av.BeginTranscription(resolvePrefix("other/", f.nsID))
	done := make(chan hash.Hash, 1)
	go func() { done <- commitPrefix(t, h, hctx, "data/") }()
	select {
	case <-done:
		end()
		t.Fatal("commit ran while another head writer held the section")
	case <-time.After(100 * time.Millisecond):
	}
	moved := f.putEntity(t, "", "test/doc", map[string]string{"v": "moved"})
	movedVer := versionOf(t, f.cs, map[string]hash.Hash{"a": moved})
	ph := f.prefixHash("data/")
	if err := f.li.Set(headPath(ph), movedVer); err != nil {
		t.Fatal(err)
	}
	end()

	var after hash.Hash
	select {
	case after = <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("commit did not finish after the section was released")
	}
	v := f.loadVersion(t, after)
	if len(v.Parents) != 1 || v.Parents[0] != movedVer {
		t.Fatalf("commit chained from %v, want the head the holder left (%s), not %s", v.Parents, movedVer, before)
	}
}
