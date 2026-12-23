package tree

import (
	"testing"

	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// EXTENSION-TREE §3.4.1 "Rebuild-wins on divergence": the tracked root is
// derived from the live tree, so the root the tracker maintains event by
// event MUST equal a full build over the same tree. The two roads read the
// same rule (summaryExcludes); before they did not. The incremental road
// skipped history's and the publisher's writes by their handler tag, which a
// full build cannot see, so a rebuild put system/history/head/... into the
// trie at the value it held then, and every later move of that head left the
// signed root binding a value the tree no longer held (PASS 8,
// published_root.v9_prefix_key_form: the tree face answered 404 under an
// unchanged root). The full build also bound system/tree/root itself, which
// the self-guard (§3.4.1a) keeps out of the trie.
//
// Mutations: drop summaryExcludes from BuildTrieForPrefixFormat → red at the
// history, published-root, signature and self-guard arms; restore the tag
// skip in place of the path rule → red at the untagged-history arm.
func TestRootTracker_IncrementalRootEqualsAFullBuild(t *testing.T) {
	_, cs, li, pid := trackerSetup(t)
	ns := li.(*store.NamespacedIndex)
	writeTrackingConfig(t, cs, li, "sys", "system/", true)

	put := func(path string, typ string, v string, handler string) {
		t.Helper()
		e := makeEntity(t, typ, v)
		if _, err := cs.Put(e); err != nil {
			t.Fatal(err)
		}
		var ctx *store.MutationContext
		if handler != "" {
			ctx = &store.MutationContext{HandlerPattern: handler}
		}
		if _, err := ns.SetWithContext(path, e.ContentHash, ctx); err != nil {
			t.Fatal(err)
		}
	}
	check := func(arm string) {
		t.Helper()
		got, ok := li.Get(rootPathFor("system/", pid))
		if !ok {
			t.Fatalf("%s: no tracked root", arm)
		}
		want, err := BuildTrieForPrefix(cs, li, pid, "system/")
		if err != nil {
			t.Fatal(err)
		}
		if got != want {
			t.Errorf("%s: the tracked root %s is not a full build of the same tree, %s", arm, got, want)
		}
	}

	put("system/app/a", "test/doc", "1", "")
	check("an ordinary write")

	put("system/history/head/x", "system/history/transition", "t1", "system/history")
	put("system/history/head/x", "system/history/transition", "t2", "system/history")
	check("a head history moves")

	put("system/history/config/c", "test/doc", "cfg", "system/tree")
	check("a write under system/history/ by another handler")

	pr := makeEntity(t, types.TypePeerPublishedRoot, "pr1")
	if _, err := cs.Put(pr); err != nil {
		t.Fatal(err)
	}
	if _, err := ns.SetWithContext(types.PublishedRootStoragePath(), pr.ContentHash, &store.MutationContext{HandlerPattern: "publishedroot/publisher"}); err != nil {
		t.Fatal(err)
	}
	sig, err := types.SignatureData{Target: pr.ContentHash, Signature: []byte{1}}.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cs.Put(sig); err != nil {
		t.Fatal(err)
	}
	if _, err := ns.SetWithContext(types.LocalSignaturePath(pr.ContentHash), sig.ContentHash, &store.MutationContext{HandlerPattern: "publishedroot/publisher"}); err != nil {
		t.Fatal(err)
	}
	check("a publish")

	// A signature over anything else is content, and is summarized.
	other := makeEntity(t, "test/doc", "signed")
	cs.Put(other)
	osig, _ := types.SignatureData{Target: other.ContentHash, Signature: []byte{2}}.ToEntity()
	cs.Put(osig)
	before, _ := li.Get(rootPathFor("system/", pid))
	li.Set(types.LocalSignaturePath(other.ContentHash), osig.ContentHash)
	after, _ := li.Get(rootPathFor("system/", pid))
	if before == after {
		t.Error("control: a signature over ordinary content did not move the tracked root")
	}
	check("a signature over content")

	put("system/app/b", "test/doc", "2", "")
	check("an ordinary write after all of the above")
}
