package hostfilesystem

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/peer"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// TestARootTheGrantDoesNotCoverIsNotMounted is LF-ROOT-COVER-1 (PROPOSAL-
// WRITING-A-LOCAL-FILES-ROOT-IS-ADMINISTRATION LF-2), under HOST-FILESYSTEM
// 0.1: a watcher's writes are the extension's own code, judged against its
// grant (core -C Am. 8 §14; §9), and a root that grant does not cover is not
// mounted. Every root's prefix is now host/filesystem/{root}/ (§2.5), so a
// root outside the declared grant cannot be configured at all; what remains
// is a bridge whose bound grant does not cover the root's prefix (a deployment
// that narrowed it). StartWatching refuses its root,
// nothing is bound under the prefix, the root is not served, and its
// watcher state reads error naming the prefix. Control: the same root under
// a bridge whose grant is bound binds its file.
//
// Mutation: drop rootCovered → StartWatching answers nil and the root stays
// mapped.
func TestARootTheGrantDoesNotCoverIsNotMounted(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	for _, covered := range []bool{false, true} {
		cs := store.NewMemoryContentStore()
		li := store.NewMemoryLocationIndex()
		h := testHandler(nil)
		if covered {
			filesOwnGrant(t, h, cs, li)
		} else {
			// A grant bound without the tree entry over host/filesystem/*:
			// it reaches the watcher state, not the root's prefix.
			kp := fixturePeer(t, h)
			id, _ := kp.IdentityEntity()
			var narrowed []types.GrantEntry
			for _, g := range testHandler(nil).Manifest().InternalScope {
				if len(g.Resources.Include) == 1 && g.Resources.Include[0] == "host/filesystem/*" {
					continue
				}
				narrowed = append(narrowed, g)
			}
			if _, err := peer.InstallHandlerGrant(kp, id, cs, li, handlerPattern, narrowed); err != nil {
				t.Fatal(err)
			}
		}
		defer h.Close()
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "x.txt"), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := h.AddRoot("ok", RootConfigData{FilesystemRoot: dir}, cs, li); err != nil {
			t.Fatal(err)
		}
		err := h.StartWatching(ctx, "ok", cs, li, hash.Hash{})
		if covered {
			if err != nil {
				t.Fatalf("control: %v", err)
			}
			deadline := time.Now().Add(5 * time.Second)
			for !li.Has("host/filesystem/ok/x.txt") && time.Now().Before(deadline) {
				time.Sleep(20 * time.Millisecond)
			}
			if !li.Has("host/filesystem/ok/x.txt") {
				t.Fatal("control: a root under a bound grant did not bind its file")
			}
			continue
		}
		if !errors.Is(err, ErrRootNotCovered) {
			t.Fatalf("a root its bridge holds no grant for was mounted (StartWatching: %v)", err)
		}
		time.Sleep(100 * time.Millisecond)
		if li.Has("host/filesystem/ok/x.txt") {
			t.Error("a file was bound under a root its bridge holds no grant for")
		}
		if root := h.findRootMapping("host/filesystem/ok/x.txt", ""); root != nil {
			t.Error("the uncovered root is still mapped, so it is served")
		}
		wh, ok := li.Get(watchPathPrefix + "ok")
		if !ok {
			t.Fatal("the uncovered root's watcher state was not written")
		}
		ent, _ := cs.Get(wh)
		var wc WatcherConfigData
		if err := ecf.Decode(ent.Data, &wc); err != nil {
			t.Fatal(err)
		}
		if wc.Status != "error" || !strings.Contains(wc.ErrorMessage, "host/filesystem/ok/") {
			t.Errorf("the uncovered root's watcher state reads %q %q, want error naming its prefix", wc.Status, wc.ErrorMessage)
		}
	}
}
