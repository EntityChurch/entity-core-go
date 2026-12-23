package localfiles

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
	"go.entitychurch.org/entity-core-go/core/store"
)

// TestARootTheGrantDoesNotCoverIsNotMounted is LF-ROOT-COVER-1 (PROPOSAL-
// WRITING-A-LOCAL-FILES-ROOT-IS-ADMINISTRATION LF-2, in process): a watcher's
// writes are LOCAL-FILES' own code, judged against its grant (core -C Am. 8
// §14; DOMAIN-LOCAL-FILES §9), and a root whose prefix that grant does not
// cover is not mounted. A root at system/evil/, with a file in its host
// directory: StartWatching refuses it, nothing is bound under its prefix, the
// root is not served (a put under the prefix reaches no disk: no root maps
// it), and its watcher state reads error naming the prefix. Controls: a root
// under local/files/ and one under files/ (the files plane's folders) bind
// their files.
//
// Red before 2026-12-10: the watcher wrote through the peer's index, judged
// by nothing. Red before LF-2: the evil root was mounted and its watcher ran,
// refused in one direction only. Mutation: drop rootCovered → StartWatching
// answers nil and the root stays mapped.
func TestARootTheGrantDoesNotCoverIsNotMounted(t *testing.T) {
	cs := store.NewMemoryContentStore()
	li := store.NewMemoryLocationIndex()
	h := testHandler(nil)
	filesOwnGrant(t, h, cs, li)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	defer h.Close()

	for _, tc := range []struct {
		name, prefix string
		covered      bool
	}{{"evil", "system/evil/", false}, {"ok", "local/files/ok/", true}, {"folder", "files/f1/", true}} {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "x.txt"), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := h.AddRoot(tc.name, RootConfigData{Prefix: tc.prefix, FilesystemRoot: dir}, cs, li); err != nil {
			t.Fatal(err)
		}
		err := h.StartWatching(ctx, tc.name, cs, li, hash.Hash{})
		if tc.covered && err != nil {
			t.Fatalf("control: root %s: %v", tc.prefix, err)
		}
		if !tc.covered && !errors.Is(err, ErrRootNotCovered) {
			t.Fatalf("a root at %s, outside LOCAL-FILES' grant, was mounted (StartWatching: %v)", tc.prefix, err)
		}
	}
	deadline := time.Now().Add(5 * time.Second)
	for !(li.Has("local/files/ok/x.txt") && li.Has("files/f1/x.txt")) && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if !li.Has("local/files/ok/x.txt") || !li.Has("files/f1/x.txt") {
		t.Fatal("control: a root under local/files/ or files/ did not bind its file")
	}
	if li.Has("system/evil/x.txt") {
		t.Error("a file was bound at system/evil/, outside LOCAL-FILES' grant")
	}
	if root := h.findRootMapping("system/evil/x.txt", ""); root != nil {
		t.Error("the uncovered root is still mapped, so it is served")
	}
	wh, ok := li.Get("system/config/local/files/watch/evil")
	if !ok {
		t.Fatal("the uncovered root's watcher state was not written")
	}
	ent, _ := cs.Get(wh)
	var wc WatcherConfigData
	if err := ecf.Decode(ent.Data, &wc); err != nil {
		t.Fatal(err)
	}
	if wc.Status != "error" || !strings.Contains(wc.ErrorMessage, "system/evil/") {
		t.Errorf("the uncovered root's watcher state reads %q %q, want error naming its prefix", wc.Status, wc.ErrorMessage)
	}
}
