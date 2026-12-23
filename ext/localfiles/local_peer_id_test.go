package localfiles

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/peer"
	"go.entitychurch.org/entity-core-go/core/store"
)

// TestAWatcherStartsWithNoReverseWriteOnceThePeerIsNamed is workbench-go
// W-18a-1: an embedder that writes tree→disk itself, and runs no reverse-write
// loop, names the local peer with SetLocalPeerID and its watcher binds. Before
// the setter the only thing that named the peer was StartReverseWrite, so such
// an embedder could not start a watcher at all.
//
// Mutation: SetLocalPeerID that does not assign → the watcher still refuses.
func TestAWatcherStartsWithNoReverseWriteOnceThePeerIsNamed(t *testing.T) {
	cs := store.NewMemoryContentStore()
	li := store.NewMemoryLocationIndex()
	h := testHandler(nil)
	kp, err := crypto.Generate()
	if err != nil {
		t.Fatal(err)
	}
	id, err := kp.IdentityEntity()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := peer.InstallHandlerGrant(kp, id, cs, li, handlerPattern, testHandler(nil).Manifest().InternalScope); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	defer h.Close()

	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "x.txt"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := h.AddRoot("notes", RootConfigData{Prefix: "local/files/notes/", FilesystemRoot: dir}, cs, li); err != nil {
		t.Fatal(err)
	}
	if err := h.StartWatching(ctx, "notes", cs, li, hash.Hash{}); err == nil || !strings.Contains(err.Error(), "not named") {
		t.Fatalf("control: a watcher started with no local peer named (StartWatching: %v)", err)
	}

	if err := h.SetLocalPeerID(kp.PeerID()); err != nil {
		t.Fatal(err)
	}
	if err := h.StartWatching(ctx, "notes", cs, li, hash.Hash{}); err != nil {
		t.Fatalf("the peer is named and no reverse write runs, and the watcher refused: %v", err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for !li.Has("local/files/notes/x.txt") && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if !li.Has("local/files/notes/x.txt") {
		t.Fatal("the watcher started and bound nothing")
	}
}

// TestSetLocalPeerIDRefusesAnUndecodableIDAndARename: an id that does not
// decode (§7.4) names nothing, and once named the handler is not renamed —
// every running watcher judges its writes in the first frame. Naming the same
// peer again is not a rename.
func TestSetLocalPeerIDRefusesAnUndecodableIDAndARename(t *testing.T) {
	h := testHandler(nil)
	if err := h.SetLocalPeerID(crypto.PeerID("not-a-peer-id")); err == nil {
		t.Fatal("an id that does not decode was accepted")
	}
	if err := h.SetLocalPeerID(""); err == nil {
		t.Fatal("an empty id was accepted")
	}
	a, err := crypto.Generate()
	if err != nil {
		t.Fatal(err)
	}
	b, err := crypto.Generate()
	if err != nil {
		t.Fatal(err)
	}
	if err := h.SetLocalPeerID(a.PeerID()); err != nil {
		t.Fatal(err)
	}
	if err := h.SetLocalPeerID(a.PeerID()); err != nil {
		t.Fatalf("naming the same peer again was refused: %v", err)
	}
	if err := h.SetLocalPeerID(b.PeerID()); err == nil {
		t.Fatal("a named handler was renamed")
	}
	h.mu.Lock()
	got := h.localNS
	h.mu.Unlock()
	if got != string(a.PeerID()) {
		t.Fatalf("local peer is %q, want the first name %q", got, a.PeerID())
	}
}
