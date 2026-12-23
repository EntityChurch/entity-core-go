package follow

import (
	"context"
	"log"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/peer"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/ext/content"
	"go.entitychurch.org/entity-core-go/ext/hostfilesystem"
)

// The disk half of the follow (DOMAIN-LOCAL-FILES v1.6 DRAFT 4 §11a L-1,
// L-2; APP-CONVENTION-FILES FILES-RECORD-PORTABLE, FILES-NO-BOUNCE): two
// peers, each with the folder mounted on its own disk, following each
// other. A file made on one disk is one record on both peers, and the
// follower's disk receiving the same bytes binds nothing, so nothing
// returns to the peer it came from.
//
// The bytes reach the follower's disk by the host's byte leg (F-14), which
// this test plays by writing them: a merge is the follow capability's
// write, and that capability reads nothing from system/content, so the
// mount's reverse write does not admit the blob for it. That is the
// reverse write's admission rule holding, not a defect here.

const watcherSettle = 3500 * time.Millisecond // StartWatching's 2 s debounce, and margin

type mountedPeer struct {
	*meshPeer
	dir string
}

func newMountedPeer(t *testing.T, name string) mountedPeer {
	t.Helper()
	// A person's folder mounted at its own prefix: a root is at
	// host/filesystem/{root}/ and nowhere else (HOST-FILESYSTEM proposal Am. 4
	// §15.1; F-7's mount row withdrawn, FILES Am. 19). A folder is kept the
	// same as a root by a link DRAFT 2 has not chosen (§15.3).
	t.Skip("a root mounted at a person's folder is withdrawn (HOST-FILESYSTEM proposal Am. 4 §15.1); held until §15.3's link exists")
	events := make(chan store.TreeChangeEvent, 256)
	m := newMeshPeer(t, name, peer.WithTreeEventSink(events))
	dir := t.TempDir()
	h := hostfilesystem.NewHandler(log.New(testLogWriter{t, name}, "", 0))
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	h.StartReverseWrite(ctx, events, m.cs, m.li, string(m.p.PeerID()))
	// LOCAL-FILES' declared grant, as a peer installs it when the handler is
	// registered: its watcher writes under it, and a root it does not cover
	// is not mounted (DOMAIN-LOCAL-FILES LF-2; the folder is under files/*).
	if _, err := peer.InstallHandlerGrant(m.kp, m.p.Identity(), m.cs, m.li, h.Manifest().Pattern, h.Manifest().InternalScope); err != nil {
		t.Fatal(err)
	}
	// L-10: an embedder declares the peer's own state before any root. These
	// peers keep their store in memory; their state directory is a temp dir
	// beside the root, never inside it.
	if err := h.SetExclusions(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	if err := h.AddRoot("f1", hostfilesystem.RootConfigData{FilesystemRoot: dir}, m.cs, m.li); err != nil {
		t.Fatal(err)
	}
	if err := h.StartWatching(ctx, "f1", m.cs, m.li, m.p.Identity().ContentHash); err != nil {
		t.Fatal(err)
	}
	return mountedPeer{m, dir}
}

type testLogWriter struct {
	t    *testing.T
	name string
}

func (w testLogWriter) Write(b []byte) (int, error) {
	w.t.Logf("[%s] %s", w.name, b)
	return len(b), nil
}

// still asserts that nothing moved on either peer over one watcher settle.
func still(t *testing.T, peers []*meshPeer, what string) {
	t.Helper()
	type snap struct {
		head  hash.Hash
		files string
	}
	before := make([]snap, len(peers))
	for i, m := range peers {
		before[i] = snap{m.head(), describe(m.files())}
	}
	time.Sleep(watcherSettle)
	for i, m := range peers {
		if now := (snap{m.head(), describe(m.files())}); now != before[i] {
			t.Fatalf("%s: [%s] moved: head %s → %s, files %s → %s", what, m.name, before[i].head, now.head, before[i].files, now.files)
		}
	}
}

// recordAt is the file entry a path binds (FILES A14-1).
func recordAt(t *testing.T, m *meshPeer, name string) hostfilesystem.BundleFileData {
	t.Helper()
	e, ok := m.cs.Get(m.files()[name])
	if !ok {
		t.Fatalf("[%s] %s binds nothing held", m.name, name)
	}
	rec, err := hostfilesystem.BundleFileDataFromEntity(e)
	if err != nil {
		t.Fatalf("[%s] %s: %v", m.name, name, err)
	}
	return rec
}

// TestMesh_AFileMadeOnOneDiskIsOneRecordOnBothAndDoesNotBounceBack.
//
// Mutation witness: remove L-2 from the watcher's flush and the "the byte
// leg lands" step reds. The follower's watcher binds a record stamped with
// its own disk's time, which is a new version, and the origin pulls it.
func TestMesh_AFileMadeOnOneDiskIsOneRecordOnBothAndDoesNotBounceBack(t *testing.T) {
	a, b := newMountedPeer(t, "a"), newMountedPeer(t, "b")
	peers := []*meshPeer{a.meshPeer, b.meshPeer}
	wireMesh(t, peers)

	body := []byte("made on a's disk\n")
	if err := os.WriteFile(filepath.Join(a.dir, "n.txt"), body, 0o644); err != nil {
		t.Fatal(err)
	}
	got := converged(t, peers, "a file made on a's disk", func(f map[string]hash.Hash) bool { _, ok := f["n.txt"]; return ok })
	recordAt(t, a.meshPeer, "n.txt")
	for p, h := range got {
		if !strings.HasPrefix(p, ".folder/declared/") {
			continue
		}
		e, _ := a.cs.Get(h)
		var d hostfilesystem.DeclarationData
		if ecf.Decode(e.Data, &d) == nil && d.MediaType != nil {
			t.Errorf("the declaration beside n.txt carries a media type nobody declared: %q", *d.MediaType)
		}
	}

	// The byte leg lands on b's disk: the same bytes, at b's own time.
	if err := os.WriteFile(filepath.Join(b.dir, "n.txt"), body, 0o644); err != nil {
		t.Fatal(err)
	}
	still(t, peers, "the byte leg lands on b's disk")
	if b.files()["n.txt"] != got["n.txt"] {
		t.Fatal("b rebound n.txt after its disk received the bytes it already names (L-2)")
	}

	// A touch on either disk is not an edit.
	later := time.Now().Add(time.Hour)
	if err := os.Chtimes(filepath.Join(a.dir, "n.txt"), later, later); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(filepath.Join(b.dir, "n.txt"), later, later); err != nil {
		t.Fatal(err)
	}
	still(t, peers, "a touch on both disks")

	// The anti-vacuity arm: an edit on b's disk is a change, and reaches a.
	edited := []byte("edited on b's disk\n")
	if err := os.WriteFile(filepath.Join(b.dir, "n.txt"), edited, 0o644); err != nil {
		t.Fatal(err)
	}
	converged(t, peers, "an edit on b's disk", func(f map[string]hash.Hash) bool { return f["n.txt"] != got["n.txt"] })
	if eb, _, _ := content.BuildCanonical(edited); recordAt(t, a.meshPeer, "n.txt").Content != eb.ContentHash {
		t.Fatal("a holds a record for n.txt that is not b's edit")
	}
}
