package hostfilesystem

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
)

// HOST-FILESYSTEM Am. 6 17.1 (HFS-14) under Am. 7 18.1, 18.2, 18.5 and
// Am. 8 19.1 (HFS-15, HFS-16, HFS-17): a rescan after lost events unbinds
// what is gone, but only on positive evidence. The root is the directory
// configured, the walk completed, the entity bound is the one this peer saw
// on its disk, and the unbinds are few enough not to wait for the owner.
//
// Mutations, each turning its row red: reconcile skipped → HFS-14; no
// identity check → HFS-15; no hold (or a hold released by a count) →
// HFS-16; reconcile run on an incomplete walk → HFS-17; goneFromDisk
// without the evidence check → the pending-delivery row.

// rescanRig binds files under a fresh root through a watcher whose owner is
// the handler, as StartWatching builds one. No event loop runs, so nothing
// but the scan and the rescan writes the tree.
func rescanRig(t *testing.T, files ...string) (*Handler, *handler.HandlerContext, string, *watcher) {
	t.Helper()
	h, hctx, dir := newTestHandler(t)
	for _, rel := range files {
		p := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(rel), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	h.mu.Lock()
	root := h.roots["test"]
	h.mu.Unlock()
	w, err := newWatcher(root, 10, hctx.Store, hctx.LocationIndex, nil, h.statCache)
	if err != nil {
		t.Fatal(err)
	}
	w.owner = h
	t.Cleanup(w.Stop)
	w.initialScan()
	for _, rel := range files {
		if _, ok := hctx.LocationIndex.Get(RootPrefix("test") + rel); !ok {
			t.Fatalf("setup: %s not bound by the initial scan", rel)
		}
	}
	return h, hctx, dir, w
}

func boundAt(hctx *handler.HandlerContext, rel string) bool {
	_, ok := hctx.LocationIndex.Get(RootPrefix("test") + rel)
	return ok
}

func stateOf(hctx *handler.HandlerContext) WatcherConfigData {
	return watcherState(hctx.Store, hctx.LocationIndex, "test")
}

// HFS-14: a file deleted while events were lost is unbound by the rescan;
// what is still there stays bound.
func TestHFS14_ARescanUnbindsWhatIsGone(t *testing.T) {
	_, hctx, dir, w := rescanRig(t, "a.txt", "b.txt", "c.txt", "sub/d.txt")
	if err := os.Remove(filepath.Join(dir, "a.txt")); err != nil {
		t.Fatal(err)
	}
	w.rescan()
	if boundAt(hctx, "a.txt") {
		t.Error("HFS-14: a.txt was deleted while events were lost and is still bound after the rescan")
	}
	for _, rel := range []string{"b.txt", "c.txt", "sub/d.txt"} {
		if !boundAt(hctx, rel) {
			t.Errorf("HFS-14: %s is on disk and was unbound", rel)
		}
	}
	if s := stateOf(hctx); s.Status != "active" {
		t.Errorf("HFS-14: watcher status %q, want active", s.Status)
	}
}

// HFS-17 (18.5) and HFS-14's control: a walk that fails anywhere unbinds
// nothing, including a deletion it could see.
func TestHFS17_AnIncompleteRescanUnbindsNothing(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads a 000 directory")
	}
	_, hctx, dir, w := rescanRig(t, "a.txt", "b.txt", "c.txt", "sub/d.txt")
	if err := os.Remove(filepath.Join(dir, "a.txt")); err != nil {
		t.Fatal(err)
	}
	locked := filepath.Join(dir, "sub")
	if err := os.Chmod(locked, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(locked, 0o755) })
	w.rescan()
	for _, rel := range []string{"a.txt", "sub/d.txt"} {
		if !boundAt(hctx, rel) {
			t.Errorf("HFS-17: %s was unbound by a rescan whose walk could not read sub/", rel)
		}
	}
	if s := stateOf(hctx); s.Status != "error" {
		t.Errorf("HFS-17: watcher status %q after an incomplete walk, want error", s.Status)
	}
}

// HFS-16 (18.2 as 19.1 rewrites it): a rescan that would unbind every file
// holds; only confirm_hold naming the hold releases it, and clears it. A
// confirm_hold naming an earlier hold releases nothing, and a second hold of
// the same count is not released by the first confirmation.
func TestHFS16_AMassUnbindWaitsForTheOwnerToNameTheHold(t *testing.T) {
	_, hctx, dir, w := rescanRig(t, "a.txt", "b.txt")
	for _, rel := range []string{"a.txt", "b.txt"} {
		if err := os.Remove(filepath.Join(dir, rel)); err != nil {
			t.Fatal(err)
		}
	}
	w.rescan()
	s := stateOf(hctx)
	if s.Status != "held" || s.HeldUnbinds == nil || *s.HeldUnbinds != 2 || s.Hold == "" {
		t.Fatalf("HFS-16: after a rescan that would unbind every file: %+v, want held, 2, a hold", s)
	}
	if !boundAt(hctx, "a.txt") || !boundAt(hctx, "b.txt") {
		t.Fatal("HFS-16: a held rescan unbound a file")
	}
	first := s.Hold

	// R-8: a rescan holding the same set keeps the hold.
	w.rescan()
	if s := stateOf(hctx); s.Hold != first {
		t.Errorf("R-8: a re-hold of the identical set minted %q, want %q kept", s.Hold, first)
	}

	confirm := func(v string) {
		t.Helper()
		if err := updateWatcherState(hctx.Store, hctx.LocationIndex, "test", func(c *WatcherConfigData) { c.ConfirmHold = v }); err != nil {
			t.Fatal(err)
		}
		w.checkConfirm()
	}
	confirm("not-" + first)
	if !boundAt(hctx, "a.txt") {
		t.Fatal("HFS-16: a confirm_hold naming another hold released this one")
	}
	confirm(first)
	if boundAt(hctx, "a.txt") || boundAt(hctx, "b.txt") {
		t.Fatal("HFS-16: confirm_hold equal to the hold did not unbind the held files")
	}
	if s := stateOf(hctx); s.Status != "active" || s.ConfirmHold != "" || s.Hold != "" || s.HeldUnbinds != nil {
		t.Fatalf("HFS-16: after the release: %+v, want active with hold and confirm_hold cleared", s)
	}

	// A second hold of the same count is not released by the old value.
	for _, rel := range []string{"c.txt", "d.txt"} {
		if err := os.WriteFile(filepath.Join(dir, rel), []byte(rel), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	w.initialScan()
	for _, rel := range []string{"c.txt", "d.txt"} {
		if err := os.Remove(filepath.Join(dir, rel)); err != nil {
			t.Fatal(err)
		}
	}
	w.rescan()
	s = stateOf(hctx)
	if s.Status != "held" || s.Hold == first || s.Hold == "" {
		t.Fatalf("HFS-16: a second hold reads %+v, want held under a new identifier", s)
	}
	confirm(first)
	if !boundAt(hctx, "c.txt") {
		t.Fatal("HFS-16: the first hold's confirmation released a second hold of the same count")
	}
}

// HFS-16's fraction: unbinds at or below max_unbind_fraction are applied
// without a hold; above it they are held.
func TestHFS16_TheFractionIsTheOwners(t *testing.T) {
	_, hctx, dir, w := rescanRig(t, "a.txt", "b.txt", "c.txt", "d.txt")
	frac := 0.25
	if err := updateWatcherState(hctx.Store, hctx.LocationIndex, "test", func(c *WatcherConfigData) { c.MaxUnbindFraction = &frac }); err != nil {
		t.Fatal(err)
	}
	for _, rel := range []string{"a.txt", "b.txt"} {
		if err := os.Remove(filepath.Join(dir, rel)); err != nil {
			t.Fatal(err)
		}
	}
	w.rescan()
	if s := stateOf(hctx); s.Status != "held" {
		t.Fatalf("2 of 4 under max_unbind_fraction 0.25: status %q, want held", s.Status)
	}
	if s := stateOf(hctx); s.MaxUnbindFraction == nil || *s.MaxUnbindFraction != frac {
		t.Fatal("a handler write dropped the owner's max_unbind_fraction")
	}
}

// HFS-15 (18.1): the root's directory renamed away and an empty one made at
// its path is not the root. A rescan unbinds nothing, binds nothing, and
// reports root_identity_changed. Control: the original renamed back resumes,
// nothing unbound. And a watcher started on the stranger refuses to start.
func TestHFS15_AnotherDirectoryAtTheRootsPathIsNotTheRoot(t *testing.T) {
	h, hctx, dir, w := rescanRig(t, "a.txt", "b.txt")
	if _, err := rootIdentity(dir); err != nil {
		t.Skipf("no directory identity on this platform: %v", err)
	}
	away := dir + ".away"
	if err := os.Rename(dir, away); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(away) })
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "stranger.txt"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	w.rescan()
	time.Sleep(50 * time.Millisecond) // a flush the rescan armed would have run
	w.flush()
	if !boundAt(hctx, "a.txt") || !boundAt(hctx, "b.txt") {
		t.Fatal("HFS-15: a rescan of another directory at the root's path unbound the root's files")
	}
	if boundAt(hctx, "stranger.txt") {
		t.Fatal("HFS-15: a rescan of another directory at the root's path bound its file")
	}
	if s := stateOf(hctx); s.Status != "error" || s.ErrorMessage != "root_identity_changed" {
		t.Fatalf("HFS-15: watcher state %+v, want error root_identity_changed", s)
	}

	// Started on the stranger: refused (the startup road).
	if err := h.StartWatching(context.Background(), "test", hctx.Store, hctx.LocationIndex, hash.Hash{}); !errors.Is(err, ErrRootIdentityChanged) {
		h.Close()
		t.Fatalf("HFS-15: StartWatching on another directory at the root's path answered %v, want root_identity_changed", err)
	}

	// Control: the original back resumes, with nothing unbound.
	if err := os.RemoveAll(dir); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(away, dir); err != nil {
		t.Fatal(err)
	}
	w.rescan()
	if !boundAt(hctx, "a.txt") || !boundAt(hctx, "b.txt") {
		t.Fatal("HFS-15 control: the original renamed back, and a file was unbound")
	}
	if s := stateOf(hctx); s.Status != "active" {
		t.Fatalf("HFS-15 control: watcher state %+v, want active", s)
	}
}

// §5.6 at go: a binding whose entity this peer never saw on its disk (a
// delivery whose reverse write has not landed) is not unbound by a rescan
// that does not find it. Unbinding it would send the deletion of a file
// another peer just delivered to every replica.
func TestHFS14_ADeliveryNotYetOnDiskIsNotUnbound(t *testing.T) {
	_, hctx, dir, w := rescanRig(t, "a.txt", "b.txt", "c.txt", "d.txt")
	// Bind e.txt as a delivery would, with nothing written to disk: the
	// entity bound at a.txt, so it is a file entry the tree knows.
	ah, _ := hctx.LocationIndex.Get(RootPrefix("test") + "a.txt")
	if err := hctx.LocationIndex.Set(RootPrefix("test")+"e.txt", ah); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(filepath.Join(dir, "e.txt")); !os.IsNotExist(err) {
		t.Fatal("setup: e.txt is on disk")
	}
	w.rescan()
	if !boundAt(hctx, "e.txt") {
		t.Fatal("a delivery whose write had not landed was unbound by a rescan")
	}
}
