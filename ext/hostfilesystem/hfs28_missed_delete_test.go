package hostfilesystem

import (
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	"go.entitychurch.org/entity-core-go/core/store"
)

// HFS-28 (EXTENSION-HOST-FILESYSTEM Am. 15 A15-3), in process: the deletion
// counterpart of HFS-26. A root of 300 files this peer has seen on its disk;
// a pull unbinds every one, and delivery to the reverse write is dropped for
// every third (forced: the events are never sent). Then the watcher
// rescans.
//
//   - each missed deletion is applied as a delivered one is (18.3): the file
//     leaves its path and is kept in .entity/host-filesystem/recovery/;
//   - no missed path is bound again, so nothing is sent back to the sender;
//   - the delivered deletions land the same way.
//
// Mutation, the row's: a reconciler that leaves a missed deletion alone
// (classifyMissed answering notMissed for it) → the rescan binds all 100
// again, and the sender receives them back.
func TestHFS28_AMissedDeletionIsKeptForRecoveryAndNeverSentBack(t *testing.T) {
	r := newHFS26Rig(t)
	dropped, delivered := map[string]bool{}, map[string]bool{}
	for i, rel := range r.files {
		treePath := RootPrefix("test") + rel
		prev, ok := r.hctx.LocationIndex.Get(treePath)
		if !ok {
			t.Fatalf("setup: %s not bound", rel)
		}
		if _, _, err := r.hctx.LocationIndex.Remove(treePath); err != nil {
			t.Fatal(err)
		}
		if i%3 == 0 {
			dropped[rel] = true
			continue
		}
		delivered[rel] = true
		r.events <- store.TreeChangeEvent{
			Path:         "/" + revTestPeerID + "/" + treePath,
			PeerID:       revTestPeerID,
			PreviousHash: prev,
			ChangeType:   store.ChangeDeleted,
		}
	}
	r.eventually("the delivered deletions did not leave their paths", func() bool {
		for rel := range delivered {
			if _, err := os.Lstat(filepath.Join(r.dir, filepath.FromSlash(rel))); err == nil {
				return false
			}
		}
		return true
	})
	r.rescanned()

	recovered := r.recoveredBodies()
	var rebound, onPath, notKept []string
	for rel := range dropped {
		if _, ok := r.hctx.LocationIndex.Get(RootPrefix("test") + rel); ok {
			rebound = append(rebound, rel)
		}
		if _, err := os.Lstat(filepath.Join(r.dir, filepath.FromSlash(rel))); err == nil {
			onPath = append(onPath, rel)
		}
		if !recovered[rel] {
			notKept = append(notKept, rel)
		}
	}
	for rel := range delivered {
		if _, ok := r.hctx.LocationIndex.Get(RootPrefix("test") + rel); ok {
			rebound = append(rebound, rel)
		}
		if !recovered[rel] {
			notKept = append(notKept, rel)
		}
	}
	if len(rebound) > 0 {
		t.Errorf("HFS-28: %d deleted paths bound again by the rescan (sent back to the sender), e.g. %v", len(rebound), rebound[:min(3, len(rebound))])
	}
	if len(onPath) > 0 {
		t.Errorf("HFS-28: %d of %d missed deletions still at their paths, e.g. %v", len(onPath), len(dropped), onPath[:min(3, len(onPath))])
	}
	if len(notKept) > 0 {
		t.Errorf("HFS-28: %d deleted files not kept in %s, e.g. %v", len(notKept), RecoveryDirName, notKept[:min(3, len(notKept))])
	}
}

// recoveredBodies is the set of file bodies under the root's recovery
// directory. Each rig file's body is its own relative path.
func (r *hfs26Rig) recoveredBodies() map[string]bool {
	r.t.Helper()
	out := map[string]bool{}
	_ = filepath.WalkDir(filepath.Join(r.dir, RecoveryDirName), func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		if b, err := os.ReadFile(p); err == nil {
			out[string(b)] = true
		}
		return nil
	})
	return out
}
