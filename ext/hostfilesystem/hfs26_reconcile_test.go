package hostfilesystem

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/ext/content"
)

// HFS-26 (EXTENSION-HOST-FILESYSTEM Am. 14 A14-2), in process: a root of 300
// files this peer has seen on its disk; a pull binds a new version of each,
// and delivery to the reverse write is dropped for every third one (forced:
// the events are never sent, and the loss hook runs, as the core's fan-out
// does on a full sink). Then the watcher rescans.
//
//   - no bound entity is replaced by the disk's older bytes, so no rollback
//     is bound to be sent on;
//   - each missed file is recorded pending with no writer, and its disk
//     keeps the old bytes: nothing is written for nobody;
//   - the delivered files land;
//   - a later write of one missed path, with its writer, lands.
//
// Mutation, the row's: a reconciler that reads the dropped paths as local
// changes (classifyMissed answering notMissed) → the rescan binds the old
// bytes over all 100.

type hfs26Rig struct {
	t      *testing.T
	h      *Handler
	hctx   *handler.HandlerContext
	dir    string
	w      *watcher
	events chan store.TreeChangeEvent
	files  []string
}

func newHFS26Rig(t *testing.T) *hfs26Rig {
	t.Helper()
	files := make([]string, 300)
	for i := range files {
		files[i] = fmt.Sprintf("d%d/f%03d.txt", i%10, i)
	}
	h, hctx, dir, w := rescanRig(t, files...)
	events := make(chan store.TreeChangeEvent, 16)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() { cancel(); h.reversing.Wait() })
	h.StartReverseWrite(ctx, events, hctx.Store, hctx.LocationIndex, revTestPeerID)
	return &hfs26Rig{t: t, h: h, hctx: hctx, dir: dir, w: w, events: events, files: files}
}

// version binds a new version of rel, as a pull does: its blob and chunks
// held, the entry bound. It returns the entry and what a writer supplied.
func (r *hfs26Rig) version(rel, body string) (hash.Hash, map[hash.Hash]entity.Entity) {
	r.t.Helper()
	blob, chunks, err := content.BuildCanonical([]byte(body))
	if err != nil {
		r.t.Fatal(err)
	}
	closure := map[hash.Hash]entity.Entity{blob.ContentHash: blob}
	for _, c := range append(chunks, blob) {
		if _, err := r.hctx.Store.Put(c); err != nil {
			r.t.Fatal(err)
		}
		closure[c.ContentHash] = c
	}
	fe, err := BundleFileData{Content: blob.ContentHash}.ToEntity()
	if err != nil {
		r.t.Fatal(err)
	}
	if _, err := r.hctx.Store.Put(fe); err != nil {
		r.t.Fatal(err)
	}
	if err := r.hctx.LocationIndex.Set(RootPrefix("test")+rel, fe.ContentHash); err != nil {
		r.t.Fatal(err)
	}
	return fe.ContentHash, closure
}

// deliver sends rel's event with a writer who supplied closure.
func (r *hfs26Rig) deliver(rel string, ent hash.Hash, closure map[hash.Hash]entity.Entity) {
	r.events <- store.TreeChangeEvent{
		Path:       "/" + revTestPeerID + "/" + RootPrefix("test") + rel,
		PeerID:     revTestPeerID,
		Hash:       ent,
		ChangeType: store.ChangeModified,
		Context: &store.MutationContext{Supplied: func(h hash.Hash) (entity.Entity, bool) {
			e, ok := closure[h]
			return e, ok
		}},
	}
}

func (r *hfs26Rig) onDisk(rel string) string {
	b, _ := os.ReadFile(filepath.Join(r.dir, filepath.FromSlash(rel)))
	return string(b)
}

func (r *hfs26Rig) eventually(what string, cond func() bool) {
	r.t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	r.t.Fatalf("HFS-26: %s", what)
}

// pendingForNobody is whether rel is pending for ent with no writer.
func (r *hfs26Rig) pendingForNobody(rel string, ent hash.Hash) bool {
	r.h.pending.mu.Lock()
	defer r.h.pending.mu.Unlock()
	st, ok := r.h.pending.byRoot["test"][RootPrefix("test")+rel]
	return ok && st.rec.Entity == ent && st.admit == nil
}

// pull binds v2 of every file; every third event is dropped.
func (r *hfs26Rig) pull() (dropped, delivered map[string]hash.Hash) {
	dropped, delivered = map[string]hash.Hash{}, map[string]hash.Hash{}
	for i, rel := range r.files {
		ent, closure := r.version(rel, "v2 "+rel)
		if i%3 == 0 {
			dropped[rel] = ent
			continue
		}
		delivered[rel] = ent
		r.deliver(rel, ent, closure)
	}
	return dropped, delivered
}

// rescanned forces the watcher's rescan and flushes what it queued.
func (r *hfs26Rig) rescanned() {
	r.w.rescan()
	r.w.flush()
}

func (r *hfs26Rig) noRollback(dropped, delivered map[string]hash.Hash) {
	r.t.Helper()
	var rolled, written, notPending []string
	for rel, ent := range dropped {
		if got, _ := r.hctx.LocationIndex.Get(RootPrefix("test") + rel); got != ent {
			rolled = append(rolled, rel)
		}
		if r.onDisk(rel) != rel {
			written = append(written, rel)
		}
		if !r.pendingForNobody(rel, ent) {
			notPending = append(notPending, rel)
		}
	}
	for rel, ent := range delivered {
		if got, _ := r.hctx.LocationIndex.Get(RootPrefix("test") + rel); got != ent {
			rolled = append(rolled, rel)
		}
	}
	if len(rolled) > 0 {
		r.t.Errorf("HFS-26: %d of %d bindings replaced by the disk's older bytes (a rollback to send on), e.g. %v", len(rolled), len(r.files), rolled[:min(3, len(rolled))])
	}
	if len(written) > 0 {
		r.t.Errorf("HFS-26: %d missed files written to the disk for no writer, e.g. %v", len(written), written[:min(3, len(written))])
	}
	if len(notPending) > 0 {
		r.t.Errorf("HFS-26: %d of %d missed files not pending for no writer, e.g. %v", len(notPending), len(dropped), notPending[:min(3, len(notPending))])
	}
}

func TestHFS26_ALostIncomingWriteIsPendingForNobodyAndNeverRolledBack(t *testing.T) {
	r := newHFS26Rig(t)
	dropped, delivered := r.pull()
	r.h.NoteEventsLost() // what the core's loss hook runs

	r.eventually("the delivered files did not land", func() bool {
		for rel := range delivered {
			if r.onDisk(rel) != "v2 "+rel {
				return false
			}
		}
		return true
	})
	r.eventually("the reconcile after the drop recorded no missed write", func() bool {
		for rel, ent := range dropped {
			if !r.pendingForNobody(rel, ent) {
				return false
			}
		}
		return true
	})

	r.rescanned()
	r.noRollback(dropped, delivered)

	// A later write of one missed path, with its writer, lands.
	var one string
	for rel := range dropped {
		one = rel
		break
	}
	ent, closure := r.version(one, "v3 "+one)
	r.deliver(one, ent, closure)
	r.eventually(one+" written again did not land", func() bool { return r.onDisk(one) == "v3 "+one })
	if _, still := r.h.pendingFor("test", RootPrefix("test")+one); still {
		t.Errorf("HFS-26: %s landed and is still pending", one)
	}
}

// The rule holds with no drop detected: a rescan that meets the disk still
// holding what this peer last saw, under a tree that moved, records the
// missed write itself and indexes nothing over it.
func TestHFS26_TheRescanAloneNeverRollsBackAMissedWrite(t *testing.T) {
	r := newHFS26Rig(t)
	dropped, delivered := r.pull()
	r.eventually("the delivered files did not land", func() bool {
		for rel := range delivered {
			if r.onDisk(rel) != "v2 "+rel {
				return false
			}
		}
		return true
	})
	r.rescanned()
	r.noRollback(dropped, delivered)
}

// bindVersion binds a new file entry for rel holding body, as a pull does:
// the blob and chunks held, the entry bound. It returns the entry.
func bindVersion(t *testing.T, cs store.ContentStore, li store.LocationIndex, rel, body string) hash.Hash {
	t.Helper()
	blob, chunks, err := content.BuildCanonical([]byte(body))
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range append(chunks, blob) {
		if _, err := cs.Put(c); err != nil {
			t.Fatal(err)
		}
	}
	fe, err := BundleFileData{Content: blob.ContentHash}.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cs.Put(fe); err != nil {
		t.Fatal(err)
	}
	if err := li.Set(RootPrefix("test")+rel, fe.ContentHash); err != nil {
		t.Fatal(err)
	}
	return fe.ContentHash
}

// HFS-26 at a start (A14-2: "and at every start"): a pull bound new versions
// of 10 files while their events were lost with the process. At the next
// start the disk still holds what this peer last saw at each, which the
// evidence kept under .entity/host-filesystem/ says, so none is indexed over
// the tree: each is pending for no writer. Controls: a file edited while the
// peer was down, and one created then, are indexed as the local changes they
// are.
//
// Mutation: the evidence not restored (loadSeen a no-op) → the initial scan
// binds the old bytes over all 10.
func TestHFS26_AWriteLostAtShutdownIsRecognizedAtTheNextStart(t *testing.T) {
	h1, hctx, dir := newTestHandler(t)
	cs, li := hctx.Store, hctx.LocationIndex
	var files []string
	for i := 0; i < 30; i++ {
		files = append(files, fmt.Sprintf("a/f%02d.txt", i))
	}
	for _, rel := range files {
		p := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(rel), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	if err := h1.StartWatching(ctx, "test", cs, li, hash.Hash{}); err != nil {
		t.Fatal(err)
	}
	for _, rel := range files {
		if _, ok := li.Get(RootPrefix("test") + rel); !ok {
			t.Fatalf("setup: %s not bound by the first start", rel)
		}
	}
	if err := h1.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, ReservedDirName, SeenFileName)); err != nil {
		t.Fatalf("Close wrote no disk evidence: %v", err)
	}

	// While down: the pull's 10, an offline edit, an offline new file.
	moved := map[string]hash.Hash{}
	for _, rel := range files[:10] {
		moved[rel] = bindVersion(t, cs, li, rel, "v2 "+rel)
	}
	edited := files[20]
	if err := os.WriteFile(filepath.Join(dir, filepath.FromSlash(edited)), []byte("edited offline"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "a", "new.txt"), []byte("new offline"), 0o644); err != nil {
		t.Fatal(err)
	}
	before, _ := li.Get(RootPrefix("test") + edited)

	h2 := testHandler(nil)
	if err := h2.AddRoot("test", RootConfigData{FilesystemRoot: dir}, cs, li); err != nil {
		t.Fatal(err)
	}
	filesOwnGrant(t, h2, cs, li)
	if err := h2.StartWatching(ctx, "test", cs, li, hash.Hash{}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = h2.Close() })

	var rolled, written, notPending []string
	for rel, ent := range moved {
		if got, _ := li.Get(RootPrefix("test") + rel); got != ent {
			rolled = append(rolled, rel)
		}
		if b, _ := os.ReadFile(filepath.Join(dir, filepath.FromSlash(rel))); string(b) != rel {
			written = append(written, rel)
		}
		h2.pending.mu.Lock()
		st, ok := h2.pending.byRoot["test"][RootPrefix("test")+rel]
		if !ok || st.rec.Entity != ent || st.admit != nil {
			notPending = append(notPending, rel)
		}
		h2.pending.mu.Unlock()
	}
	if len(rolled) > 0 {
		t.Errorf("HFS-26 at a start: %d of 10 bindings replaced by the disk's older bytes, e.g. %v", len(rolled), rolled[:min(3, len(rolled))])
	}
	if len(written) > 0 {
		t.Errorf("HFS-26 at a start: %d written to the disk for no writer", len(written))
	}
	if len(notPending) > 0 {
		t.Errorf("HFS-26 at a start: %d of 10 not pending for no writer, e.g. %v", len(notPending), notPending[:min(3, len(notPending))])
	}
	if after, _ := li.Get(RootPrefix("test") + edited); after == before {
		t.Errorf("control: %s edited while the peer was down is not indexed", edited)
	}
	if _, ok := li.Get(RootPrefix("test") + "a/new.txt"); !ok {
		t.Error("control: a/new.txt created while the peer was down is not indexed")
	}
}

// A root's own state directory is the host's, not the person's: a .entity/
// holding nothing but .entity/host-filesystem/ is never bound as an empty
// directory, so no replica is handed a .entity/ it did not have (found by
// HFS-26 on the wire: the evidence file made one at every sender).
func TestHFS26_ADirectoryHoldingOnlyTheHostsStateIsNotAnEmptyDirectory(t *testing.T) {
	_, hctx, dir, w := rescanRig(t, "a.txt")
	for _, rel := range []string{".entity/host-filesystem/" + SeenFileName, "sub/.entity/host-filesystem/x"} {
		p := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("state"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	w.initialScan()
	for _, rel := range []string{".entity", "sub/.entity"} {
		if boundAt(hctx, rel) {
			t.Errorf("%s, holding only the host's state, is bound as an empty directory", rel)
		}
	}
	h2, _, _ := newTestHandler(t)
	h2.mu.Lock()
	root := h2.roots["test"]
	h2.mu.Unlock()
	if dirIsEmpty(root, filepath.Join(dir, ".entity")) {
		t.Error("dirIsEmpty: .entity holding .entity/host-filesystem/ reads as empty, so a cleanup would remove the host's state")
	}
}

// A drop noted during a burst reconciles once, after the burst, and finds
// exactly the missed paths. A pull binds its versions before its events
// reach the reverse write, and the queue empties between chunks of them: a
// reconcile run in such a gap reads every version whose event is still on
// its way as missed (12-21: 6 runs and 125 paths for 100 missed in a live
// run). Mutation: reconcile at the first empty queue, as before the quiet
// window → several runs, and many more paths than were missed.
func TestHFS26_ADropDuringABurstReconcilesOnceAfterIt(t *testing.T) {
	r := newHFS26Rig(t)
	type version struct {
		rel     string
		ent     hash.Hash
		closure map[hash.Hash]entity.Entity
	}
	var vs []version
	for _, rel := range r.files {
		ent, closure := r.version(rel, "v2 "+rel)
		vs = append(vs, version{rel, ent, closure})
	}
	dropped := map[string]hash.Hash{}
	for i, v := range vs {
		if i%3 == 0 {
			dropped[v.rel] = v.ent
			r.h.NoteEventsLost() // the core's loss hook, once per drop
		} else {
			r.deliver(v.rel, v.ent, v.closure)
		}
		if i%30 == 29 {
			time.Sleep(20 * time.Millisecond) // the queue empties between chunks
		}
	}
	for _, v := range vs {
		if _, missed := dropped[v.rel]; missed {
			continue
		}
		rel := v.rel
		r.eventually(rel+" delivered did not land", func() bool { return r.onDisk(rel) == "v2 "+rel })
	}
	r.eventually("the reconcile after the burst recorded no missed write", func() bool {
		for rel, ent := range dropped {
			if !r.pendingForNobody(rel, ent) {
				return false
			}
		}
		return true
	})
	time.Sleep(2 * reconcileQuiet) // room for any later run
	if runs, found := r.h.reconcileRuns.Load(), r.h.reconcileFound.Load(); runs != 1 || found != int64(len(dropped)) {
		t.Errorf("HFS-26: a drop during a burst reconciled %d time(s) and found %d path(s); want 1 run finding the %d missed", runs, found, len(dropped))
	}
}
