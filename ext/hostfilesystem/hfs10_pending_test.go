package hostfilesystem

import (
	"bytes"
	"context"
	"crypto/rand"
	"fmt"
	"log"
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

// HFS-10 (§5.3): a file bound under a root before its bytes arrive is
// written to the disk when they arrive, with no tree write at its path in
// between. The signal is the content store's put hook (ContentStored) and a
// binding in system/content (the admission's second arm), never a poll.
// §5.6: the pending write is recorded with what the disk held, persisted,
// and the watcher never reads it as a local change in either direction.
//
// Mutations, each turning exactly its row red (run 3× each): ContentStored
// marks nothing → TheBytesEnteringTheStore; noteContentBinding marks nothing
// → TheBindingInSystemContent; pendingHolds always false → the rollback row;
// savePending writes no entries → the restart row.

// lateFixture is reverseFixture over a store whose put hook is the handler's
// signal, as entity-peer wires it.
func lateFixture(t *testing.T) *reverseFixture {
	t.Helper()
	dir := t.TempDir()
	ncs := store.NewNotifyingContentStore(store.NewMemoryContentStore())
	li := store.NewMemoryLocationIndex()
	h := testHandler(log.New(testLogWriter{t, "late"}, "", 0))
	ncs.AddNamedContentHook("host-filesystem-pending", h.ContentStored)
	if err := h.AddRoot("rev", RootConfigData{FilesystemRoot: dir}, ncs, li); err != nil {
		t.Fatal(err)
	}
	events := make(chan store.TreeChangeEvent, 64)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() { cancel(); h.reversing.Wait() })
	h.StartReverseWrite(ctx, events, ncs, li, revTestPeerID)
	return &reverseFixture{t: t, h: h, cs: ncs, li: li, dir: dir, events: events}
}

// built is a blob and its chunks, made and NOT stored.
type built struct {
	blob   entity.Entity
	chunks []entity.Entity
}

func buildLate(t *testing.T, body []byte) built {
	t.Helper()
	b, cs, err := content.BuildCanonical(body)
	if err != nil {
		t.Fatal(err)
	}
	return built{blob: b, chunks: cs}
}

// arrive stores ents and binds each at system/content/{hex}, delivering the
// binding events a notifying index would: what an ingest does.
func (f *reverseFixture) arrive(ents ...entity.Entity) {
	f.t.Helper()
	for _, e := range ents {
		h, err := f.cs.Put(e)
		if err != nil {
			f.t.Fatal(err)
		}
		p := store.QualifyPath(revTestPeerID, content.BindingPath(contentNamespace, h))
		if err := f.li.Set(p, h); err != nil {
			f.t.Fatal(err)
		}
		f.events <- store.TreeChangeEvent{Path: p, PeerID: revTestPeerID, Hash: h, ChangeType: store.ChangeCreated}
	}
}

func (f *reverseFixture) settle(tag string) {
	f.t.Helper()
	ctl, closure := f.blob("settle " + tag)
	f.treePut("settle-"+tag, ctl, entity.Entity{}, handler.OriginPeer, closure)
	f.eventuallyOnDisk("settle-"+tag, "settle "+tag)
}

func (f *reverseFixture) eventuallyNotPending(path string) {
	f.t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if _, ok := f.h.pendingFor("rev", path); !ok {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	f.t.Fatalf("%s is still pending", path)
}

// lateBound binds late.txt naming b's blob, which is not held, and checks the
// write is pending with the disk recorded as absent.
func (f *reverseFixture) lateBound(b built) {
	f.t.Helper()
	f.treePut("late.txt", b.blob.ContentHash, entity.Entity{}, handler.OriginPeer, nil)
	f.settle("1")
	if _, err := os.Stat(filepath.Join(f.dir, "late.txt")); err == nil {
		f.t.Fatal("HFS-10 setup: late.txt was written before its bytes arrived")
	}
	rec, ok := f.h.pendingFor("rev", "host/filesystem/rev/late.txt")
	if !ok {
		f.t.Fatal("§5.3: a reverse write whose bytes are absent is not pending")
	}
	if rec.Disk != nil {
		f.t.Error("§5.6: the disk held nothing at the path, and the record says it held something")
	}
}

// bind binds each entity's hash at system/content/{hex} and delivers the
// events, without storing anything.
func (f *reverseFixture) bind(ents ...entity.Entity) {
	f.t.Helper()
	for _, e := range ents {
		p := store.QualifyPath(revTestPeerID, content.BindingPath(contentNamespace, e.ContentHash))
		if err := f.li.Set(p, e.ContentHash); err != nil {
			f.t.Fatal(err)
		}
		f.events <- store.TreeChangeEvent{Path: p, PeerID: revTestPeerID, Hash: e.ContentHash, ChangeType: store.ChangeCreated}
	}
}

// drained waits until the loop has judged every arrival it was told of, so
// the next step's signal is the only one that can run the write.
func (f *reverseFixture) drained() {
	f.t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		f.h.pending.mu.Lock()
		n := len(f.h.pending.arrived) + len(f.h.pending.kick)
		f.h.pending.mu.Unlock()
		if n == 0 {
			f.settle("drained")
			f.h.pending.mu.Lock()
			n = len(f.h.pending.arrived) + len(f.h.pending.kick)
			f.h.pending.mu.Unlock()
			if n == 0 {
				return
			}
		}
		time.Sleep(5 * time.Millisecond)
	}
	f.t.Fatal("the reverse-write loop never drained its arrivals")
}

// HFS-10, the store's signal: the bytes are bound in system/content before
// they are held, and arrive later. Only their entering the store can run the
// write.
func TestHFS10_TheBytesEnteringTheStoreRunTheWrite(t *testing.T) {
	f := lateFixture(t)
	body := []byte("bytes that arrive after the binding\n")
	b := buildLate(t, body)
	f.lateBound(b)

	f.bind(append(b.chunks, b.blob)...)
	f.drained()
	if _, err := os.Stat(filepath.Join(f.dir, "late.txt")); err == nil {
		t.Fatal("HFS-10: late.txt was written with its bytes bound and not held")
	}
	for _, e := range append(b.chunks, b.blob) {
		if _, err := f.cs.Put(e); err != nil {
			t.Fatal(err)
		}
	}
	f.eventuallyOnDisk("late.txt", string(body))
	f.eventuallyNotPending("host/filesystem/rev/late.txt")
}

// HFS-10, the binding's signal: the bytes are held first and not yet
// readable by the writer; their binding in system/content arrives later.
// Only the binding can run the write.
func TestHFS10_TheBindingInSystemContentRunsTheWrite(t *testing.T) {
	f := lateFixture(t)
	body := []byte("bytes held before they are bound\n")
	b := buildLate(t, body)
	f.lateBound(b)

	for _, e := range append(b.chunks, b.blob) {
		if _, err := f.cs.Put(e); err != nil {
			t.Fatal(err)
		}
	}
	f.drained()
	if _, err := os.Stat(filepath.Join(f.dir, "late.txt")); err == nil {
		t.Fatal("HFS-10: late.txt was written with its bytes not admitted for its writer")
	}
	f.bind(append(b.chunks, b.blob)...)
	f.eventuallyOnDisk("late.txt", string(body))
	f.eventuallyNotPending("host/filesystem/rev/late.txt")
}

// HFS-10, the chunks after the blob: the write waits for every chunk, and a
// file of several chunks lands only when the last one does.
func TestHFS10_TheWriteWaitsForEveryChunk(t *testing.T) {
	f := lateFixture(t)
	body := make([]byte, 3<<20)
	if _, err := rand.Read(body); err != nil {
		t.Fatal(err)
	}
	b := buildLate(t, body)
	if len(b.chunks) < 2 {
		t.Fatalf("setup: %d chunk(s); the row needs several", len(b.chunks))
	}

	f.treePut("big.bin", b.blob.ContentHash, entity.Entity{}, handler.OriginPeer, map[hash.Hash]entity.Entity{b.blob.ContentHash: b.blob})
	f.settle("1")
	f.arrive(b.chunks[:len(b.chunks)-1]...)
	f.settle("2")
	if _, err := os.Stat(filepath.Join(f.dir, "big.bin")); err == nil {
		t.Fatal("HFS-10: big.bin was written with a chunk still missing")
	}
	f.arrive(b.chunks[len(b.chunks)-1])
	deadline := time.Now().Add(5 * time.Second)
	for {
		got, err := os.ReadFile(filepath.Join(f.dir, "big.bin"))
		if err == nil && bytes.Equal(got, body) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("HFS-10: big.bin did not reach the disk when its last chunk arrived")
		}
		time.Sleep(10 * time.Millisecond)
	}
	f.eventuallyNotPending("host/filesystem/rev/big.bin")
}

// §5.6: a pending entry clears when its path changes again.
func TestPending_ClearsWhenThePathChangesAgain(t *testing.T) {
	f := lateFixture(t)
	b := buildLate(t, []byte("never arrives\n"))
	f.treePut("x.txt", b.blob.ContentHash, entity.Entity{}, handler.OriginPeer, nil)
	f.settle("1")
	if _, ok := f.h.pendingFor("rev", "host/filesystem/rev/x.txt"); !ok {
		t.Fatal("setup: x.txt is not pending")
	}
	now, closure := f.blob("arrived with the write\n")
	f.treePut("x.txt", now, entity.Entity{}, handler.OriginPeer, closure)
	f.eventuallyOnDisk("x.txt", "arrived with the write\n")
	f.eventuallyNotPending("host/filesystem/rev/x.txt")
}

// pendingRig is rescanRig with the watcher registered as StartWatching
// registers it, so the record is written through its index.
func pendingRig(t *testing.T, files ...string) (*Handler, *handler.HandlerContext, string, *watcher, *RootMapping) {
	t.Helper()
	h, hctx, dir, w := rescanRig(t, files...)
	h.mu.Lock()
	h.watchers["test"] = w
	root := h.roots["test"]
	h.mu.Unlock()
	return h, hctx, dir, w, root
}

// deliverPending binds a delivery at rel whose bytes have not arrived, and
// records it pending, as the reverse write does.
func deliverPending(t *testing.T, h *Handler, hctx *handler.HandlerContext, root *RootMapping, dir, rel string) hash.Hash {
	t.Helper()
	b := buildLate(t, []byte("the delivery of "+rel))
	fe, err := FileData{Path: rel, Size: 1, Content: b.blob.ContentHash}.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := hctx.Store.Put(fe); err != nil {
		t.Fatal(err)
	}
	path := RootPrefix("test") + rel
	if err := hctx.LocationIndex.Set(path, fe.ContentHash); err != nil {
		t.Fatal(err)
	}
	h.recordPending(root, path, fe.ContentHash, filepath.Join(dir, rel), nil, []hash.Hash{b.blob.ContentHash}, hctx.Store, "")
	return fe.ContentHash
}

// §5.6: the watcher does not roll a pending delivery back, and a disk that
// changed since is a conflict with both kept.
func TestPending_TheWatcherNeverRollsBackAPendingDelivery(t *testing.T) {
	h, hctx, dir, w, root := pendingRig(t, "a.txt")
	delivered := deliverPending(t, h, hctx, root, dir, "a.txt")
	path := RootPrefix("test") + "a.txt"

	w.rescan()
	w.flush()
	if cur, _ := hctx.LocationIndex.Get(path); cur != delivered {
		t.Fatal("§5.6: a rescan re-indexed the old file over a pending delivery (rolled it back)")
	}
	if rec, _ := h.pendingFor("test", path); rec.Conflict {
		t.Error("§5.6: an unchanged disk was read as a conflict")
	}

	if err := os.WriteFile(filepath.Join(dir, "a.txt"), []byte("a local edit"), 0o644); err != nil {
		t.Fatal(err)
	}
	w.rescan()
	w.flush()
	if cur, _ := hctx.LocationIndex.Get(path); cur != delivered {
		t.Error("§5.6: a local edit racing a pending delivery was applied to the tree")
	}
	if got, _ := os.ReadFile(filepath.Join(dir, "a.txt")); string(got) != "a local edit" {
		t.Error("§5.6: the local edit was not kept on the disk")
	}
	if rec, _ := h.pendingFor("test", path); !rec.Conflict {
		t.Error("§5.6: a disk that changed while a delivery was pending is not recorded as a conflict")
	}
}

// §5.6: the record survives a restart, and an entry whose path the tree no
// longer binds to its entity clears.
func TestPending_TheRecordSurvivesARestart(t *testing.T) {
	h, hctx, dir, _, root := pendingRig(t, "a.txt", "b.txt")
	deliverPending(t, h, hctx, root, dir, "a.txt")
	deliverPending(t, h, hctx, root, dir, "b.txt")
	// b.txt is written again while the peer is down.
	if err := hctx.LocationIndex.Set(RootPrefix("test")+"b.txt", hash.Hash{Algorithm: 0, Digest: [64]byte{1}}); err != nil {
		t.Fatal(err)
	}

	again := testHandler(nil)
	if err := again.AddRoot("test", RootConfigData{FilesystemRoot: dir}, hctx.Store, hctx.LocationIndex); err != nil {
		t.Fatal(err)
	}
	again.mu.Lock()
	r2 := again.roots["test"]
	again.mu.Unlock()
	again.restorePending(hctx.Store, hctx.LocationIndex, r2)
	if _, ok := again.pendingFor("test", RootPrefix("test")+"a.txt"); !ok {
		t.Error("§5.6: a pending write was lost at a restart")
	}
	if _, ok := again.pendingFor("test", RootPrefix("test")+"b.txt"); ok {
		t.Error("§5.6: a pending write whose path was written again survived the restart")
	}
}

// §3.5: a get-request for a path whose reverse write is pending is 503
// blob_pending_sync, never 404.
func TestPending_GetRequestAnswersBlobPendingSync(t *testing.T) {
	h, hctx, dir, _, root := pendingRig(t, "keep.txt")
	deliverPending(t, h, hctx, root, dir, "new.txt")
	params, err := GetRequestData{BlobHash: hash.Hash{Digest: [64]byte{2}}, Hashes: []hash.Hash{{Digest: [64]byte{3}}}}.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	resp, err := h.handleGetRequest(context.Background(), &handler.Request{Params: params, Context: withResource(hctx, RootPrefix("test")+"new.txt")})
	if err != nil {
		t.Fatal(err)
	}
	if resp.Status != 503 || errCode(resp) != "blob_pending_sync" {
		t.Errorf("§3.5: a pending new file answered %d %q, want 503 blob_pending_sync", resp.Status, errCode(resp))
	}
}

type testLogWriter struct {
	t    *testing.T
	name string
}

func (w testLogWriter) Write(p []byte) (int, error) {
	w.t.Logf("%s: %s", w.name, bytes.TrimRight(p, "\n"))
	return len(p), nil
}

// §5.6: at the bound the watcher reports "error" and the root stops
// reconciling; no entry is evicted; room again resumes it.
//
// Mutation witness: record past the bound (drop the check in recordPending)
// and the third entry is recorded and the status stays active.
func TestPending_AFullRecordStopsTheRootAndEvictsNothing(t *testing.T) {
	old := recordBound
	recordBound = 2
	t.Cleanup(func() { recordBound = old })
	h, hctx, dir, w, root := pendingRig(t, "keep.txt")
	deliverPending(t, h, hctx, root, dir, "one.txt")
	deliverPending(t, h, hctx, root, dir, "two.txt")
	deliverPending(t, h, hctx, root, dir, "three.txt")
	if _, ok := h.pendingFor("test", RootPrefix("test")+"three.txt"); ok {
		t.Error("§5.6: an entry past the bound was recorded")
	}
	for _, rel := range []string{"one.txt", "two.txt"} {
		if _, ok := h.pendingFor("test", RootPrefix("test")+rel); !ok {
			t.Errorf("§5.6: %s was evicted at the bound", rel)
		}
	}
	if s := stateOf(hctx); s.Status != "error" || s.ErrorMessage != errRecordFull.Error() {
		t.Errorf("§5.6: a full record reports %q %q, want error %q", s.Status, s.ErrorMessage, errRecordFull.Error())
	}
	if !w.isFull() {
		t.Error("§5.6: a full record left the root reconciling")
	}
	h.clearPending(root, RootPrefix("test")+"one.txt")
	if w.isFull() || stateOf(hctx).Status != "active" {
		t.Error("§5.6: room in the record did not resume the root")
	}
}

// The regression the gate found at 0d36981a: the watcher's own binding (and
// the handler's own write) come back to the reverse write as tree events
// whose context names no principal, so the admission refuses the blob. The
// disk already holds it; that is no pending write. Made pending, the path was
// frozen: the watcher's guard skipped every later local edit, and a
// get-request answered 503.
//
// Mutation witness: drop the diskHolds check in reverseWrite and the path
// is pending and the edit is never bound.
func TestPending_ThePeersOwnBindingComingBackIsNeverPending(t *testing.T) {
	h, hctx, dir, w, _ := pendingRig(t, "a.txt")
	events := make(chan store.TreeChangeEvent, 4)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() { cancel(); h.reversing.Wait() })
	h.StartReverseWrite(ctx, events, hctx.Store, hctx.LocationIndex, revTestPeerID)
	path := RootPrefix("test") + "a.txt"
	bound, ok := hctx.LocationIndex.Get(path)
	if !ok {
		t.Fatal("setup: a.txt is not bound")
	}
	// The watcher's own write context, as StartWatching builds it: no
	// principal, no supplied entities.
	watcherCtx := &store.MutationContext{HandlerPattern: handlerPattern, Operation: "watch"}
	for _, mc := range []*store.MutationContext{watcherCtx, nil} {
		events <- store.TreeChangeEvent{Path: "/" + revTestPeerID + "/" + path, PeerID: revTestPeerID, Hash: bound, ChangeType: store.ChangeModified, Context: mc}
	}
	deadline := time.Now().Add(time.Second)
	for len(events) > 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	time.Sleep(50 * time.Millisecond)
	if _, ok := h.pendingFor("test", path); ok {
		t.Fatal("a binding the disk already holds came back and was recorded pending")
	}
	if err := os.WriteFile(filepath.Join(dir, "a.txt"), []byte("an edit after the binding"), 0o644); err != nil {
		t.Fatal(err)
	}
	w.rescan()
	w.flush()
	if cur, _ := hctx.LocationIndex.Get(path); cur == bound {
		t.Error("a local edit after the peer's own binding was never bound")
	}
}

// A pending write is its own record, so recording one is one small write
// whatever else is pending (found by disk-sync bulk: one record carrying
// every entry, rewritten at each change, put about 2N copies of up to N
// entries in the store for a pull of N files). Mutation: every save rewrites
// one record holding all entries → the largest record grows with N, red.
func TestPending_EachWriteIsItsOwnRecordAndTheCostIsLinear(t *testing.T) {
	largest := func(n int) (int, int) {
		h, hctx, dir, _, root := pendingRig(t)
		for i := 0; i < n; i++ {
			deliverPending(t, h, hctx, root, dir, fmt.Sprintf("f%03d.txt", i))
		}
		perPath, legacy := readPendingRecords(hctx.Store, hctx.LocationIndex, "test")
		if len(perPath) != n || len(legacy) != 0 {
			t.Fatalf("%d pending writes kept as %d records and %d legacy entries, want %d and 0", n, len(perPath), len(legacy), n)
		}
		max := 0
		for _, e := range hctx.LocationIndex.List(watchPathPrefix + "test") {
			if ent, ok := hctx.Store.Get(e.Hash); ok && ent.Type == "primitive/any" && len(ent.Data) > max {
				max = len(ent.Data)
			}
		}
		return max, len(perPath)
	}
	small, _ := largest(5)
	big, _ := largest(200)
	if big > small+16 {
		t.Fatalf("the largest record is %d bytes at 200 pending writes and %d at 5: a record grows with what else is pending", big, small)
	}
}

// A disk-state record written before per-path records carries its pending
// writes inline; a restart keeps them, each in its own record, and empties
// the old list.
func TestPending_ALegacyRecordIsMigratedAtRestart(t *testing.T) {
	h, hctx, dir, _, root := pendingRig(t)
	ent := deliverPending(t, h, hctx, root, dir, "a.txt")
	path := RootPrefix("test") + "a.txt"
	// Put it back the old way: inline in the disk-state record, no record of its own.
	rec, _ := h.pendingFor("test", path)
	if _, _, err := hctx.LocationIndex.Remove(pendingRecordPath("test", path)); err != nil {
		t.Fatal(err)
	}
	d, _ := readDiskState(hctx.Store, hctx.LocationIndex, "test")
	d.Pending = []pendingWrite{rec}
	if err := writeDiskState(hctx.Store, hctx.LocationIndex, "test", d); err != nil {
		t.Fatal(err)
	}

	again := testHandler(nil)
	if err := again.AddRoot("test", RootConfigData{FilesystemRoot: dir}, hctx.Store, hctx.LocationIndex); err != nil {
		t.Fatal(err)
	}
	again.mu.Lock()
	again.watchers["test"] = &watcher{root: again.roots["test"], cs: hctx.Store, li: hctx.LocationIndex}
	r2 := again.roots["test"]
	again.mu.Unlock()
	again.restorePending(hctx.Store, hctx.LocationIndex, r2)
	if got, ok := again.pendingFor("test", path); !ok || got.Entity != ent {
		t.Fatal("a pending write kept in a legacy record was lost at the restart")
	}
	perPath, legacy := readPendingRecords(hctx.Store, hctx.LocationIndex, "test")
	if len(perPath) != 1 || len(legacy) != 0 {
		t.Fatalf("after the restart: %d records and %d legacy entries, want 1 and 0", len(perPath), len(legacy))
	}
}
