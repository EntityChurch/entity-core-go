package hostfilesystem

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// HFS-23 (EXTENSION-HOST-FILESYSTEM Am. 11 A11-1): a read-only root holding
// one file; a second file is bound under it by a delivery, which a read-only
// root never writes to its disk (§5.2); a rescan runs. The delivery stays
// bound and nothing is held; the first file, removed from the disk, is still
// unbound by the next rescan. Mutation: goneFromDisk without the evidence
// check (every bound path absent from the enumeration is unbound) → the
// delivery is unbound, red.
func TestHFS23_AReadOnlyRootsRescanNeverUnbindsADelivery(t *testing.T) {
	h, hctx, dir, w := rescanRig(t, "a.txt")
	h.mu.Lock()
	h.roots["test"].ReadOnly = true
	h.mu.Unlock()

	delivered, err := entity.NewEntity(TypeFile, cbor.RawMessage{0xa1, 0x64, 0x70, 0x61, 0x74, 0x68, 0x65, 0x62, 0x2e, 0x74, 0x78, 0x74})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := hctx.Store.Put(delivered); err != nil {
		t.Fatal(err)
	}
	if err := hctx.LocationIndex.Set(RootPrefix("test")+"b.txt", delivered.ContentHash); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(filepath.Join(dir, "b.txt")); !os.IsNotExist(err) {
		t.Fatal("setup: b.txt is on disk")
	}

	w.rescan()
	if !boundAt(hctx, "b.txt") {
		t.Fatal("HFS-23: a read-only root's rescan unbound a delivery that never reached its disk")
	}
	if s := stateOf(hctx); s.Status != "active" || s.Hold != "" {
		t.Fatalf("HFS-23: after the rescan: %+v, want active and nothing held", s)
	}

	// Control: the file this peer read from its disk is evidence when it goes.
	if err := os.Remove(filepath.Join(dir, "a.txt")); err != nil {
		t.Fatal(err)
	}
	w.rescan()
	if boundAt(hctx, "a.txt") {
		t.Error("HFS-23 control: a.txt was seen on this disk and removed from it, and is still bound")
	}
	if !boundAt(hctx, "b.txt") {
		t.Error("HFS-23 control: the second rescan unbound the delivery")
	}
}

// unbindRecorder is a location index that records every unbind under prefix:
// in-process, an unbind is the tree-change event a subscriber and a sync see.
type unbindRecorder struct {
	store.LocationIndex
	prefix  string
	unbinds []string
}

func (u *unbindRecorder) note(path string) {
	if strings.Contains(path, u.prefix) {
		u.unbinds = append(u.unbinds, path)
	}
}

func (u *unbindRecorder) Remove(path string) (hash.Hash, bool, error) {
	u.note(path)
	return u.LocationIndex.Remove(path)
}

func (u *unbindRecorder) CompareAndRemove(path string, expected hash.Hash) error {
	u.note(path)
	return u.LocationIndex.CompareAndRemove(path, expected)
}

// HFS-24 (EXTENSION-HOST-FILESYSTEM Am. 12 A12-1): a root holding one file
// that was read has its configuration removed. The file entity is still bound
// at its tree path, no unbind removes it, and every handler operation under
// the root answers 404 root_mapping_not_found. Two roads remove it: the
// owner's RemoveRoot, and a write that unbinds the configuration in the tree,
// which the reverse write sees. Mutations, each run: the projection unbound
// on removal (RemoveRoot's index → the owner arm red; the reverse write's →
// the tree arm red); no tree-driven removal, go before A12-1 → the tree arm
// red; a deletion event read without asking the tree → the control red.
func TestHFS24_UnconfiguringARootUnbindsNothing(t *testing.T) {
	const tree = "host/filesystem/test/a.txt"

	rig := func(t *testing.T) (*Handler, *handler.HandlerContext, *unbindRecorder, string, hash.Hash) {
		t.Helper()
		h, hctx, dir := newTestHandler(t)
		rec := &unbindRecorder{LocationIndex: hctx.LocationIndex, prefix: RootPrefix("test")}
		hctx.LocationIndex = rec
		if err := os.WriteFile(filepath.Join(dir, "a.txt"), []byte("kept"), 0o644); err != nil {
			t.Fatal(err)
		}
		resp, err := h.Handle(context.Background(), &handler.Request{Operation: "read", Context: withResource(hctx, tree)})
		if err != nil || resp.Status != 200 {
			t.Fatalf("setup: read a.txt: %v %v", resp, err)
		}
		bound, ok := rec.Get(tree)
		if !ok {
			t.Fatal("setup: the read bound nothing at " + tree)
		}
		// A watcher, so the removal has one to stop.
		h.mu.Lock()
		root := h.roots["test"]
		h.mu.Unlock()
		w, err := newWatcher(root, 10, hctx.Store, rec, nil, h.statCache)
		if err != nil {
			t.Fatal(err)
		}
		w.owner = h
		w.Start(context.Background())
		h.mu.Lock()
		h.watchers["test"] = w
		h.mu.Unlock()
		return h, hctx, rec, dir, bound
	}

	assertUnconfigured := func(t *testing.T, h *Handler, hctx *handler.HandlerContext, rec *unbindRecorder, bound hash.Hash) {
		t.Helper()
		if cur, ok := rec.Get(tree); !ok || cur != bound {
			t.Errorf("HFS-24: after the root's configuration was removed, %s binds %v (bound %v), want the file entity kept", tree, cur, ok)
		}
		if len(rec.unbinds) != 0 {
			t.Errorf("HFS-24: the removal unbound %v under the root, want nothing", rec.unbinds)
		}
		h.mu.Lock()
		_, watching := h.watchers["test"]
		h.mu.Unlock()
		if watching {
			t.Error("HFS-24: the unconfigured root's watcher is still registered")
		}

		writeParams, _ := ecf.Encode(WriteRequestData{Bytes: []byte("x")})
		write, _ := entity.NewEntity(TypeWriteRequest, cbor.RawMessage(writeParams))
		getParams, err := GetRequestData{BlobHash: bound, Hashes: []hash.Hash{bound}}.ToEntity()
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range []struct {
			op, path string
			params   entity.Entity
		}{
			{"read", tree, entity.Entity{}},
			{"write", "host/filesystem/test/b.txt", write},
			{"list", "host/filesystem/test/", entity.Entity{}},
			{"delete", tree, entity.Entity{}},
			{"watch", "host/filesystem/test", entity.Entity{}},
			{"get-request", tree, getParams},
		} {
			resp, err := h.Handle(context.Background(), &handler.Request{Operation: c.op, Params: c.params, Context: withResource(hctx, c.path)})
			if err != nil {
				t.Fatalf("%s %s: %v", c.op, c.path, err)
			}
			var e types.ErrorData
			if resp.Status != 200 {
				_ = ecf.Decode(resp.Result.Data, &e)
			}
			if resp.Status != 404 || e.Code != "root_mapping_not_found" {
				t.Errorf("HFS-24: %s %s under the unconfigured root answered %d %q, want 404 root_mapping_not_found", c.op, c.path, resp.Status, e.Code)
			}
		}
	}

	t.Run("the owner removes it", func(t *testing.T) {
		h, hctx, rec, dir, bound := rig(t)
		if err := h.RemoveRoot("test", rec); err != nil {
			t.Fatal(err)
		}
		if rec.Has(configPathPrefix + "test") {
			t.Fatal("HFS-24: RemoveRoot left the root's configuration bound")
		}
		assertUnconfigured(t, h, hctx, rec, bound)
		if b, err := os.ReadFile(filepath.Join(dir, "a.txt")); err != nil || string(b) != "kept" {
			t.Errorf("HFS-24: the file on disk after the removal: %q %v, want it untouched", b, err)
		}
	})

	t.Run("the tree unbinds its configuration", func(t *testing.T) {
		h, hctx, rec, _, bound := rig(t)
		events := make(chan store.TreeChangeEvent, 4)
		ctx, cancel := context.WithCancel(context.Background())
		t.Cleanup(cancel)
		h.StartReverseWrite(ctx, events, hctx.Store, rec, revTestPeerID)
		prev, _, err := rec.Remove(configPathPrefix + "test")
		if err != nil {
			t.Fatal(err)
		}
		events <- store.TreeChangeEvent{
			Path:         "/" + revTestPeerID + "/" + configPathPrefix + "test",
			PeerID:       revTestPeerID,
			PreviousHash: prev,
			ChangeType:   store.ChangeDeleted,
		}
		deadline := time.Now().Add(2 * time.Second)
		for {
			h.mu.Lock()
			_, mapped := h.roots["test"]
			h.mu.Unlock()
			if !mapped {
				break
			}
			if time.Now().After(deadline) {
				t.Fatal("HFS-24: the root's configuration was unbound in the tree and the root is still mapped")
			}
			time.Sleep(10 * time.Millisecond)
		}
		assertUnconfigured(t, h, hctx, rec, bound)
	})

	t.Run("control: a configuration rebound is not a removal", func(t *testing.T) {
		h, hctx, rec, _, _ := rig(t)
		events := make(chan store.TreeChangeEvent, 4)
		ctx, cancel := context.WithCancel(context.Background())
		t.Cleanup(cancel)
		h.StartReverseWrite(ctx, events, hctx.Store, rec, revTestPeerID)
		// A deletion event for a configuration the tree still binds (an
		// unbind then a rebind, read late) leaves the root configured.
		events <- store.TreeChangeEvent{
			Path:       "/" + revTestPeerID + "/" + configPathPrefix + "test",
			PeerID:     revTestPeerID,
			ChangeType: store.ChangeDeleted,
		}
		time.Sleep(100 * time.Millisecond)
		resp, err := h.Handle(context.Background(), &handler.Request{Operation: "read", Context: withResource(hctx, tree)})
		if err != nil || resp.Status != 200 {
			t.Fatalf("HFS-24 control: a read under a root still configured answered %v %v, want 200", resp, err)
		}
	})
}
