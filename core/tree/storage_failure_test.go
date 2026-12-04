package tree

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/entity"
	ecerrors "go.entitychurch.org/entity-core-go/core/errors"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// Core -K K8: a content-store or tree bind, unbind or read failure is
// storage_error — never an answer of absence (404). The tree handler returns
// such a failure as an error wrapping ecerrors.ErrStorage, which the
// dispatcher answers 500 storage_error (507 storage_full for ErrStorageFull).
// Each test here drives an INJECTED failure, not a healthy store.

// faultyIndex is a LocationIndex whose writes can be made to fail.
type faultyIndex struct {
	store.LocationIndex
	removeErr error
}

func (f *faultyIndex) Remove(path string) (hash.Hash, bool, error) {
	if f.removeErr != nil {
		return hash.Hash{}, false, f.removeErr
	}
	return f.LocationIndex.Remove(path)
}

// treeDelete runs tree:put with no entity (an unbind) at path.
func treeDelete(t *testing.T, h *Handler, cs store.ContentStore, li store.LocationIndex, pid crypto.PeerID, path string) (uint, string, error) {
	t.Helper()
	reqEnt, resource, err := CreatePutRequest(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	req := makeRequest(cs, li, pid, "system/tree", "put", reqEnt, resource)
	resp, err := h.Handle(context.Background(), req)
	if err != nil {
		return 0, "", err
	}
	code := ""
	if resp.Status != 200 {
		ed, derr := types.ErrorDataFromEntity(resp.Result)
		if derr != nil {
			t.Fatalf("decode error entity: %v", derr)
		}
		code = ed.Code
	}
	return resp.Status, code, nil
}

func assertStorageError(t *testing.T, status uint, code string, err error) {
	t.Helper()
	if err == nil {
		t.Fatalf("got %d/%q, want a storage error (500 storage_error) — a store failure must not be answered as absence", status, code)
	}
	if !errors.Is(err, ecerrors.ErrStorage) {
		t.Fatalf("error %v does not wrap ErrStorage: it would answer 500 internal_error, not storage_error", err)
	}
	if errors.Is(err, ecerrors.ErrNotFound) {
		t.Fatalf("error %v wraps ErrNotFound: a store failure is never an answer of absence", err)
	}
}

func TestTreeDeleteWhoseUnbindFailsIs500NotNotFound(t *testing.T) {
	h, cs, li, pid := setup(t)
	e := makeEntity(t, "test/doc", "bound")
	if _, err := cs.Put(e); err != nil {
		t.Fatal(err)
	}
	if err := li.Set("local/doc", e.ContentHash); err != nil {
		t.Fatal(err)
	}
	faulty := &faultyIndex{LocationIndex: li, removeErr: fmt.Errorf("%w: injected unbind failure", ecerrors.ErrStorage)}

	status, code, err := treeDelete(t, h, cs, faulty, pid, "local/doc")
	assertStorageError(t, status, code, err)

	// The binding is still there: nothing was unbound.
	if _, ok := li.Get("local/doc"); !ok {
		t.Fatal("binding vanished although the unbind failed")
	}
}

func TestTreeDeleteOfAnUnboundPathOnAHealthyStoreIsStill404(t *testing.T) {
	h, cs, li, pid := setup(t)
	status, code, err := treeDelete(t, h, cs, li, pid, "local/never-bound")
	if err != nil {
		t.Fatalf("healthy store, unbound path: got error %v, want 404 not_found", err)
	}
	if status != 404 || code != "not_found" {
		t.Fatalf("got %d/%q, want 404/not_found", status, code)
	}
}

// The real backend: a SQLite store whose database is closed cannot read or
// delete, and SqliteLocationIndex.Remove used to turn that into (zero, false)
// — "nothing bound" — so tree:put answered 404.
func TestTreeDeleteOnAClosedSqliteStoreIsAStorageErrorNotNotFound(t *testing.T) {
	db, err := store.NewSqliteStoreInMemory()
	if err != nil {
		t.Fatal(err)
	}
	h, _, _, pid := setup(t)
	cs := db.ContentStore()
	li := store.NewNamespacedIndex(db.LocationIndex(), string(pid))
	e := makeEntity(t, "test/doc", "bound")
	if _, err := cs.Put(e); err != nil {
		t.Fatal(err)
	}
	if err := li.Set("local/doc", e.ContentHash); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	status, code, err := treeDelete(t, h, cs, li, pid, "local/doc")
	assertStorageError(t, status, code, err)
}

// TestTreePutWhoseAsyncEmitIsSaturatedIs200AndTheBindingLanded pins core -K
// K7 at tree:put: the commit (Store + Bind) is the atomic act, and the async
// event emit happens after it. A saturated event channel used to come back
// through Set's error and answer 500 for a write that had landed and stayed.
func TestTreePutWhoseAsyncEmitIsSaturatedIs200AndTheBindingLanded(t *testing.T) {
	cs := store.NewMemoryContentStore()
	raw := store.NewMemoryLocationIndex()
	events := make(chan store.TreeChangeEvent) // unbuffered and never read: every emit saturates
	done := make(chan struct{})
	t.Cleanup(func() { close(done) })
	notifying := store.NewNotifyingLocationIndex(raw, events, done)
	kp, _ := crypto.Generate()
	li := store.NewNamespacedIndex(notifying, string(kp.PeerID()))

	e := makeEntity(t, "test/doc", "saturated")
	reqEnt, resource, err := CreatePutRequest("local/doc", &e)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := NewHandler().Handle(context.Background(), makeRequest(cs, li, kp.PeerID(), "system/tree", "put", reqEnt, resource))
	if err != nil {
		t.Fatalf("put whose emit saturated: got error %v, want 200 — the binding committed", err)
	}
	if resp.Status != 200 {
		t.Fatalf("put whose emit saturated: status %d, want 200", resp.Status)
	}
	if got, ok := li.Get("local/doc"); !ok || got != e.ContentHash {
		t.Fatal("the binding is not present after a 200 put")
	}
	if notifying.DroppedEvents() == 0 {
		t.Fatal("the emit did not saturate — the test drove nothing")
	}
}

// faultyContentStore is a ContentStore whose Put fails.
type faultyContentStore struct {
	store.ContentStore
	putErr error
}

func (f *faultyContentStore) Put(e entity.Entity) (hash.Hash, error) {
	return hash.Hash{}, f.putErr
}

// TestTreePutWhoseContentStoreFailsIsAStorageErrorNotNotFound: tree:put
// wrapped a content-store Put failure in ErrNotFound (workbench-go K-5).
func TestTreePutWhoseContentStoreFailsIsAStorageErrorNotNotFound(t *testing.T) {
	h, cs, li, pid := setup(t)
	faulty := &faultyContentStore{ContentStore: cs, putErr: errors.New("disk I/O error")}
	e := makeEntity(t, "test/doc", "x")
	reqEnt, resource, err := CreatePutRequest("local/doc", &e)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := h.Handle(context.Background(), makeRequest(faulty, li, pid, "system/tree", "put", reqEnt, resource))
	var status uint
	if resp != nil {
		status = resp.Status
	}
	assertStorageError(t, status, "", err)
	if _, ok := li.Get("local/doc"); ok {
		t.Fatal("a binding landed although the store put failed")
	}
}

// TestTreePutWhoseBindFailsIsAStorageError: the bind side of the commit.
func TestTreePutWhoseBindFailsIsAStorageError(t *testing.T) {
	db, err := store.NewSqliteStoreInMemory()
	if err != nil {
		t.Fatal(err)
	}
	h, cs, _, pid := setup(t)
	li := store.NewNamespacedIndex(db.LocationIndex(), string(pid))
	_ = db.Close()
	e := makeEntity(t, "test/doc", "x")
	reqEnt, resource, err := CreatePutRequest("local/doc", &e)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := h.Handle(context.Background(), makeRequest(cs, li, pid, "system/tree", "put", reqEnt, resource))
	var status uint
	if resp != nil {
		status = resp.Status
	}
	assertStorageError(t, status, "", err)
}
