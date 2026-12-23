package handler

import (
	"errors"

	"go.entitychurch.org/entity-core-go/core/capability"
	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
)

// A written mark is the second half of what arms a stored record
// (binding-admission §20.1, §24.1). The retention generation (BoundEffect)
// proves that the validating operation stored the authority, and it survives
// the handler's own rebinds of that authority: a decremented continuation, a
// frozen installation. It cannot prove which of those records is current. So
// every write a handler makes of such a record — the install and each rebind
// after it — marks the exact record it binds, and a record arms only while it
// carries its mark (RecordWritten).
//
// A proof ends with its record (§24.1). The handler's next write of the record
// ends the previous mark (Bound). A consume ends every mark (ReleaseBound).
// Any other committed write at the path ends every mark but the one naming the
// record it binds (RetentionEndObserver). So bytes the handler wrote once,
// bound again by a put after the handler replaced or consumed them, carry no
// mark and arm nothing.

// WrittenRecord is one mark, begun before the binding that writes the record
// (BeginWrittenRecord): retain, bind, then Bound; Abandon on every path that
// does not reach Bound (a deferred Abandon after Bound is a no-op).
type WrittenRecord struct {
	durable store.ContentStore
	idx     store.LocationIndex
	path    string // canonical, /{peer_id}/rest
	written string // as the binding site writes it
	record  hash.Hash
	effect  string
	settled bool
}

// BeginWrittenRecord marks record, about to be bound at path (peer-relative or
// absolute) by this handler's own validating operation.
func (hctx *HandlerContext) BeginWrittenRecord(path string, record hash.Hash) (*WrittenRecord, error) {
	return BeginWrittenRecordIn(hctx.Store, hctx.LocationIndex, hctx.LocalPeerID, path, record)
}

// BeginWrittenRecordIn is BeginWrittenRecord for a write made with no handler
// context. local is the peer whose namespace path is in.
func BeginWrittenRecordIn(cs store.ContentStore, li store.LocationIndex, local crypto.PeerID, path string, record hash.Hash) (*WrittenRecord, error) {
	if cs == nil || li == nil {
		return nil, errors.New("written mark: no store or tree in this context")
	}
	if record.IsZero() {
		return nil, errors.New("written mark: no record")
	}
	abs := capability.Canonicalize(path, local)
	w := &WrittenRecord{
		durable: store.DurableContent(cs),
		idx:     store.DurableIndex(li),
		path:    abs,
		written: path,
		record:  record,
		effect:  store.WrittenEffect(abs, record),
	}
	if err := store.Retain(w.durable, record, w.effect); err != nil {
		return nil, err
	}
	return w, nil
}

// Bound is called once the binding has committed: every other mark at the path
// ends. If the path does not bind the record (a write refused without an
// error), this is Abandon.
func (w *WrittenRecord) Bound() error {
	if cur, ok := w.idx.Get(w.written); !ok || cur != w.record {
		w.Abandon()
		return nil
	}
	w.settled = true
	return store.ReleaseExcept(w.durable, store.WrittenPrefix(w.path), w.effect)
}

// Abandon is called when the binding did not commit: this mark ends, unless
// the path already binds the record (a rewrite of what is written).
func (w *WrittenRecord) Abandon() {
	if w.settled {
		return
	}
	w.settled = true
	if cur, ok := w.idx.Get(w.written); ok && cur == w.record {
		return
	}
	_ = store.Release(w.durable, w.effect)
}

// RecordWritten reports whether bound, the record at path (absolute), carries
// the mark of the handler's own write. A non-nil error is a store failure: it
// could not say, and the record is not trusted.
func RecordWritten(cs store.ContentStore, path string, bound hash.Hash) (bool, error) {
	if bound.IsZero() {
		return false, nil
	}
	return store.RetainsUnder(store.DurableContent(cs), store.WrittenEffect(path, bound))
}
