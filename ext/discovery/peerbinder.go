package discovery

import (
	"errors"
	"fmt"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
)

// PeerBinder is the real OOBBinder used by entity-peer/main.go — a small
// adapter over store.ContentStore + store.LocationIndex that materializes
// candidates at the path the substrate chose and reaps the watchable-prefix
// binding per §3.0 / §3.0.1. Per §7, the content-store entity is NOT
// removed on reap — historical chain history is retained per the
// `candidate_history_retention` knob; operator MAY evict separately.
//
// Every write it makes is DISCOVERY's own code, driven by announcements other
// hosts make on the network and by the reaper's timer, so it goes through
// DISCOVERY's own-code index, judged against its grant (core -C Am. 8 §14).
type PeerBinder struct {
	store store.ContentStore
	own   *handler.OwnCode
}

// NewPeerBinder wires a binder over the peer's store + location-index. The
// grant is read without verification until ForPeer names the peer.
func NewPeerBinder(cs store.ContentStore, li store.LocationIndex) *PeerBinder {
	return &PeerBinder{store: cs, own: handler.NewOwnCode(cs, li, "", hash.Hash{}, HandlerPattern)}
}

// ForPeer names the local peer and the system/peer hash DISCOVERY's grant is
// verified under, as dispatch verifies it.
func (p *PeerBinder) ForPeer(cs store.ContentStore, li store.LocationIndex, local crypto.PeerID, identity hash.Hash) *PeerBinder {
	p.own = handler.NewOwnCode(cs, li, local, identity, HandlerPattern)
	return p
}

// Bind implements OOBBinder.
func (p *PeerBinder) Bind(path string, ent entity.Entity) error {
	if _, err := p.store.Put(ent); err != nil {
		return fmt.Errorf("peerbinder: put candidate: %w", err)
	}
	if err := p.own.Index().Set(path, ent.ContentHash); err != nil {
		return fmt.Errorf("peerbinder: set %s: %w", path, err)
	}
	return nil
}

// Reap implements OOBBinder. Removes the watchable-prefix binding only if it
// still names `expected`; the stored entity is retained per §7. Idempotent:
// an already-reaped or since-replaced path is not an error. Any other failure
// is, and is returned.
func (p *PeerBinder) Reap(path string, expected hash.Hash) error {
	err := p.own.Index().CompareAndRemove(path, expected)
	var cas *store.CasError
	if err == nil || errors.As(err, &cas) {
		return nil
	}
	return fmt.Errorf("peerbinder: reap %s: %w", path, err)
}

// Get implements OOBBinder.
func (p *PeerBinder) Get(candidateHash hash.Hash) (entity.Entity, bool) {
	return p.store.Get(candidateHash)
}
