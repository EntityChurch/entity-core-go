package protocol

import (
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
)

// MintUndo puts back every binding a handshake mint wrote when the mint
// fails (core §4.2 "in the same step", ruled by arch ROUTING-2026-11-29-h
// for K-29b-2): a failed record or a failed revocation leaves the granter
// exactly as it was before the mint. No fresh record stays bound, which
// matters because a recorded, unexpired, unrevoked token is one the granter
// MAY later return, a second live token B1 exists to prevent.
//
// It snapshots a path's durable binding before the first write to it and,
// on Rollback, restores it (or removes the path if it was unbound), newest
// first. Content-store puts are not undone: an unbound entity is no record,
// no slot and no marker.
type MintUndo struct {
	li    store.LocationIndex
	seen  map[string]bool
	steps []func()
}

// NewMintUndo starts an undo log over li.
func NewMintUndo(li store.LocationIndex) *MintUndo {
	return &MintUndo{li: li, seen: map[string]bool{}}
}

// Snapshot records path's current binding, once.
func (u *MintUndo) Snapshot(path string) {
	if u.seen[path] {
		return
	}
	u.seen[path] = true
	old, had := store.DurableIndex(u.li).Get(path)
	u.steps = append(u.steps, func() {
		if had {
			_ = u.li.Set(path, old)
		} else {
			_, _, _ = u.li.Remove(path)
		}
	})
}

// Bind wraps a bind function so each path it binds is snapshotted first.
// Use it for writers that compute their own paths (RecordIssuance, Keep).
func (u *MintUndo) Bind(bind func(path string, h hash.Hash) error) func(path string, h hash.Hash) error {
	return func(path string, h hash.Hash) error {
		u.Snapshot(path)
		return bind(path, h)
	}
}

// Rollback restores every snapshotted binding, newest first. It is
// idempotent.
func (u *MintUndo) Rollback() {
	for i := len(u.steps) - 1; i >= 0; i-- {
		u.steps[i]()
	}
	u.steps = nil
}
