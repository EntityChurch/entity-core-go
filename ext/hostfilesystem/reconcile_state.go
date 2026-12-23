package hostfilesystem

import (
	"os"

	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
)

// This file is HOST-FILESYSTEM Am. 14 A14-2: a lost tree event is reconciled
// from state, and the write it finds is admitted for nobody.
//
// The reverse write learns a tree change, and the writer whose authority
// admits its bytes (§5.3), only from the event. An event lost to a full
// buffer takes the writer with it, and the disk keeps the old file while the
// tree binds the new entity. Without this file the next rescan indexed the
// old file as a local change: the incoming version was rolled back and the
// rollback sent on.
//
//   - A notification is a wake-up, never the record. What happened is in the
//     tree, and what this peer last saw on its disk is the disk evidence
//     (diskstate.go), so a path is classified by comparing the two with the
//     disk itself (classifyMissed).
//   - The watcher never indexes a disk that still holds what this peer last
//     saw there over a tree that moved (missedHolds, in flush). That is the
//     rule; it holds with or without a detected drop.
//   - A detected drop (the core's loss hook, NoteEventsLost) has the
//     reverse-write loop reconcile every writable root once its queue is
//     empty, so a missed write is recorded pending without waiting for the
//     watcher to meet the path.
//   - A missed write is recorded pending with no writer (§5.6's restored
//     entry): it guards its path and lands when the path is written again.
//     ⛔ The owner's authority is never applied to it.
//   - A missed delete is applied as a reverse delete is (18.3): moved to
//     recovery only while the disk holds what was deleted. It writes no
//     bytes on anyone's authority.
//   - Both changed is a conflict (§5.6's last bullet), both kept.
//
// What this does not cover yet: the disk evidence is this process's, so at a
// start nothing is known to have been seen, and a write lost at the previous
// shutdown is not recognized.

type missedKind int

const (
	notMissed      missedKind = iota
	missedWrite               // the tree moved; the disk holds what was last seen (or nothing, never seen)
	missedDelete              // the tree unbound; the disk holds what was last seen
	missedConflict            // the tree moved and the disk changed
)

// classifyMissed compares, at one path, the entity the tree binds, the one
// this peer last saw on its disk there, and the disk. It returns the kind and
// the entity the verdict is about: the bound one, or for a missed delete the
// one last seen.
func (h *Handler) classifyMissed(cs store.ContentStore, li store.LocationIndex, treePath, fsPath string) (missedKind, hash.Hash) {
	bound, has := li.Get(treePath)
	seen, saw := h.evidence.seenAs(treePath)
	if saw && has && bound == seen {
		return notMissed, bound
	}
	info, err := os.Lstat(fsPath)
	if err != nil {
		if !os.IsNotExist(err) {
			return notMissed, bound
		}
		switch {
		case has && !saw:
			// Bound and never on this disk: a write that has not reached it.
			return missedWrite, bound
		case has && saw:
			// Gone from the disk while the tree moved: both changed.
			return missedConflict, bound
		}
		return notMissed, bound
	}
	if has && h.diskHoldsDeleted(cs, info, fsPath, bound) {
		return notMissed, bound // the write landed
	}
	if !saw {
		return notMissed, bound // nothing to compare the disk with: the watcher's
	}
	if h.diskHoldsDeleted(cs, info, fsPath, seen) {
		if has {
			return missedWrite, bound
		}
		return missedDelete, seen
	}
	if has {
		return missedConflict, bound
	}
	// The tree unbound it and the disk changed: 18.3 keeps the file and binds
	// it again, which is the watcher's ordinary road.
	return notMissed, bound
}

// applyMissed acts on a verdict at one path, and reports whether the path is
// now held from the watcher.
func (h *Handler) applyMissed(root *RootMapping, cs store.ContentStore, treePath, fsPath string, kind missedKind, ent hash.Hash) bool {
	switch kind {
	case missedWrite:
		h.logf("host-filesystem: %s: the tree changed and the disk still holds what this peer last saw there; a missed incoming write, pending for no writer: it lands when the path is written again (A14-2)", treePath)
		h.recordPending(root, treePath, ent, fsPath, nil, nil, cs, "")
		return true
	case missedConflict:
		h.recordPending(root, treePath, ent, fsPath, nil, nil, cs, "")
		h.markConflict(root, treePath)
		return true
	case missedDelete:
		h.logf("host-filesystem: %s: the tree unbound it and the disk still holds what this peer last saw there; a missed delete, kept for recovery (A14-2, 18.3)", treePath)
		h.reverseDelete(root, treePath, cs, ent)
		return true
	}
	return false
}

// missedHolds is the watcher's A14-2 guard, run in flush after the §5.6
// pending guard: a path whose disk still holds what this peer last saw there,
// under a tree that moved, is no local change. It is recorded as what it is,
// and the watcher leaves it.
func (h *Handler) missedHolds(root *RootMapping, cs store.ContentStore, li store.LocationIndex, treePath, fsPath string) bool {
	kind, ent := h.classifyMissed(cs, li, treePath, fsPath)
	return h.applyMissed(root, cs, treePath, fsPath, kind, ent)
}

// NoteEventsLost is the reverse write's loss hook (peer.
// WithTreeEventSinkReportingLoss): a tree event it would have received was
// dropped. It runs inside a tree write, so it only marks and wakes.
func (h *Handler) NoteEventsLost() {
	h.lostEvents.Store(true)
	h.pending.mu.Lock()
	h.pending.init()
	h.pending.kickLocked()
	h.pending.mu.Unlock()
}

// reconcileIfLost runs in the reverse-write loop: after a detected drop, once
// the events already queued are processed, every writable root is reconciled.
func (h *Handler) reconcileIfLost(queued int) {
	if queued > 0 || !h.lostEvents.Load() {
		return
	}
	h.lostEvents.Store(false)
	h.mu.Lock()
	roots := make([]*RootMapping, 0, len(h.roots))
	for _, r := range h.roots {
		if !r.ReadOnly {
			roots = append(roots, r)
		}
	}
	h.mu.Unlock()
	for _, r := range roots {
		h.reconcileRoot(r)
	}
}

// reconcileRoot is A14-2's comparison over one root: every path the tree
// binds under it, and every path this peer saw there that the tree no longer
// binds. A path with a pending write already guards itself.
func (h *Handler) reconcileRoot(root *RootMapping) {
	cs, li := h.diskStore(root.Name)
	if cs == nil || li == nil {
		return
	}
	h.mu.Lock()
	local := h.localNS
	h.mu.Unlock()
	paths := map[string]bool{}
	for _, e := range li.List(root.Prefix) {
		if rel, ok := relativeUnder(e.Path, root.Prefix); ok && rel != "" {
			paths[root.Prefix+rel] = true
		}
	}
	for _, p := range h.evidence.under(root.Prefix) {
		paths[p] = true
	}
	found := 0
	for treePath := range paths {
		if reservedInFolder(treePath) {
			continue
		}
		if _, ok := h.pendingFor(root.Name, treePath); ok {
			continue
		}
		fsPath, _, err := resolveFSPathNoFollow(root, local, treePath)
		if err != nil {
			continue
		}
		kind, ent := h.classifyMissed(cs, li, treePath, fsPath)
		if kind == missedWrite {
			// Only what the reverse write would have written: an entity
			// held here, read as an entry.
			e, ok := cs.Get(ent)
			if !ok {
				continue
			}
			if _, ok := readEntry(e); !ok {
				continue
			}
		}
		if h.applyMissed(root, cs, treePath, fsPath, kind, ent) {
			found++
		}
	}
	h.logf("host-filesystem: root %q reconciled from state after a lost tree event: %d path(s) found (A14-2)", root.Name, found)
}
