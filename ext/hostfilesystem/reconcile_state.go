package hostfilesystem

import (
	"os"
	"time"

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
//     reverse-write loop reconcile every writable root once its queue has
//     stayed empty for reconcileQuiet (never later than reconcileMaxWait),
//     so a missed write is recorded pending without waiting for the watcher
//     to meet the path, and a burst still arriving is not read as missed.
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

// reconcileQuiet is how long the reverse write's queue stays empty after a
// detected drop before every writable root is reconciled, and
// reconcileMaxWait bounds the wait for a queue that never stays empty. A
// pull binds its versions before their events reach the queue, which
// empties between chunks of them, so a reconcile in such a gap reads every
// version still on its way as missed (12-21: 6 runs and 125 paths for 100
// missed). One run after the burst finds what was missed and nothing else.
// A reconcile forced early by the bound costs pending records for paths
// whose events then arrive and land with their writer, never a wrong write.
var (
	reconcileQuiet   = 500 * time.Millisecond
	reconcileMaxWait = 5 * time.Second
)

// reconcileWindow is the reverse-write loop's wait for a quiet queue after a
// drop: re-armed by every event, never later than reconcileMaxWait after it
// was first armed. One goroutine owns it.
type reconcileWindow struct {
	timer *time.Timer
	since time.Time
}

// arm (re)starts the quiet period, never past the bound.
func (w *reconcileWindow) arm() {
	now := time.Now()
	if w.timer == nil {
		w.since = now
		w.timer = time.NewTimer(reconcileQuiet)
		return
	}
	left := min(reconcileMaxWait-now.Sub(w.since), reconcileQuiet)
	if left <= 0 {
		return // the bound has passed: the timer fires as set
	}
	if !w.timer.Stop() {
		select {
		case <-w.timer.C:
		default:
		}
	}
	w.timer.Reset(left)
}

// forced is whether the bound, not a quiet queue, fired the timer.
func (w *reconcileWindow) forced() bool {
	return time.Since(w.since) >= reconcileMaxWait
}

func (w *reconcileWindow) fired() <-chan time.Time {
	if w.timer == nil {
		return nil
	}
	return w.timer.C
}

func (w *reconcileWindow) clear() { w.timer = nil }

func (w *reconcileWindow) stop() {
	if w.timer != nil {
		w.timer.Stop()
	}
}

// reconcileIfLost runs in the reverse-write loop: after a detected drop, once
// the queue has stayed empty for reconcileQuiet (reconcileWindow), every
// writable root is reconciled.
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
	h.reconcileRuns.Add(1)
	for _, r := range roots {
		h.reconcileFound.Add(int64(h.reconcileRoot(r, "after a lost tree event")))
	}
}

// reconcileRoot is A14-2's comparison over one root: every path the tree
// binds under it, and every path this peer saw there that the tree no longer
// binds. A path with a pending write already guards itself. why is for the
// log, and it returns the paths found.
func (h *Handler) reconcileRoot(root *RootMapping, why string) int {
	cs, li := h.diskStore(root.Name)
	if cs == nil || li == nil {
		return 0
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
	h.logf("host-filesystem: root %q reconciled from state %s: %d path(s) found (A14-2)", root.Name, why, found)
	return found
}
