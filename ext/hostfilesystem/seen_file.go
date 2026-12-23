package hostfilesystem

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"time"

	"go.entitychurch.org/entity-core-go/core/hash"
)

// This file keeps the disk evidence (diskstate.go) across a restart, so that
// HOST-FILESYSTEM Am. 14 A14-2's reconciliation runs at every start: a write
// lost at the previous shutdown is a tree that moved over a disk still
// holding what this peer last saw there, and it is recognized as one.
//
// The evidence is the root's own state, so it lives where A14-1 puts that
// state: SeenFileName under the root's .entity/host-filesystem/, a host-local
// file replaced atomically, never served and never synced. It is not kept in
// the entity store: a record rewritten as the evidence changes grows the
// store by a copy at each write (the shape 3f58a150 removed from the pending
// record). A read-only root keeps none; it is never reverse-written.
//
// It is written at most every seenFlushInterval while the evidence changes,
// and at Close. A crash loses at most that interval, and evidence that is
// stale for a path makes the start read it as a conflict (both kept), never
// as a local change to index over the tree.

// SeenFileName is the evidence file under a root's ReservedDirName.
const SeenFileName = "seen"

var seenFlushInterval = 2 * time.Second

type seenFile struct {
	Version int               `json:"v"`
	Paths   map[string]string `json:"paths"` // path under the root → the entity's hex
}

func seenPath(root *RootMapping) string {
	return filepath.Join(root.FSRoot, ReservedDirName, SeenFileName)
}

// loadSeen restores root's evidence before its watcher starts. What this
// process already holds for a path is fresher and is kept.
func (h *Handler) loadSeen(root *RootMapping) {
	raw, err := os.ReadFile(seenPath(root))
	if err != nil {
		if !os.IsNotExist(err) {
			h.logf("host-filesystem: root %q: the disk evidence is not readable, so nothing is known to have been seen (A14-2): %v", root.Name, err)
		}
		return
	}
	var f seenFile
	if err := json.Unmarshal(raw, &f); err != nil || f.Version != 1 {
		h.logf("host-filesystem: root %q: the disk evidence does not decode, so nothing is known to have been seen (A14-2)", root.Name)
		return
	}
	n := 0
	for rel, hx := range f.Paths {
		hh, err := hash.ParseHex(hx)
		if err != nil || rel == "" || strings.HasPrefix(rel, "/") {
			continue
		}
		if h.evidence.restore(root.Prefix+rel, hh) {
			n++
		}
	}
	h.logf("host-filesystem: root %q: %d path(s) of disk evidence restored (A14-2)", root.Name, n)
}

// saveSeen writes root's evidence, replacing the file whole.
func (h *Handler) saveSeen(root *RootMapping) error {
	f := seenFile{Version: 1, Paths: map[string]string{}}
	for _, p := range h.evidence.under(root.Prefix) {
		if hh, ok := h.evidence.seenAs(p); ok {
			f.Paths[strings.TrimPrefix(p, root.Prefix)] = hex.EncodeToString(hh.Bytes())
		}
	}
	raw, err := json.Marshal(f)
	if err != nil {
		return err
	}
	dir := filepath.Join(root.FSRoot, ReservedDirName)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	var b [4]byte
	_, _ = rand.Read(b[:])
	tmp := filepath.Join(dir, SeenFileName+".tmp-"+hex.EncodeToString(b[:]))
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, seenPath(root)); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

// flushSeen writes every writable root's evidence if it changed.
func (h *Handler) flushSeen() {
	if !h.evidence.takeDirty() {
		return
	}
	h.mu.Lock()
	roots := make([]*RootMapping, 0, len(h.roots))
	for _, r := range h.roots {
		if !r.ReadOnly {
			roots = append(roots, r)
		}
	}
	h.mu.Unlock()
	for _, r := range roots {
		if err := h.saveSeen(r); err != nil {
			h.logf("host-filesystem: root %q: the disk evidence was not written; a start reads what it held before (A14-2): %v", r.Name, err)
		}
	}
}

// startSeenFlusher starts the periodic write, once per handler.
func (h *Handler) startSeenFlusher() {
	h.seenOnce.Do(func() {
		stop, done := make(chan struct{}), make(chan struct{})
		h.mu.Lock()
		h.seenStop, h.seenDone = stop, done
		h.mu.Unlock()
		go func() {
			defer close(done)
			t := time.NewTicker(seenFlushInterval)
			defer t.Stop()
			for {
				select {
				case <-stop:
					return
				case <-t.C:
					h.flushSeen()
				}
			}
		}()
	})
}

// stopSeenFlusher stops the periodic write and writes what is left. Close
// runs it after the watchers and the reverse write have stopped.
func (h *Handler) stopSeenFlusher() {
	h.mu.Lock()
	stop, done := h.seenStop, h.seenDone
	h.seenStop = nil
	h.mu.Unlock()
	if stop != nil {
		close(stop)
		<-done
	}
	h.flushSeen()
}

// beginRoot is what a root's start adds to its watcher's (A14-2): the
// evidence restored before the initial scan, which then never indexes a
// disk still holding what was last seen over a tree that moved.
func (h *Handler) beginRoot(root *RootMapping) {
	if !root.ReadOnly {
		h.loadSeen(root)
	}
	h.startSeenFlusher()
}

// startReconciled is A14-2's "at every start", after the initial scan: what
// the scan does not meet (a binding whose file never reached the disk) is
// found by comparing the tree with the evidence.
func (h *Handler) startReconciled(root *RootMapping) {
	if !root.ReadOnly {
		h.reconcileRoot(root, "at its start")
	}
}
