package hostfilesystem

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io/fs"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/fxamacker/cbor/v2"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// This file is §5.3's pending reverse writes and the part of §5.6's
// disk-state record that holds them:
//
//   - A reverse write whose bytes are not here yet, or not admitted for its
//     writer yet, is pending for its path: never dropped, never a placeholder.
//   - It runs when they arrive. The signal is this peer's content store: a
//     hash entering the store (ContentStored, the store's own put hook), or a
//     binding at system/content/{hex} (the admission's second arm). It is an
//     event, never a poll, and nothing in the kernel fetches.
//   - The entry is persisted in the root's disk-state record with what the
//     disk held at the path when it became pending, so the watcher never
//     reads a delivery that has not landed as a local change, in either
//     direction, across a restart too.
//   - It clears when its write lands, when the tree path changes again, or
//     when the path is unbound.
//
// The writer's admission (reverseAdmission) is this session's: it is not
// persisted, because it is the request's own authority. An entry restored
// after a restart keeps the path safe from the watcher and lands only when
// the path is written again.

// recordBound is the host's bound on one root's disk-state record (§5.6):
// pending writes, conflicts, collisions and names that are not UTF-8
// together. At the bound the watcher reports "error" and stops reconciling;
// no entry is evicted.
var recordBound = 10000

// errRecordFull is §5.6's bound reached.
var errRecordFull = errors.New("disk_state_record_full")

// pendingWrite is one pending reverse write as the record keeps it: the path,
// the entity the tree binds there, and what the disk held there when the
// write became pending (Disk nil: absent), at the chunking Disk was cut at.
type pendingWrite struct {
	Path      string     `cbor:"path"`
	Entity    hash.Hash  `cbor:"entity"`
	Disk      *hash.Hash `cbor:"disk,omitempty"`
	Chunking  uint64     `cbor:"chunking,omitempty"`
	ChunkSize uint64     `cbor:"chunk_size,omitempty"`
	// Conflict is §5.6's last bullet: the disk changed since the entry was
	// recorded, so a local change raced the delivery. Both are kept; neither
	// is applied.
	Conflict bool `cbor:"conflict,omitempty"`
}

// refusalRecord is §5.6's last refusal: path, code, time.
type refusalRecord struct {
	Path string `cbor:"path"`
	Code string `cbor:"code"`
	AtMs int64  `cbor:"at_ms"`
}

type pendingKey struct{ root, path string }

type pendingState struct {
	rec pendingWrite
	// admit is the writer's admission, this session's; nil after a restart.
	admit func(hash.Hash) (entity.Entity, bool)
	// waiting holds the hashes the write waits for: not held, or held and
	// not admitted for its writer yet.
	waiting map[hash.Hash]struct{}
}

// pendingSet is every root's pending writes, and the index from an awaited
// hash to the writes it holds up. Its mutex is never held across a store,
// index or disk call: ContentStored runs inside the store's Put.
type pendingSet struct {
	mu      sync.Mutex
	byRoot  map[string]map[string]*pendingState
	awaited map[hash.Hash]map[pendingKey]struct{}
	arrived map[hash.Hash]struct{}
	refusal map[string]*refusalRecord
	full    map[string]bool
	kick    chan struct{}
}

func (p *pendingSet) init() {
	if p.byRoot == nil {
		p.byRoot = map[string]map[string]*pendingState{}
		p.awaited = map[hash.Hash]map[pendingKey]struct{}{}
		p.arrived = map[hash.Hash]struct{}{}
		p.refusal = map[string]*refusalRecord{}
		p.full = map[string]bool{}
		p.kick = make(chan struct{}, 1)
	}
}

func (p *pendingSet) kickLocked() {
	select {
	case p.kick <- struct{}{}:
	default:
	}
}

// kickChan is what the reverse-write loop waits on.
func (h *Handler) kickChan() <-chan struct{} {
	h.pending.mu.Lock()
	defer h.pending.mu.Unlock()
	h.pending.init()
	return h.pending.kick
}

// ContentStored is §5.3's signal, registered on the peer's content store
// (peer.WithNamedContentHook): a hash a pending write waits for has entered
// the store. It runs inside the store's Put, so it only marks the hash and
// wakes the reverse-write loop; the write runs there.
func (h *Handler) ContentStored(evt store.ContentStoreEvent) *store.ContentConsumerResult {
	h.noteArrived(evt.Hash)
	return nil
}

func (h *Handler) noteArrived(hh hash.Hash) {
	h.pending.mu.Lock()
	defer h.pending.mu.Unlock()
	h.pending.init()
	if _, ok := h.pending.awaited[hh]; ok {
		h.pending.arrived[hh] = struct{}{}
		h.pending.kickLocked()
	}
}

// noteContentBinding reads a tree change at system/content/{hex} as an
// arrival of that hash: a binding there is the admission's second arm
// (reverseAdmission), and it is bound after the bytes are stored.
func (h *Handler) noteContentBinding(barePath string) {
	rest, ok := strings.CutPrefix(barePath, contentNamespace+"/")
	if !ok || strings.Contains(rest, "/") {
		return
	}
	hh, err := hash.ParseHex(rest)
	if err != nil {
		return
	}
	h.noteArrived(hh)
}

func (h *Handler) pendingFor(rootName, path string) (pendingWrite, bool) {
	h.pending.mu.Lock()
	defer h.pending.mu.Unlock()
	h.pending.init()
	st, ok := h.pending.byRoot[rootName][path]
	if !ok {
		return pendingWrite{}, false
	}
	return st.rec, true
}

// otherRecordEntries counts what root's record holds besides its pending
// writes (collisions, names that are not UTF-8).
func (h *Handler) otherRecordEntries(root *RootMapping) int {
	cols, bad := root.names().snapshot()
	return len(cols) + len(bad)
}

// recordPending makes treePath's reverse write pending (§5.3), waiting for
// waiting, under admit. The disk's state is the one found the FIRST time
// the write became pending for this entity: what the disk held before any
// delivery reached it. A refusal, when given, is recorded with it.
func (h *Handler) recordPending(root *RootMapping, treePath string, ent hash.Hash, fsPath string,
	admit func(hash.Hash) (entity.Entity, bool), waiting []hash.Hash, cs store.ContentStore, refusal string) {
	others := h.otherRecordEntries(root)
	chunking, chunkSize := types.ChunkingFastCDC, types.DefaultChunkSize
	var disk *hash.Hash
	if prev, ok := h.pendingFor(root.Name, treePath); !ok || prev.Entity != ent {
		if info, err := os.Lstat(fsPath); err == nil && info.Mode().IsRegular() {
			if dh, err := h.currentDiskBlobHash(fsPath, chunking, chunkSize); err == nil {
				disk = &dh
			}
		}
	}

	h.pending.mu.Lock()
	h.pending.init()
	byPath := h.pending.byRoot[root.Name]
	if byPath == nil {
		byPath = map[string]*pendingState{}
		h.pending.byRoot[root.Name] = byPath
	}
	st, had := byPath[treePath]
	changed := false
	if !had || st.rec.Entity != ent {
		if !had && len(byPath)+others >= recordBound {
			h.pending.full[root.Name] = true
			h.pending.mu.Unlock()
			h.reportRecordFull(root)
			return
		}
		if had {
			h.unawaitLocked(pendingKey{root.Name, treePath}, st)
		}
		st = &pendingState{rec: pendingWrite{Path: treePath, Entity: ent, Disk: disk, Chunking: chunking, ChunkSize: chunkSize}}
		byPath[treePath] = st
		changed = true
	}
	if admit != nil {
		st.admit = admit
	}
	key := pendingKey{root.Name, treePath}
	h.unawaitLocked(key, st)
	st.waiting = map[hash.Hash]struct{}{}
	for _, w := range waiting {
		st.waiting[w] = struct{}{}
		set := h.pending.awaited[w]
		if set == nil {
			set = map[pendingKey]struct{}{}
			h.pending.awaited[w] = set
		}
		set[key] = struct{}{}
	}
	refused := refusal != ""
	if refused {
		h.pending.refusal[root.Name] = &refusalRecord{Path: treePath, Code: refusal, AtMs: time.Now().UnixMilli()}
	}
	h.pending.mu.Unlock()

	// A hash that arrived between the check and the registration has already
	// fired its event: look again now that it is awaited.
	for _, w := range waiting {
		if cs != nil && cs.Has(w) {
			h.noteArrived(w)
		}
	}
	if changed {
		h.savePendingPath(root, treePath)
	}
	if refused {
		h.saveRefusal(root)
	}
}

func (h *Handler) unawaitLocked(key pendingKey, st *pendingState) {
	for w := range st.waiting {
		if set := h.pending.awaited[w]; set != nil {
			delete(set, key)
			if len(set) == 0 {
				delete(h.pending.awaited, w)
				delete(h.pending.arrived, w)
			}
		}
	}
}

// clearPending drops treePath's pending write (§5.6: it landed, the path
// changed again, or it was unbound).
func (h *Handler) clearPending(root *RootMapping, treePath string) {
	h.pending.mu.Lock()
	h.pending.init()
	byPath := h.pending.byRoot[root.Name]
	st, had := byPath[treePath]
	if had {
		h.unawaitLocked(pendingKey{root.Name, treePath}, st)
		delete(byPath, treePath)
	}
	wasFull := h.pending.full[root.Name]
	h.pending.mu.Unlock()
	if !had {
		return
	}
	h.savePendingPath(root, treePath)
	if wasFull {
		h.pending.mu.Lock()
		room := len(byPath)+h.otherRecordEntries(root) < recordBound
		if room {
			delete(h.pending.full, root.Name)
		}
		h.pending.mu.Unlock()
		if room {
			h.reportRecordRoom(root)
		}
	}
}

// markConflict is §5.6's last bullet: the disk changed since the entry was
// recorded. Both are kept, the entry stays (so neither direction applies),
// and the conflict is recorded on the path.
func (h *Handler) markConflict(root *RootMapping, treePath string) {
	h.pending.mu.Lock()
	h.pending.init()
	st, ok := h.pending.byRoot[root.Name][treePath]
	first := ok && !st.rec.Conflict
	if first {
		st.rec.Conflict = true
	}
	h.pending.mu.Unlock()
	if first {
		h.logf("host-filesystem: conflict at %s: the disk changed while a delivery was pending there; both kept, neither applied (§5.6)", treePath)
		h.savePendingPath(root, treePath)
	}
}

// diskMatchesPending is whether the disk at fsPath still holds what rec
// recorded: absent, or the same bytes.
func (h *Handler) diskMatchesPending(fsPath string, rec pendingWrite) bool {
	info, err := os.Lstat(fsPath)
	if rec.Disk == nil {
		return errors.Is(err, fs.ErrNotExist)
	}
	if err != nil || !info.Mode().IsRegular() {
		return false
	}
	cur, err := h.currentDiskBlobHash(fsPath, rec.Chunking, rec.ChunkSize)
	return err == nil && cur == *rec.Disk
}

// pendingHolds is the watcher's §5.6 guard: a path with a pending write is
// never bound or unbound from the disk. When the disk no longer holds what
// the entry recorded, the path is a conflict.
func (h *Handler) pendingHolds(root *RootMapping, treePath, fsPath string) bool {
	rec, ok := h.pendingFor(root.Name, treePath)
	if !ok {
		return false
	}
	if !h.diskMatchesPending(fsPath, rec) {
		h.markConflict(root, treePath)
	}
	return true
}

// drainArrived runs in the reverse-write loop: each arrived hash is checked
// against the writer's admission of every write waiting for it, and a write
// with nothing left to wait for runs again.
func (h *Handler) drainArrived(cs store.ContentStore, li store.LocationIndex) {
	h.pending.mu.Lock()
	h.pending.init()
	type wait struct {
		key pendingKey
		hh  hash.Hash
	}
	var waits []wait
	for hh := range h.pending.arrived {
		for key := range h.pending.awaited[hh] {
			waits = append(waits, wait{key, hh})
		}
		delete(h.pending.arrived, hh)
	}
	h.pending.mu.Unlock()

	ready := map[pendingKey]bool{}
	for _, w := range waits {
		h.pending.mu.Lock()
		st := h.pending.byRoot[w.key.root][w.key.path]
		var admit func(hash.Hash) (entity.Entity, bool)
		if st != nil {
			admit = st.admit
		}
		h.pending.mu.Unlock()
		if admit == nil {
			continue
		}
		if _, ok := admit(w.hh); !ok {
			continue
		}
		h.pending.mu.Lock()
		if st := h.pending.byRoot[w.key.root][w.key.path]; st != nil {
			delete(st.waiting, w.hh)
			if set := h.pending.awaited[w.hh]; set != nil {
				delete(set, w.key)
				if len(set) == 0 {
					delete(h.pending.awaited, w.hh)
				}
			}
			if len(st.waiting) == 0 {
				ready[w.key] = true
			}
		}
		h.pending.mu.Unlock()
	}
	keys := make([]pendingKey, 0, len(ready))
	for k := range ready {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].root != keys[j].root {
			return keys[i].root < keys[j].root
		}
		return keys[i].path < keys[j].path
	})
	for _, k := range keys {
		h.retryPending(k, cs, li)
	}
}

// retryPending runs one pending write again, if the tree still binds the
// entity it waits to write.
func (h *Handler) retryPending(key pendingKey, cs store.ContentStore, li store.LocationIndex) {
	h.mu.Lock()
	root := h.roots[key.root]
	h.mu.Unlock()
	if root == nil {
		return
	}
	h.pending.mu.Lock()
	st := h.pending.byRoot[key.root][key.path]
	var rec pendingWrite
	var admit func(hash.Hash) (entity.Entity, bool)
	if st != nil {
		rec, admit = st.rec, st.admit
	}
	h.pending.mu.Unlock()
	if st == nil {
		return
	}
	// The reverse write's index reads a bare path in the local namespace.
	if cur, ok := li.Get(key.path); !ok || cur != rec.Entity {
		h.clearPending(root, key.path)
		return
	}
	ent, ok := cs.Get(rec.Entity)
	if !ok || admit == nil {
		return
	}
	h.reverseWrite(root, key.path, ent, admit, cs)
}

// diskStore is where root's record is written: through its watcher's own
// index when it has one, else the reverse write's.
func (h *Handler) diskStore(rootName string) (store.ContentStore, store.LocationIndex) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if w := h.watchers[rootName]; w != nil {
		return w.cs, w.li
	}
	return h.reverseCS, h.reverseLI
}

// pendingRecordPath is where one pending write of root is kept: its own
// record, so recording or clearing one write is one small write, never a
// rewrite of every other (disk-sync bulk: one record holding every entry,
// rewritten at each change, put about 2N copies of up to N entries in the
// store for a pull of N files: 10 MB for 300, history keeping each).
func pendingRecordPath(root, treePath string) string {
	sum := sha256.Sum256([]byte(treePath))
	return watchPathPrefix + root + pendingLeaf + hex.EncodeToString(sum[:16])
}

const pendingLeaf = "/pending/"

// savePendingPath writes treePath's pending write as it stands now, or
// unbinds its record when there is none. The state is read under
// diskStateMu, so a record and a clear of one path land in the order they
// were made.
func (h *Handler) savePendingPath(root *RootMapping, treePath string) {
	cs, li := h.diskStore(root.Name)
	if cs == nil || li == nil {
		// Never silent: an unpersisted entry is lost at a restart.
		h.logf("host-filesystem: root %q's pending writes are not persisted: it has no watcher and the reverse write has not started", root.Name)
		return
	}
	h.diskStateMu.Lock()
	defer h.diskStateMu.Unlock()
	h.pending.mu.Lock()
	var rec *pendingWrite
	if st := h.pending.byRoot[root.Name][treePath]; st != nil {
		r := st.rec
		rec = &r
	}
	h.pending.mu.Unlock()
	at := pendingRecordPath(root.Name, treePath)
	if rec == nil {
		if li.Has(at) {
			if _, _, err := li.Remove(at); err != nil {
				h.logf("host-filesystem: clear the pending write of %s: %v", treePath, err)
			}
		}
		return
	}
	raw, err := ecf.Encode(rec)
	if err == nil {
		var ent entity.Entity
		if ent, err = entity.NewEntity("primitive/any", cbor.RawMessage(raw)); err == nil {
			if _, err = cs.Put(ent); err == nil {
				err = li.Set(at, ent.ContentHash)
			}
		}
	}
	if err != nil {
		h.logf("host-filesystem: write the pending write of %s: %v", treePath, err)
	}
}

// saveRefusal writes root's last refusal (§5.6) into its disk-state record.
func (h *Handler) saveRefusal(root *RootMapping) {
	cs, li := h.diskStore(root.Name)
	if cs == nil || li == nil {
		h.logf("host-filesystem: root %q's last refusal is not persisted: it has no watcher and the reverse write has not started", root.Name)
		return
	}
	h.pending.mu.Lock()
	var refusal *refusalRecord
	if r := h.pending.refusal[root.Name]; r != nil {
		c := *r
		refusal = &c
	}
	h.pending.mu.Unlock()
	h.diskStateMu.Lock()
	defer h.diskStateMu.Unlock()
	d, _ := readDiskState(cs, li, root.Name)
	d.LastRefusal = refusal
	if err := writeDiskState(cs, li, root.Name, d); err != nil {
		h.logf("host-filesystem: write the disk-state record of %q: %v", root.Name, err)
	}
}

// readPendingRecords is every pending write kept for root: one record per
// path, and the entries a disk-state record written before per-path records
// still carries (legacy, migrated by restorePending).
func readPendingRecords(cs store.ContentStore, li store.LocationIndex, root string) (perPath []pendingWrite, legacy []pendingWrite) {
	prefix := watchPathPrefix + root + pendingLeaf
	for _, e := range li.List(prefix) {
		if _, ok := relativeUnder(e.Path, prefix); !ok {
			continue
		}
		ent, ok := cs.Get(e.Hash)
		if !ok {
			continue
		}
		var rec pendingWrite
		if err := ecf.Decode(ent.Data, &rec); err != nil || rec.Path == "" {
			continue
		}
		perPath = append(perPath, rec)
	}
	d, _ := readDiskState(cs, li, root)
	return perPath, d.Pending
}

// restorePending loads root's pending writes from its disk-state record when
// its watcher starts (§5.3: retried then). An entry whose path the tree no
// longer binds to its entity clears. The rest keep their paths safe from the
// watcher; their writer is not known this session, so each lands when its
// path is written again.
func (h *Handler) restorePending(cs store.ContentStore, li store.LocationIndex, root *RootMapping) {
	h.diskStateMu.Lock()
	d, _ := readDiskState(cs, li, root.Name)
	perPath, legacy := readPendingRecords(cs, li, root.Name)
	h.diskStateMu.Unlock()

	kept := 0
	var touched []string // records to rewrite or clear: stale, or migrated
	h.pending.mu.Lock()
	h.pending.init()
	byPath := h.pending.byRoot[root.Name]
	if byPath == nil {
		byPath = map[string]*pendingState{}
		h.pending.byRoot[root.Name] = byPath
	}
	for i, rec := range append(perPath, legacy...) {
		isLegacy := i >= len(perPath)
		if _, have := byPath[rec.Path]; have {
			if isLegacy {
				touched = append(touched, rec.Path)
			}
			continue
		}
		if cur, ok := li.Get(rec.Path); !ok || cur != rec.Entity {
			touched = append(touched, rec.Path)
			continue
		}
		byPath[rec.Path] = &pendingState{rec: rec, waiting: map[hash.Hash]struct{}{}}
		kept++
		if isLegacy {
			touched = append(touched, rec.Path)
		}
	}
	if d.LastRefusal != nil && h.pending.refusal[root.Name] == nil {
		r := *d.LastRefusal
		h.pending.refusal[root.Name] = &r
	}
	h.pending.mu.Unlock()
	if kept > 0 {
		h.logf("host-filesystem: root %q keeps %d pending write(s) from before this start; each lands when its path is written again (§5.3, §5.6)", root.Name, kept)
	}
	for _, p := range touched {
		h.savePendingPath(root, p)
	}
	if len(legacy) > 0 {
		h.diskStateMu.Lock()
		if d, ok := readDiskState(cs, li, root.Name); ok {
			d.Pending = nil
			if err := writeDiskState(cs, li, root.Name, d); err != nil {
				h.logf("host-filesystem: migrate the pending writes of %q: %v", root.Name, err)
			}
		}
		h.diskStateMu.Unlock()
	}
}

func (h *Handler) reportRecordFull(root *RootMapping) {
	h.logf("host-filesystem: the disk-state record of root %q is full (%d entries, §5.6): the root stops reconciling until it is cleared", root.Name, recordBound)
	h.mu.Lock()
	w := h.watchers[root.Name]
	h.mu.Unlock()
	if w != nil {
		w.setFull(true)
		w.setError(errRecordFull.Error())
	}
}

func (h *Handler) reportRecordRoom(root *RootMapping) {
	h.mu.Lock()
	w := h.watchers[root.Name]
	h.mu.Unlock()
	if w != nil {
		w.setFull(false)
		w.setActive()
	}
}

// refusalCode names an error the filesystem gave a reverse write.
func refusalCode(err error) string {
	if errors.Is(err, fs.ErrPermission) {
		return "filesystem_refused"
	}
	return "io_error"
}

// bareOf is a tree path without its peer namespace, the form pending writes
// are keyed by.
func bareOf(treePath string) string {
	_, bare := store.SplitNamespace(treePath)
	return bare
}
