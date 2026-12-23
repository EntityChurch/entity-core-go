package hostfilesystem

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"

	"github.com/fxamacker/cbor/v2"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
)

// This file is the part of §5.6's disk-state record an enumeration reads
// before it unbinds (HOST-FILESYSTEM Am. 6 17.1, Am. 7 18.1, 18.2, 18.5,
// Am. 8 19.1):
//
//   - the root's identity, recorded when the owner writes the root's
//     configuration (AddRoot) and read again before an enumeration counts;
//   - which entity this peer has seen on its own disk at each path, so an
//     enumeration never unbinds a path whose reverse write has not landed
//     (§5.6: never unbind while a write is pending), and
//   - the hold: an enumeration that would unbind every bound entry, or more
//     than max_unbind_fraction of them, waits for the owner to name it.
//
// The record is local and never travels: the identity is bound at
// system/config/host/filesystem/watch/{root}/disk-state, under no root and
// under no sync grant, beside the watcher state the handler already writes;
// the held set is in memory. The evidence is kept across a restart in the
// root's own .entity/host-filesystem/ (seen_file.go, A14-2). The pending
// writes are persisted beside the identity (pending.go), and the watcher
// never binds or unbinds a path one is recorded for.

var errNoIdentity = errors.New("host-filesystem: this platform gives no stable directory identity")

// ErrRootIdentityChanged is Am. 7 18.1's refusal: the directory at a root's
// path is not the one the owner configured. Nothing is bound or unbound
// until the owner writes the root's configuration again.
var ErrRootIdentityChanged = errors.New("root_identity_changed")

// DefaultMaxUnbindFraction is 18.2's default max_unbind_fraction.
const DefaultMaxUnbindFraction = 0.5

const diskStateLeaf = "/disk-state"

func diskStatePath(root string) string { return watchPathPrefix + root + diskStateLeaf }

// diskStateData is the persisted part of the disk-state record. Its form is
// the implementation's (§5.6), so it is a primitive/any map.
type diskStateData struct {
	RootIdentity string `cbor:"root_identity,omitempty"`
	// Collisions and NotUTF8 are §8.5a's record (names.go): each bound name
	// two disk entries hold, with the entry it is bound for, and each disk
	// name not bound because it is not UTF-8. Paths are disk-relative,
	// slash-separated; a name that is not UTF-8 is carried as its bytes.
	Collisions []nameCollision `cbor:"collisions,omitempty"`
	NotUTF8    [][]byte        `cbor:"not_utf8,omitempty"`
	// Pending and LastRefusal are §5.3's pending reverse writes and §5.6's
	// last refusal (pending.go).
	Pending     []pendingWrite `cbor:"pending,omitempty"`
	LastRefusal *refusalRecord `cbor:"last_refusal,omitempty"`
}

func readDiskState(cs store.ContentStore, li store.LocationIndex, root string) (diskStateData, bool) {
	h, ok := li.Get(diskStatePath(root))
	if !ok {
		return diskStateData{}, false
	}
	ent, ok := cs.Get(h)
	if !ok {
		return diskStateData{}, false
	}
	var d diskStateData
	if err := ecf.Decode(ent.Data, &d); err != nil {
		return diskStateData{}, false
	}
	return d, true
}

func writeDiskState(cs store.ContentStore, li store.LocationIndex, root string, d diskStateData) error {
	raw, err := ecf.Encode(d)
	if err != nil {
		return err
	}
	ent, err := entity.NewEntity("primitive/any", cbor.RawMessage(raw))
	if err != nil {
		return err
	}
	if _, err := cs.Put(ent); err != nil {
		return err
	}
	return li.Set(diskStatePath(root), ent.ContentHash)
}

// recordRootIdentity records the identity of the directory at fsRoot anew
// (18.1: the owner writing the root's configuration). A root that is not
// there yet, or a platform with no identity, records none; the first start
// that can read one records it.
func recordRootIdentity(cs store.ContentStore, li store.LocationIndex, root, fsRoot string) error {
	id, err := rootIdentity(fsRoot)
	if err != nil {
		return nil
	}
	// The same directory keeps its record of names; another starts afresh.
	d, _ := readDiskState(cs, li, root)
	if d.RootIdentity != id {
		d = diskStateData{}
	}
	d.RootIdentity = id
	return writeDiskState(cs, li, root, d)
}

// checkRootIdentity is 18.1's check, run before an enumeration counts and
// when a watcher starts: nil when the directory is the one recorded (or none
// is recorded yet, which records it), ErrRootIdentityChanged when it is not.
// A root that cannot be read is no identity at all and is left to the walk,
// which reports it incomplete (§6.4: an absent root is not an empty one).
func checkRootIdentity(cs store.ContentStore, li store.LocationIndex, root, fsRoot string) error {
	cur, err := rootIdentity(fsRoot)
	if err != nil {
		return nil
	}
	d, ok := readDiskState(cs, li, root)
	if !ok || d.RootIdentity == "" {
		d.RootIdentity = cur
		return writeDiskState(cs, li, root, d)
	}
	if d.RootIdentity != cur {
		return ErrRootIdentityChanged
	}
	return nil
}

// restoreNames loads root's §8.5a record from its disk-state record into the
// root's name table, once.
func restoreNames(cs store.ContentStore, li store.LocationIndex, r *RootMapping) {
	d, _ := readDiskState(cs, li, r.Name)
	bad := make([]string, 0, len(d.NotUTF8))
	for _, b := range d.NotUTF8 {
		bad = append(bad, filepath.FromSlash(string(b)))
	}
	cols := make([]nameCollision, 0, len(d.Collisions))
	for _, c := range d.Collisions {
		c.Bound = filepath.FromSlash(c.Bound)
		for i := range c.Others {
			c.Others[i] = filepath.FromSlash(c.Others[i])
		}
		cols = append(cols, c)
	}
	r.names().restore(cols, bad)
}

// saveNames writes root's §8.5a record into its disk-state record.
func saveNames(cs store.ContentStore, li store.LocationIndex, r *RootMapping) error {
	d, _ := readDiskState(cs, li, r.Name)
	cols, bad := r.names().snapshot()
	d.Collisions = nil
	for _, c := range cols {
		c.Bound = filepath.ToSlash(c.Bound)
		for i := range c.Others {
			c.Others[i] = filepath.ToSlash(c.Others[i])
		}
		d.Collisions = append(d.Collisions, c)
	}
	d.NotUTF8 = nil
	for _, p := range bad {
		d.NotUTF8 = append(d.NotUTF8, []byte(filepath.ToSlash(p)))
	}
	return writeDiskState(cs, li, r.Name, d)
}

// diskEvidence is which entity this peer has seen on its own disk at each
// tree path: bound there by the watcher from the disk, or written there by a
// reverse write that landed. An enumeration unbinds a path only if the entity
// bound there is the one seen on disk; a binding whose write has not reached
// the disk was never seen there, and its absence is no deletion.
type diskEvidence struct {
	mu sync.Mutex
	m  map[string]hash.Hash
	// dirty is whether m changed since it was last written (seen_file.go).
	dirty bool
}

func (d *diskEvidence) saw(treePath string, h hash.Hash) {
	if h.IsZero() {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.m == nil {
		d.m = map[string]hash.Hash{}
	}
	if cur, ok := d.m[treePath]; !ok || cur != h {
		d.m[treePath] = h
		d.dirty = true
	}
}

func (d *diskEvidence) forget(treePath string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if _, ok := d.m[treePath]; ok {
		delete(d.m, treePath)
		d.dirty = true
	}
}

// restore records what a previous start saw at treePath, unless this
// process already holds evidence there, which is fresher.
func (d *diskEvidence) restore(treePath string, h hash.Hash) bool {
	if h.IsZero() {
		return false
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.m == nil {
		d.m = map[string]hash.Hash{}
	}
	if _, ok := d.m[treePath]; ok {
		return false
	}
	d.m[treePath] = h
	return true
}

// takeDirty reports whether the evidence changed since the last call.
func (d *diskEvidence) takeDirty() bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	was := d.dirty
	d.dirty = false
	return was
}

// under lists the paths seen under prefix.
func (d *diskEvidence) under(prefix string) []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	var out []string
	for p := range d.m {
		if strings.HasPrefix(p, prefix) {
			out = append(out, p)
		}
	}
	return out
}

func (d *diskEvidence) seenAs(treePath string) (hash.Hash, bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	h, ok := d.m[treePath]
	return h, ok
}

// bindingUnder is one binding under a root.
type bindingUnder struct {
	path string // bare tree path, root.Prefix + rel
	hash hash.Hash
}

// heldSet is a held enumeration (18.2, 19.1): its identifier, the key of the
// set it holds, and the entries it would unbind.
type heldSet struct {
	id      string
	key     string
	entries []bindingUnder
}

func heldKey(entries []bindingUnder) string {
	lines := make([]string, len(entries))
	for i, e := range entries {
		lines[i] = e.path + "\x00" + e.hash.String()
	}
	sort.Strings(lines)
	sum := sha256.Sum256([]byte(strings.Join(lines, "\n")))
	return hex.EncodeToString(sum[:])
}

func newHoldID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic("host-filesystem: no randomness for a hold identifier: " + err.Error())
	}
	return hex.EncodeToString(b[:])
}

// watcherState reads a root's watcher configuration; the zero value with the
// root's name when none is bound or it does not decode.
func watcherState(cs store.ContentStore, li store.LocationIndex, root string) WatcherConfigData {
	c := WatcherConfigData{RootName: root}
	h, ok := li.Get(watchPathPrefix + root)
	if !ok {
		return c
	}
	ent, ok := cs.Get(h)
	if !ok || ent.Type != TypeWatcherConfig {
		return c
	}
	if err := ecf.Decode(ent.Data, &c); err != nil {
		return WatcherConfigData{RootName: root}
	}
	c.RootName = root
	return c
}

// updateWatcherState rewrites a root's watcher configuration through f,
// keeping what f does not touch: the owner's max_unbind_fraction above all,
// which a status write must never drop.
func updateWatcherState(cs store.ContentStore, li store.LocationIndex, root string, f func(*WatcherConfigData)) error {
	c := watcherState(cs, li, root)
	f(&c)
	c.RootName = root
	ent, err := c.ToEntity()
	if err != nil {
		return err
	}
	if _, err := cs.Put(ent); err != nil {
		return err
	}
	return li.Set(watchPathPrefix+root, ent.ContentHash)
}

// maxUnbindFraction is the owner's fraction when it is in (0, 1], the
// default otherwise.
func maxUnbindFraction(c WatcherConfigData) float64 {
	if c.MaxUnbindFraction != nil && *c.MaxUnbindFraction > 0 && *c.MaxUnbindFraction <= 1 {
		return *c.MaxUnbindFraction
	}
	return DefaultMaxUnbindFraction
}

// boundUnder lists every binding under the watcher's root: what an
// enumeration is evidence against. A folder's reserved paths are never a
// file (F-1), and the trash is never bound.
func (w *watcher) boundUnder() []bindingUnder {
	var out []bindingUnder
	for _, e := range w.li.List(w.root.Prefix) {
		rel, ok := relativeUnder(e.Path, w.root.Prefix)
		if !ok || rel == "" {
			continue
		}
		tp := w.root.Prefix + rel
		if reservedInFolder(tp) {
			continue
		}
		out = append(out, bindingUnder{path: tp, hash: e.Hash})
	}
	return out
}

// goneFromDisk is whether a bound entry is positively gone: its path does not
// exist on disk, and the entity bound there is the one this peer saw on its
// own disk. Anything else (present, unreadable, never seen here, seen as
// another entity) is no evidence.
func (w *watcher) goneFromDisk(b bindingUnder) bool {
	// §8.5a: the entry the bound name resolves to, whatever its bytes.
	rel, err := w.root.diskRel(strings.TrimPrefix(b.path, w.root.Prefix))
	if err != nil {
		return false
	}
	if _, err := os.Lstat(filepath.Join(w.root.FSRoot, rel)); !errors.Is(err, os.ErrNotExist) {
		return false
	}
	seen, ok := w.owner.evidence.seenAs(b.path)
	return ok && seen == b.hash
}

// reconcile is Am. 6 17.1 as Am. 7 and Am. 8 bound it, run after a rescan
// whose walk completed: a bound entry the walk did not find, positively gone,
// is unbound, unless the unbinds are many enough to hold. found holds the
// tree paths the walk found.
func (w *watcher) reconcile(found map[string]bool) {
	if w.isFull() {
		return
	}
	bound := w.boundUnder()
	var gone []bindingUnder
	for _, b := range bound {
		if !found[b.path] && w.goneFromDisk(b) {
			gone = append(gone, b)
		}
	}
	cfg := watcherState(w.cs, w.li, w.root.Name)
	if len(gone) == 0 {
		w.clearHold()
		w.setActive()
		return
	}
	if len(gone) == len(bound) || float64(len(gone)) > maxUnbindFraction(cfg)*float64(len(bound)) {
		w.hold(gone, cfg)
		return
	}
	w.clearHold()
	w.unbindGone(gone)
	w.setActive()
}

// hold is 18.2 as 19.1 rewrites it: nothing is unbound; the watcher reports
// "held", the count, and a hold identifier the handler has never written for
// this watcher, and a new hold clears confirm_hold. An enumeration that would
// hold exactly the set the current hold holds keeps its identifier (go's
// reading R-8, routed): a root that stays empty is re-held by every rescan,
// and minting each time would let the rescans win every race with the
// owner's confirmation.
func (w *watcher) hold(gone []bindingUnder, cfg WatcherConfigData) {
	key := heldKey(gone)
	w.holdMu.Lock()
	if w.held != nil && w.held.key == key && cfg.Hold == w.held.id && cfg.Status == "held" {
		w.holdMu.Unlock()
		return
	}
	h := &heldSet{id: newHoldID(), key: key, entries: gone}
	w.held = h
	w.holdMu.Unlock()
	n := uint64(len(gone))
	w.logf("host-filesystem: holding %d unbinds of root %q for the owner (Am. 7 18.2): hold %s", n, w.root.Name, h.id)
	if err := updateWatcherState(w.cs, w.li, w.root.Name, func(c *WatcherConfigData) {
		c.Status = "held"
		c.ErrorMessage = ""
		c.Hold = h.id
		c.HeldUnbinds = &n
		c.ConfirmHold = ""
	}); err != nil {
		w.logf("host-filesystem: write hold for %q: %v", w.root.Name, err)
	}
}

// checkConfirm releases the current hold when the owner has written
// confirm_hold naming it (19.1), the root's identity is unchanged, and the
// hold is still the current one. A confirmation releases exactly the set the
// owner was shown (Am. 9 §20, HFS-20): every held entry still bound to the
// entity it was held under and still gone from disk. If any came back or was
// rebound since, it releases nothing, and the next enumeration holds the
// set as it now is under a new hold, which clears confirm_hold. A
// confirm_hold naming anything else releases nothing.
func (w *watcher) checkConfirm() {
	if w.owner == nil {
		return
	}
	cfg := watcherState(w.cs, w.li, w.root.Name)
	w.holdMu.Lock()
	h := w.held
	if h == nil || cfg.ConfirmHold == "" || cfg.ConfirmHold != h.id {
		w.holdMu.Unlock()
		return
	}
	w.held = nil
	w.holdMu.Unlock()
	if errors.Is(checkRootIdentity(w.cs, w.li, w.root.Name, w.root.FSRoot), ErrRootIdentityChanged) {
		w.halt()
		return
	}
	var still []bindingUnder
	for _, e := range h.entries {
		if cur, ok := w.li.Get(e.path); ok && cur == e.hash && w.goneFromDisk(e) {
			still = append(still, e)
		}
	}
	if len(still) != len(h.entries) {
		w.holdMu.Lock()
		if w.held == nil {
			w.held = h
		}
		w.holdMu.Unlock()
		w.logf("host-filesystem: hold %s on root %q confirmed after its set changed: nothing released", h.id, w.root.Name)
		return
	}
	w.unbindGone(still)
	w.logf("host-filesystem: hold %s on root %q released by the owner: %d unbound", h.id, w.root.Name, len(still))
	if err := updateWatcherState(w.cs, w.li, w.root.Name, func(c *WatcherConfigData) {
		c.Status = "active"
		c.ErrorMessage = ""
		c.Hold = ""
		c.HeldUnbinds = nil
		c.ConfirmHold = ""
	}); err != nil {
		w.logf("host-filesystem: clear hold for %q: %v", w.root.Name, err)
	}
}

// clearHold drops a hold whose set no enumeration would unbind any more.
func (w *watcher) clearHold() {
	w.holdMu.Lock()
	had := w.held != nil
	w.held = nil
	w.holdMu.Unlock()
	if !had {
		return
	}
	if err := updateWatcherState(w.cs, w.li, w.root.Name, func(c *WatcherConfigData) {
		c.Hold = ""
		c.HeldUnbinds = nil
		c.ConfirmHold = ""
	}); err != nil {
		w.logf("host-filesystem: clear hold for %q: %v", w.root.Name, err)
	}
}

// unbindGone unbinds each entry, as a deletion event would (§6.4).
func (w *watcher) unbindGone(gone []bindingUnder) {
	b := w.binder()
	for _, e := range gone {
		if err := b.remove(e.path); err != nil {
			w.logf("host-filesystem: rescan unbind error for %s: %v", e.path, err)
			continue
		}
		w.owner.evidence.forget(e.path)
		if w.cache != nil {
			if rel, err := w.root.diskRel(strings.TrimPrefix(e.path, w.root.Prefix)); err == nil {
				w.cache.Invalidate(filepath.Join(w.root.FSRoot, rel))
			}
		}
	}
}

// setActive reports the watcher active, unless it is holding.
func (w *watcher) setActive() {
	if err := updateWatcherState(w.cs, w.li, w.root.Name, func(c *WatcherConfigData) {
		if c.Status != "held" {
			c.Status = "active"
			c.ErrorMessage = ""
		}
	}); err != nil {
		w.logf("host-filesystem: write watcher state for %q: %v", w.root.Name, err)
	}
}

// setError reports the watcher in "error" with msg.
func (w *watcher) setError(msg string) {
	if err := updateWatcherState(w.cs, w.li, w.root.Name, func(c *WatcherConfigData) {
		c.Status = "error"
		c.ErrorMessage = msg
	}); err != nil {
		w.logf("host-filesystem: write watcher state for %q: %v", w.root.Name, err)
	}
}

// halt is 18.1's answer to a changed identity: the watcher binds and unbinds
// nothing and reports "error", root_identity_changed. A rescan that finds the
// recorded identity again resumes it; so does the owner writing the root's
// configuration again and restarting the watch.
func (w *watcher) halt() {
	w.mu.Lock()
	w.halted = true
	w.pending = make(map[string]fsEventType)
	w.mu.Unlock()
	w.logf("host-filesystem: root %q is not the directory configured (Am. 7 18.1): nothing is bound or unbound", w.root.Name)
	w.setError(ErrRootIdentityChanged.Error())
}
