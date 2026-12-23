package hostfilesystem

import (
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"

	"go.entitychurch.org/entity-core-go/core/handler"
)

// Names, §8.5a [MUST]: a name is bound NFC-normalized; a name that is not
// valid UTF-8 is not bound, and is recorded and reported; two disk names
// that normalize to one name, or that a case-insensitive disk cannot hold
// apart, are a collision, bound for the file indexed first, neither file
// overwritten or unbound; a name the disk hands back in another form is the
// bound name, not a new file.
//
// The two directions:
//
//   - disk → tree (boundRel): each component of a disk-relative path,
//     NFC-normalized. The watcher binds under it, list answers it.
//   - tree → disk (diskRel): per component, the entry the disk holds under
//     that bound name — the exact name where it is there, else the entry in
//     the same directory whose NFC form is the name (a disk that stored the
//     bytes it was given in another form, or that normalizes on write), else
//     the name itself (a new entry). A collision's name resolves to the file
//     it was bound for.

// errNameNotUTF8 is a disk name §8.5a does not bind.
var errNameNotUTF8 = errors.New("name is not valid UTF-8")

// errNameNotNFC is a tree path whose name is not NFC: no name of this
// handler's is bound so, and resolving it would serve a disk entry under a
// second name.
var errNameNotNFC = errors.New("name is not NFC-normalized")

// errNameCollision is a bound name the disk cannot hold apart from another
// entry: writing it would overwrite that entry.
var errNameCollision = errors.New("name_collision")

// boundRel is the tree-relative name (slash-separated, NFC per component) a
// disk-relative path is bound under, or errNameNotUTF8.
func boundRel(diskRel string) (string, error) {
	parts := strings.Split(filepath.ToSlash(diskRel), "/")
	for i, p := range parts {
		if !utf8.ValidString(p) {
			return "", errNameNotUTF8
		}
		parts[i] = norm.NFC.String(p)
	}
	return strings.Join(parts, "/"), nil
}

// isNFC reports whether every component of a tree-relative name is NFC.
func isNFC(rel string) bool { return norm.NFC.IsNormalString(rel) }

// nameCollision is one bound name two disk entries hold (§5.6, §8.5a).
type nameCollision struct {
	// Name is the bound name, tree-relative.
	Name string `cbor:"name"`
	// Bound is the disk-relative path of the entry the name is bound for:
	// the one indexed first.
	Bound string `cbor:"bound"`
	// Others are the disk-relative paths of the entries the name is not
	// bound for, kept on the disk as they are.
	Others []string `cbor:"others"`
}

// nameTable is a root's in-memory part of §8.5a: the collisions, and the
// names not bound because they are not UTF-8. Both are persisted in the
// root's disk-state record (diskstate.go) and reloaded when it is read.
type nameTable struct {
	mu         sync.Mutex
	collisions map[string]*nameCollision // by bound name
	notUTF8    map[string]bool           // disk-relative paths
	loaded     bool
	// alt is, for a bound name the watcher bound from a disk entry under
	// other bytes, that entry (disk-relative). In memory: after a restart
	// the initial scan binds each such entry again and so records it.
	alt map[string]string
}

func newNameTable() *nameTable {
	return &nameTable{collisions: make(map[string]*nameCollision), notUTF8: make(map[string]bool), alt: make(map[string]string)}
}

// boundFor is the disk-relative path a collision's name is bound for.
func (t *nameTable) boundFor(name string) (string, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	c, ok := t.collisions[name]
	if !ok {
		return "", false
	}
	return c.Bound, true
}

// collide records that disk entry other holds name, which is bound for the
// entry at bound. It reports whether the record changed.
func (t *nameTable) collide(name, bound, other string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	c, ok := t.collisions[name]
	if !ok {
		t.collisions[name] = &nameCollision{Name: name, Bound: bound, Others: []string{other}}
		return true
	}
	for _, o := range c.Others {
		if o == other {
			return false
		}
	}
	c.Others = append(c.Others, other)
	sort.Strings(c.Others)
	return true
}

// leave records that disk entry diskRel no longer holds name. If it was the
// entry the name was bound for, the first remaining one is returned: the
// name is bound for it next. The record changed when changed is true.
func (t *nameTable) leave(name, diskRel string) (next string, changed bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	c, ok := t.collisions[name]
	if !ok {
		return "", false
	}
	if c.Bound == diskRel {
		if len(c.Others) == 0 {
			delete(t.collisions, name)
			return "", true
		}
		next, c.Bound, c.Others = c.Others[0], c.Others[0], c.Others[1:]
	} else {
		kept := c.Others[:0]
		for _, o := range c.Others {
			if o != diskRel {
				kept = append(kept, o)
			}
		}
		if len(kept) == len(c.Others) {
			return "", false
		}
		c.Others = kept
	}
	if len(c.Others) == 0 {
		delete(t.collisions, name)
	}
	return next, true
}

// refuseNotUTF8 records a disk name that is not bound. It reports whether
// the record changed.
func (t *nameTable) refuseNotUTF8(diskRel string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.notUTF8[diskRel] {
		return false
	}
	t.notUTF8[diskRel] = true
	return true
}

// forgetNotUTF8 drops a name no longer on the disk. It reports whether the
// record changed.
func (t *nameTable) forgetNotUTF8(diskRel string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.notUTF8[diskRel] {
		return false
	}
	delete(t.notUTF8, diskRel)
	return true
}

// snapshot is the table as the disk-state record persists it, sorted.
func (t *nameTable) snapshot() ([]nameCollision, []string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	cs := make([]nameCollision, 0, len(t.collisions))
	for _, c := range t.collisions {
		cs = append(cs, nameCollision{Name: c.Name, Bound: c.Bound, Others: append([]string(nil), c.Others...)})
	}
	sort.Slice(cs, func(i, j int) bool { return cs[i].Name < cs[j].Name })
	bad := make([]string, 0, len(t.notUTF8))
	for p := range t.notUTF8 {
		bad = append(bad, p)
	}
	sort.Strings(bad)
	return cs, bad
}

// restore loads the persisted table once, before the first use.
func (t *nameTable) restore(cs []nameCollision, bad []string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.loaded {
		return
	}
	t.loaded = true
	for i := range cs {
		c := cs[i]
		t.collisions[c.Name] = &c
	}
	for _, p := range bad {
		t.notUTF8[p] = true
	}
}

// names is the root's name table, made on first use.
func (r *RootMapping) names() *nameTable {
	r.namesOnce.Do(func() { r.nameTab = newNameTable() })
	return r.nameTab
}

// diskRel resolves a tree-relative name (slash-separated) to the
// disk-relative path (OS form) that holds it, component by component.
// errNameCollision: a component the disk cannot hold apart from an entry
// under another name (a case-insensitive disk), which a write there would
// overwrite. A name not on the disk resolves to itself.
func (r *RootMapping) diskRel(rel string) (string, error) {
	if rel == "" {
		return "", nil
	}
	parts := strings.Split(rel, "/")
	cur := ""
	for i, c := range parts {
		if c == "" {
			// A trailing slash (a directory named as one) keeps its form.
			cur += string(filepath.Separator)
			continue
		}
		if bound, ok := r.names().boundFor(strings.Join(parts[:i+1], "/")); ok {
			cur = bound
			continue
		}
		next, err := r.resolveComponent(cur, c)
		if err != nil {
			return "", err
		}
		cur = next
	}
	return cur, nil
}

// resolveComponent is diskRel for one component c of a bound name, beneath
// the disk-relative directory dir.
func (r *RootMapping) resolveComponent(dir, c string) (string, error) {
	exact := filepath.Join(dir, c)
	_, err := os.Lstat(filepath.Join(r.FSRoot, exact))
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			// What cannot be read is left to the caller, which reports it.
			return exact, nil
		}
		// Not under its own bytes: the entry the disk holds in another form,
		// or a new one.
		if alt, ok := r.entryNamed(dir, c); ok {
			return filepath.Join(dir, alt), nil
		}
		return exact, nil
	}
	if !r.foldsNames(dir) {
		return exact, nil
	}
	// A disk that folds names answers Lstat for an entry whose name differs:
	// the entry is c's only if its name is c in some normal form.
	if alt, ok := r.entryNamed(dir, c); ok {
		return filepath.Join(dir, alt), nil
	}
	return "", errNameCollision
}

// entryNamed is the name of the entry in disk-relative directory dir whose
// NFC form is the bound component c, preferring c's own bytes.
func (r *RootMapping) entryNamed(dir, c string) (string, bool) {
	entries, err := os.ReadDir(filepath.Join(r.FSRoot, dir))
	if err != nil {
		return "", false
	}
	found := ""
	for _, e := range entries {
		n := e.Name()
		if n == c {
			return n, true
		}
		if found == "" && utf8.ValidString(n) && norm.NFC.String(n) == c {
			found = n
		}
	}
	return found, found != ""
}

// foldsNames is whether the disk under dir can answer for a name under
// another name's entry (case-insensitive). Probed once per device; a probe
// that cannot run answers yes, so the caller checks the directory itself.
func (r *RootMapping) foldsNames(dir string) bool {
	return defaultFoldProbe.folds(filepath.Join(r.FSRoot, dir))
}

// resolveRefusal answers an operation's resolve error: §8.5a's two, else
// §8.3's containment refusal.
func resolveRefusal(err error) (*handler.Response, error) {
	switch {
	case errors.Is(err, errNameNotNFC):
		return handler.NewErrorResponse(400, "malformed_resource", err.Error()+" (§8.5a: names are bound NFC)")
	case errors.Is(err, errNameCollision):
		return handler.NewErrorResponse(409, "conflict", err.Error()+" (§8.5a: the disk cannot hold this name apart from another entry)")
	}
	return handler.NewErrorResponse(403, "path_traversal_rejected", err.Error())
}

// quoteName is a disk name for a log line: bytes that are not UTF-8 escaped.
func quoteName(p string) string { return strconv.Quote(p) }

func (t *nameTable) altFor(name string) (string, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	a, ok := t.alt[name]
	return a, ok
}

func (t *nameTable) setAlt(name, diskRel string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if filepath.FromSlash(name) == diskRel {
		delete(t.alt, name)
		return
	}
	t.alt[name] = diskRel
}

func (t *nameTable) dropAlt(name, diskRel string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.alt[name] == diskRel {
		delete(t.alt, name)
	}
}

// admitName is the name the watcher binds disk-relative entry rel under
// (§8.5a), and false when it binds none: a name that is not UTF-8, or one
// bound for another entry the disk holds (a collision). Each is recorded in
// the disk-state record and reported once.
func (w *watcher) admitName(rel string) (string, bool) {
	t := w.root.names()
	name, err := boundRel(rel)
	if err != nil {
		if t.refuseNotUTF8(rel) {
			w.logf("host-filesystem: %s: not bound, the name is not UTF-8 (§8.5a)", quoteName(rel))
			w.saveNames()
		}
		return "", false
	}
	// An entry inside a directory whose name is bound for another directory
	// is part of that collision: kept, and not bound.
	parts := strings.Split(name, "/")
	relParts := strings.Split(filepath.ToSlash(rel), "/")
	for i := 1; i < len(parts); i++ {
		if bound, ok := t.boundFor(strings.Join(parts[:i], "/")); ok && filepath.ToSlash(bound) != strings.Join(relParts[:i], "/") {
			return "", false
		}
	}
	for {
		bound, ok := t.boundFor(name)
		if !ok {
			break
		}
		if bound == rel {
			return name, true
		}
		if w.diskHoldsOther(bound, rel) {
			if t.collide(name, bound, rel) {
				w.logf("host-filesystem: name collision at %s: %s is kept on the disk and not bound; the name is bound for %s (§8.5a)",
					quoteName(name), quoteName(rel), quoteName(bound))
				w.saveNames()
			}
			return "", false
		}
		// The entry the name was bound for is gone: the next one takes it.
		next, _ := t.leave(name, bound)
		w.saveNames()
		if next == "" || next == rel {
			break
		}
	}
	exact := filepath.FromSlash(name)
	if rel == exact {
		// The disk holds the name's own bytes. Another form bound first?
		if alt, ok := t.altFor(name); ok && w.diskHoldsOther(alt, rel) {
			if t.collide(name, alt, rel) {
				w.logf("host-filesystem: name collision at %s: %s is kept on the disk and not bound; the name is bound for %s (§8.5a)",
					quoteName(name), quoteName(rel), quoteName(alt))
				w.saveNames()
			}
			return "", false
		}
		return name, true
	}
	// The disk holds the name under other bytes. Does it hold its own too?
	if alt, ok := t.altFor(name); !(ok && alt == rel) && w.diskHoldsOther(exact, rel) {
		if _, bound := w.li.Get(w.root.Prefix + name); bound {
			// Bound already, and not from rel: from the name's own bytes.
			if t.collide(name, exact, rel) {
				w.logf("host-filesystem: name collision at %s: %s is kept on the disk and not bound; the name is bound for %s (§8.5a)",
					quoteName(name), quoteName(rel), quoteName(exact))
				w.saveNames()
			}
			return "", false
		}
	}
	t.setAlt(name, rel)
	return name, true
}

// releaseName is a deletion's half of admitName: whether the watcher unbinds
// name now that disk entry rel is gone. Not when rel was not the entry the
// name is bound for; and not when another entry holding the name remains,
// which is queued to be bound in its place.
func (w *watcher) releaseName(rel string) (string, bool) {
	t := w.root.names()
	name, err := boundRel(rel)
	if err != nil {
		if t.forgetNotUTF8(rel) {
			w.saveNames()
		}
		return "", false
	}
	if bound, ok := t.boundFor(name); ok {
		next, changed := t.leave(name, rel)
		if changed {
			w.saveNames()
		}
		if bound != rel {
			return "", false
		}
		if next != "" {
			w.requeue(next)
			return "", false
		}
		return name, true
	}
	t.dropAlt(name, rel)
	return name, true
}

// diskHoldsOther reports whether the disk holds an entry at disk-relative
// path other that is not the entry at rel (a disk that folds or normalizes
// names answers both paths with one entry).
func (w *watcher) diskHoldsOther(other, rel string) bool {
	oi, err := os.Lstat(filepath.Join(w.root.FSRoot, other))
	if err != nil {
		return false
	}
	ri, err := os.Lstat(filepath.Join(w.root.FSRoot, rel))
	if err != nil {
		return true
	}
	return !os.SameFile(oi, ri)
}

// saveNames persists the root's §8.5a record; a failure is reported.
func (w *watcher) saveNames() {
	if w.cs == nil || w.li == nil {
		return
	}
	// One read-modify-write of the record at a time: the reverse write
	// records its pending writes in the same entity (pending.go).
	if w.owner != nil {
		w.owner.diskStateMu.Lock()
		defer w.owner.diskStateMu.Unlock()
	}
	if err := saveNames(w.cs, w.li, w.root); err != nil {
		w.logf("host-filesystem: recording names for root %s: %v", w.root.Name, err)
	}
}

// listedName is the name list answers for the entry diskName in the
// directory at tree-relative dirRel (disk path fsDir), and false when list
// answers none: §8.5a binds no name that is not UTF-8, and lists a
// collision's name for the entry it is bound for only.
func (r *RootMapping) listedName(dirRel, fsDir, diskName string) (string, bool) {
	if !utf8.ValidString(diskName) {
		return "", false
	}
	name := norm.NFC.String(diskName)
	full := strings.TrimSuffix(dirRel, "/")
	if full != "" {
		full += "/"
	}
	if bound, ok := r.names().boundFor(full + name); ok {
		rel, err := filepath.Rel(r.FSRoot, filepath.Join(fsDir, diskName))
		if err != nil || rel != bound {
			return "", false
		}
	}
	return name, true
}
