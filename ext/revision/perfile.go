package revision

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"slices"
	"sort"
	"strings"
	"sync"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/tree"
	"go.entitychurch.org/entity-core-go/core/types"

	"github.com/fxamacker/cbor/v2"
)

// The per-file merge: EXTENSION-REVISION 4.0, the only merge since the fold
// (arch -19-h A-19h-1). Built as a spike first (arch PROPOSAL-EACH-FILE-IS-DECIDED-BY-ITS-
// OWN-WRITES-A-SYNC-MERGE-DECIDES-NOTHING-AND-A-CONFLICT-TRAVELS-IN-THE-VERSION
// DRAFT 2; arch -16-f A-16f-1). A path's state is a function of its frontier:
// the writes to it that no later write to it descends from (§2). Going in
// decides nothing (§3): two peers holding the same writes mint one version.
// An open conflict is recorded inside the version, at .conflicts/{p} (§4).
//
// Brought to DRAFT 4 (arch -16-l, A-16l-2): §10.5 absence is no opinion;
// §10.6 and §11.5 the root binds the marker where the frontier decides a
// delete, and nothing where no write ever was, read from the frontier, never
// from what the cover's members bind; §10.7 and §11.2 a record is computed,
// and under .conflicts/ only the absence of a record the base state binds is
// a write; §11.3 a display that ended is unbound. Readings ruled from go's
// own build: G-16g-3 (a check short of history leaves the version
// unchecked), G-16g-4 (a derived version's parents are its cover).

// conflictsDir is where a prefix's conflict records sit (4.0 §2.2).
const conflictsDir = ".conflicts/"

// FrontierMember is one write in an open conflict's frontier: its version,
// and its entity (absent for a delete).
type FrontierMember struct {
	Version hash.Hash `cbor:"version"`
	Entity  hash.Hash `cbor:"entity,omitzero"`
}

// FrontierConflict is the conflict record as DRAFT 2 §4 shapes it: a
// system/revision/conflict bound at .conflicts/{p} inside the prefix,
// naming each frontier write sorted by version, and the entity shown at p.
type FrontierConflict struct {
	Path     string           `cbor:"path"`
	Frontier []FrontierMember `cbor:"frontier"`
	Shown    hash.Hash        `cbor:"shown,omitzero"`
}

func (d FrontierConflict) ToEntity() (entity.Entity, error) {
	raw, err := ecf.Encode(d)
	if err != nil {
		return entity.Entity{}, err
	}
	return entity.NewEntity(types.TypeRevisionConflict, cbor.RawMessage(raw))
}

// FrontierConflictFromEntity reads a record; false for anything that is not
// one (another type, the peer-local shape, no frontier).
func FrontierConflictFromEntity(e entity.Entity) (FrontierConflict, bool) {
	if e.Type != types.TypeRevisionConflict {
		return FrontierConflict{}, false
	}
	var d FrontierConflict
	if ecf.Decode(e.Data, &d) != nil || len(d.Frontier) == 0 {
		return FrontierConflict{}, false
	}
	return d, true
}

// Names reports whether the record names ent as a frontier write's entity.
func (d FrontierConflict) Names(ent hash.Hash) bool {
	for _, m := range d.Frontier {
		if m.Entity == ent {
			return true
		}
	}
	return false
}

// pfCache is what a peer keeps across operations, all of it keyed by content
// hash and so never stale: each multi-parent writing version's base-state
// root, which versions' histories hold only checked derived versions, each
// writing version's write set (§7 item 4: "may cache each version's writes by
// its hash"), and each version's generation. A test may build one with only
// base and checked; the rest is made on first use.
type pfCache struct {
	mu      sync.Mutex
	base    map[hash.Hash]hash.Hash
	checked map[hash.Hash]bool
	writes  map[hash.Hash]map[string]bool
	gens    map[hash.Hash]int
}

var pfCaches sync.Map // *Handler → *pfCache

func (h *Handler) pfc() *pfCache {
	c, _ := pfCaches.LoadOrStore(h, &pfCache{base: map[hash.Hash]hash.Hash{}, checked: map[hash.Hash]bool{},
		writes: map[hash.Hash]map[string]bool{}, gens: map[hash.Hash]int{}})
	return c.(*pfCache)
}

type pfKey struct {
	v hash.Hash
	p string
}

type pfUnit struct {
	path    string
	members []string
}

// pfWalk is one operation's walk over the history. Errors stop it: the
// first is kept in err, and every result after it is empty.
type pfWalk struct {
	cs    store.ContentStore
	cache *pfCache
	ents  map[hash.Hash]types.RevisionEntryData
	gens  map[hash.Hash]int
	cut   map[hash.Hash]bool // a generation computed across a parent not held (genOf)
	bnd   map[hash.Hash]bool // v is held and a parent of v is not: a boundary (boundary)
	used  map[hash.Hash]bool // the boundaries a frontier walk stood on (atBoundary)
	desc  map[[2]hash.Hash]bool
	fr    map[pfKey][]hash.Hash
	below map[pfKey]map[hash.Hash]bool
	units map[pfKey]*pfUnit
	ws    map[hash.Hash]map[string]bool
	named map[hash.Hash]hash.Hash // an entity read at a path → the trie node that names it (§14.2)
	err   error
	reads int // trie reads at a path, for the cost measurement (A-16l-1)
	marks *checkMarks
}

// checkMarks keeps §9.2's "checked" in the location index, so a check a
// version passed survives a restart. Without it the first going-in after a
// start re-checked the whole history (~24,000 reads on 3,000 versions). The
// check is a function of the version's hash (everything it reads is named
// under it), so a version that passed always passes: a mark is never stale.
// It means what the process cache means, no more: a version marked checked
// stops checkHistory's walk, as a cached one does. A mark lives under the
// prefix's own revision paths, where a writer could already move head; a lost
// or failed write costs only a re-check. readOnly marks are read, never
// written (a dry run writes nothing).
type checkMarks struct {
	li       store.LocationIndex
	ph       string
	readOnly bool
}

func checkedPath(ph string, v hash.Hash) string {
	return "system/revision/" + ph + "/checked/" + hex.EncodeToString(v.Bytes())
}

func (m *checkMarks) has(v hash.Hash) bool {
	if m == nil || mutCheckedNoDurable {
		return false
	}
	h, ok := m.li.Get(checkedPath(m.ph, v))
	return ok && h == v
}

func (m *checkMarks) put(vs ...hash.Hash) {
	if m == nil || m.readOnly {
		return
	}
	for _, v := range vs {
		_ = m.li.Set(checkedPath(m.ph, v), v)
	}
}

func newPfWalk(cs store.ContentStore, cache *pfCache) *pfWalk {
	return &pfWalk{cs: cs, cache: cache,
		ents: map[hash.Hash]types.RevisionEntryData{}, gens: map[hash.Hash]int{}, cut: map[hash.Hash]bool{},
		bnd: map[hash.Hash]bool{}, used: map[hash.Hash]bool{},
		desc: map[[2]hash.Hash]bool{}, fr: map[pfKey][]hash.Hash{},
		below: map[pfKey]map[hash.Hash]bool{}, units: map[pfKey]*pfUnit{},
		ws: map[hash.Hash]map[string]bool{}, named: map[hash.Hash]hash.Hash{}}
}

func (w *pfWalk) fail(err error) {
	if w.err == nil {
		w.err = err
	}
}

func (w *pfWalk) entry(v hash.Hash) (types.RevisionEntryData, bool) {
	if e, ok := w.ents[v]; ok {
		return e, true
	}
	e, ok := loadVersionFromStore(w.cs, v)
	if !ok {
		w.fail(&shallowHistoryError{version: v})
		return types.RevisionEntryData{}, false
	}
	w.ents[v] = e
	return e, true
}

// gen is v's generation: 0 with no parent, else one more than its highest
// parent's. Only an ancestor's is lower, so it bounds the descent walk.
func (w *pfWalk) gen(v hash.Hash) int {
	g, _ := w.genOf(v)
	return g
}

// genOf is gen, and whether every ancestor was held. A parent not held counts
// as no parent, and reading it does not fail the walk: a generation is the
// descent walk's bound, never an answer, and the deciding members are found
// by reachability, which reads nothing below the frontier (4.0 §3.5;
// REV-SHALLOW-RELATION-3, where every head descends from one held X whose
// parent is not held). Along held parents a strict descendant still has the
// higher generation, which is all the bound needs. A generation that met a
// parent not held is kept for this walk only, never in the cache: a deepen
// raises it. A descent the walk must answer across the boundary still
// fails at entry, as before.
func (w *pfWalk) genOf(v hash.Hash) (int, bool) {
	if g, ok := w.gens[v]; ok {
		return g, !w.cut[v]
	}
	if w.cache != nil {
		w.cache.mu.Lock()
		g, ok := w.cache.gens[v]
		w.cache.mu.Unlock()
		if ok {
			w.gens[v] = g
			return g, true
		}
	}
	e, ok := w.ents[v]
	if !ok {
		if e, ok = loadVersionFromStore(w.cs, v); !ok {
			return -1, false
		}
		w.ents[v] = e
	}
	g, whole := 0, true
	for _, p := range e.Parents {
		pg, pw := w.genOf(p)
		whole = whole && pw
		if pg+1 > g {
			g = pg + 1
		}
	}
	w.gens[v] = g
	if !whole {
		w.cut[v] = true
	} else if w.cache != nil && w.err == nil {
		w.cache.mu.Lock()
		if w.cache.gens == nil {
			w.cache.gens = map[hash.Hash]int{}
		}
		w.cache.gens[v] = g
		w.cache.mu.Unlock()
	}
	return g, whole
}

// descends reports whether b strictly descends from a (§3.2's walk).
//
// A generation prunes only where it is whole (genOf): one cut at a parent
// not held can be lower than the true one, and the store can gain that
// parent within the walk (a pull's pages), so pruning on it answered "does
// not descend" for a descent through it, and the frontier it fed gave a
// derived root no peer holding the history computes (409 derived_mismatch
// at a first sync, REV-SHALLOW-COMMON-1 control 1, 2026-12-19).
//
// A parent not held stops the walk only where a cannot lie beyond it: at a
// version v that a descends from, a is no ancestor of v (a DAG), so v's
// parents are not walked for it. That is how two heads over one held X
// whose parent is not held are found diverged (REV-SHALLOW-RELATION-3).
// Anywhere else the walk fails at the parent, as a shallow history does.
func (w *pfWalk) descends(b, a hash.Hash) bool {
	if a == b {
		return false
	}
	k := [2]hash.Hash{b, a}
	if d, ok := w.desc[k]; ok {
		return d
	}
	w.desc[k] = false // provisional: a walk that asks this again within itself is answered
	ga := w.gen(a)
	below := func(v hash.Hash) bool {
		g, whole := w.genOf(v)
		return whole && g <= ga
	}
	found := false
	if !below(b) {
		seen := map[hash.Hash]bool{}
		stack := []hash.Hash{b}
		for len(stack) > 0 && !found && w.err == nil {
			v := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			e, ok := w.entry(v)
			if !ok {
				break
			}
			for _, p := range e.Parents {
				if p == a {
					found = true
					break
				}
				if seen[p] || below(p) {
					continue
				}
				seen[p] = true
				if _, held := w.ents[p]; !held && !w.cs.Has(p) {
					if w.descends(a, v) {
						continue // a is v's descendant, so never its ancestor
					}
					w.used[v] = true
					w.fail(&shallowHistoryError{version: v}) // the boundary: the held version (§3.5); syncMerge names one

					break
				}
				stack = append(stack, p)
			}
		}
	}
	w.desc[k] = found
	return found
}

// maximal is the members of set no other member descends from, sorted.
func (w *pfWalk) maximal(set []hash.Hash) []hash.Hash {
	uniq := map[hash.Hash]bool{}
	for _, v := range set {
		uniq[v] = true
	}
	var out []hash.Hash
	for v := range uniq {
		top := true
		for o := range uniq {
			if o != v && w.descends(o, v) {
				top = false
				break
			}
		}
		if top {
			out = append(out, v)
		}
	}
	sort.Slice(out, func(i, j int) bool { return hashLess(out[i], out[j]) })
	return out
}

// at is root's binding at path, zero where it binds nothing or the deletion
// marker: both are unbound.
func (w *pfWalk) at(root hash.Hash, path string) hash.Hash {
	if root.IsZero() {
		return hash.Hash{}
	}
	w.reads++
	h, found, err := w.lookup(root, path)
	if err != nil {
		w.fail(err)
		return hash.Hash{}
	}
	if !found || types.IsDeletionMarker(h) {
		return hash.Hash{}
	}
	return h
}

// raw is root's binding at path as bound, the deletion marker included;
// found is false where it binds nothing.
func (w *pfWalk) raw(root hash.Hash, path string) (hash.Hash, bool) {
	if root.IsZero() {
		return hash.Hash{}, false
	}
	w.reads++
	h, found, err := w.lookup(root, path)
	if err != nil {
		w.fail(err)
		return hash.Hash{}, false
	}
	return h, found
}

// lookup is root's binding at path, and it remembers the trie node that
// names it: that node is the declared_by of a read of it that cannot be made.
func (w *pfWalk) lookup(root hash.Hash, path string) (hash.Hash, bool, error) {
	h, holder, found, err := tree.TrieLookup(w.cs, root, path)
	if found {
		w.named[h] = holder
	}
	return h, found, err
}

// get is the entity h, which the walk read at a path. One not held fails the
// walk: a read that could not be made is never an absence (a record not held
// read as no record, cached in a write set, minted versions every other peer
// refused: go -16-l, S5/5 3/10). declared_by is the trie node that names h
// (per-file §14.2, EXTENSION-TREE §3.8 R3), never the root above it.
func (w *pfWalk) get(h hash.Hash) (entity.Entity, bool) {
	ent, ok := w.cs.Get(h)
	if !ok && !mutPfMissAbsent {
		w.fail(&tree.IncompleteWalkError{Missing: h, DeclaredBy: w.named[h]})
	}
	return ent, ok
}

// ruleIn is the rule record a version's root carries (§2.3a): the entity at
// .merge-rule when it is one, and none where a record at
// .conflicts/.merge-rule holds it open, since a conflict there leaves no
// rule record and the default rule decides until it is resolved.
func (w *pfWalk) ruleIn(root hash.Hash) *ruleRecord {
	if !mutRuleRedecided && w.record(root, mergeRulePath) != nil {
		return nil
	}
	rh := w.at(root, mergeRulePath)
	if rh.IsZero() {
		return nil
	}
	if ent, ok := w.get(rh); ok && ent.Type == types.TypeRevisionMergeRule {
		return parseRuleRecord(ent.Data)
	}
	return nil
}

// record is the conflict record root binds for p, or nil.
func (w *pfWalk) record(root hash.Hash, p string) *FrontierConflict {
	h := w.at(root, conflictsDir+p)
	if h.IsZero() {
		return nil
	}
	ent, ok := w.get(h)
	if !ok {
		return nil
	}
	rec, ok := FrontierConflictFromEntity(ent)
	if !ok {
		return nil
	}
	return &rec
}

// keptCopyOwner is the path a kept copy's name was made from (keepBothName
// read backwards), when q has that shape.
func keptCopyOwner(q string) (string, bool) {
	dir, seg := "", q
	if i := strings.LastIndex(q, "/"); i >= 0 {
		dir, seg = q[:i+1], q[i+1:]
	}
	const mark = ".keep-both-"
	i := strings.Index(seg, mark)
	if i <= 0 || len(seg) < i+len(mark)+8 {
		return "", false
	}
	return dir + seg[:i] + seg[i+len(mark)+8:], true
}

// isUnitCopy reports whether q is a kept copy of a conflict unit root holds:
// copy-shaped AND binding the frontier entity its name was made from. The
// shape alone is not enough (§18.1: an edited copy is an ordinary file).
func (w *pfWalk) isUnitCopy(root hash.Hash, q string) bool {
	if _, ok := keptCopyOwner(q); !ok {
		return false
	}
	if mutPfPickCopyShape {
		return true
	}
	u := w.unitOf(root, q)
	return u != nil && u.path != q && u.path != strings.TrimPrefix(q, conflictsDir)
}

// unitOf is the conflict unit root holds that q is a member of (§4): p, its
// record, and each kept copy root binds for it. Nil where q is in none.
func (w *pfWalk) unitOf(root hash.Hash, q string) *pfUnit {
	k := pfKey{root, q}
	if u, ok := w.units[k]; ok {
		return u
	}
	var u *pfUnit
	owners := []string{q}
	if strings.HasPrefix(q, conflictsDir) {
		owners = []string{strings.TrimPrefix(q, conflictsDir)}
	} else if o, ok := keptCopyOwner(q); ok {
		owners = append(owners, o)
	}
	for _, p := range owners {
		rec := w.record(root, p)
		if rec == nil {
			continue
		}
		members := []string{p, conflictsDir + p}
		for _, m := range rec.Frontier {
			if m.Entity.IsZero() || m.Entity == rec.Shown {
				continue
			}
			if c := keepBothName(p, m.Entity); w.at(root, c) == m.Entity {
				members = append(members, c)
			}
		}
		for _, m := range members {
			if m == q {
				u = &pfUnit{path: p, members: members}
			}
		}
		if u != nil {
			break
		}
	}
	w.units[k] = u
	return u
}

// writingUnder is the writing versions under v that no other one there
// descends from: v itself, unless it is derived (§9.2).
func (w *pfWalk) writingUnder(v hash.Hash) []hash.Hash {
	e, ok := w.entry(v)
	if !ok {
		return nil
	}
	if !e.Derived {
		return []hash.Hash{v}
	}
	var all []hash.Hash
	for _, p := range e.Parents {
		all = append(all, w.writingUnder(p)...)
	}
	return w.maximal(all)
}

// baseRoot is v's base state (§2.1): nothing, its one parent's tree, or the
// sync merge of its parents. A derived version's base state is its own root:
// it is checked to be that before anything reads it.
func (w *pfWalk) baseRoot(v hash.Hash) hash.Hash {
	e, ok := w.entry(v)
	switch {
	case !ok || len(e.Parents) == 0:
		return hash.Hash{}
	case e.Derived:
		return e.Root
	case len(e.Parents) == 1:
		pe, _ := w.entry(e.Parents[0])
		return pe.Root
	}
	if w.cache != nil {
		w.cache.mu.Lock()
		r, ok := w.cache.base[v]
		w.cache.mu.Unlock()
		if ok {
			return r
		}
	}
	m := w.syncMerge(e.Parents)
	if w.err != nil {
		return hash.Hash{}
	}
	if w.cache != nil {
		w.cache.mu.Lock()
		w.cache.base[v] = m.root
		w.cache.mu.Unlock()
	}
	return m.root
}

// writes reports whether v writes q (§2.1): v writes q itself, or — q being a
// member of a conflict unit in the base state — any member.
func (w *pfWalk) writes(v hash.Hash, q string) bool {
	return w.writeSet(v)[q]
}

// writeSet is every path v writes (§2.1), from one diff of its root against
// its base state, kept by v's hash (§7 item 4). A path is written when
// writesAt says so; a written member of a conflict unit the base state holds
// writes the unit's path and every member; a written record writes its path.
func (w *pfWalk) writeSet(v hash.Hash) map[string]bool {
	if s, ok := w.ws[v]; ok {
		return s
	}
	if w.cache != nil {
		w.cache.mu.Lock()
		s, ok := w.cache.writes[v]
		w.cache.mu.Unlock()
		if ok {
			w.ws[v] = s
			return s
		}
	}
	out := map[string]bool{}
	e, ok := w.entry(v)
	if !ok || e.Derived {
		if ok {
			w.ws[v] = out
		}
		return out
	}
	base := w.baseRoot(v)
	if w.err != nil {
		return out
	}
	var touched []string
	if base.IsZero() {
		all, err := tree.CollectAllBindings(w.cs, e.Root, "")
		if err != nil {
			w.fail(err)
			return out
		}
		for k := range all {
			touched = append(touched, k)
		}
	} else if base != e.Root {
		added, removed, changed, err := tree.TrieChanges(w.cs, base, e.Root)
		if err != nil {
			w.fail(err)
			return out
		}
		for _, m := range []map[string]hash.Hash{added, removed} {
			for k := range m {
				touched = append(touched, k)
			}
		}
		for k := range changed {
			touched = append(touched, k)
		}
	}
	for _, k := range touched {
		if !w.writesAt(e.Root, base, k) {
			continue
		}
		out[k] = true
		if strings.HasPrefix(k, conflictsDir) {
			out[strings.TrimPrefix(k, conflictsDir)] = true
		}
		if u := w.unitOf(base, k); u != nil {
			out[u.path] = true
			for _, m := range u.members {
				out[m] = true
			}
		}
	}
	if w.err != nil {
		return out
	}
	w.ws[v] = out
	if w.cache != nil {
		w.cache.mu.Lock()
		if w.cache.writes == nil {
			w.cache.writes = map[hash.Hash]map[string]bool{}
		}
		w.cache.writes[v] = out
		w.cache.mu.Unlock()
	}
	return out
}

// writesAt reports whether a writing version's root writes q against its
// base state. A binding that differs is a write, and a delete is a binding of
// the marker (§10.5): a root that omits q has no opinion there. Under
// .conflicts/ nothing present is a write (§11.2): only the absence of a
// record the base state binds is, a person's accept of what is shown, and in
// a version that absence is the marker, as every delete is (§10.5). A root
// that omits the record has no opinion, and binds the base state's record by
// §12.3, or is refused (checkRecords). go's reading of REV-WRITER-RECORDS's
// "binding none where it wrote no unit" (go -16-l).
func (w *pfWalk) writesAt(root, base hash.Hash, q string) bool {
	if strings.HasPrefix(q, conflictsDir) {
		if mutPfRecordWrite {
			return w.at(root, q) != w.at(base, q)
		}
		if mutPfAcceptNoWrite {
			return false
		}
		if w.at(base, q).IsZero() {
			return false
		}
		h, found := w.raw(root, q)
		return found && types.IsDeletionMarker(h)
	}
	h, found := w.raw(root, q)
	if !found && !mutPfAbsence {
		return false
	}
	if types.IsDeletionMarker(h) {
		h = hash.Hash{}
	}
	return h != w.at(base, q)
}

// frontier is q's frontier under v (§2.2).
func (w *pfWalk) frontier(q string, v hash.Hash) []hash.Hash {
	k := pfKey{v, q}
	if f, ok := w.fr[k]; ok {
		return f
	}
	var out []hash.Hash
	if w.boundary(v) {
		out = w.atBoundary(q, v)
	} else if w.writes(v, q) {
		out = []hash.Hash{v}
	} else if e, ok := w.entry(v); ok {
		var all []hash.Hash
		for _, p := range e.Parents {
			all = append(all, w.frontier(q, p)...)
		}
		out = w.maximal(all)
	}
	w.fr[k] = out
	return out
}

// boundary reports whether v is held and a parent of v is not: the edge of
// a shallow history (§3.5, §4.4.8).
func (w *pfWalk) boundary(v hash.Hash) bool {
	if b, ok := w.bnd[v]; ok {
		return b
	}
	e, ok := w.ents[v]
	if !ok {
		if e, ok = loadVersionFromStore(w.cs, v); !ok {
			return false // not held at all: the walk that reads it fails there
		}
		w.ents[v] = e
	}
	b := false
	for _, p := range e.Parents {
		if _, held := w.ents[p]; !held && !w.cs.Has(p) {
			b = true
			break
		}
	}
	w.bnd[v] = b
	return b
}

// atBoundary is frontier(q, v) for a boundary v: v writes what it binds, as
// a version with no parent does. Its write set cannot be read (its base
// state is below the boundary), but the state it carries can, and §3.5 finds
// the deciding members by reachability, reading nothing below the frontier
// (REV-SHALLOW-RELATION-3: every head over one held X whose parent is not
// held completes). Taking v for the write below it changes the identity of
// a frontier member, never its entity, so it is sound only where that
// identity cannot reach a record or a supersession test: v is a writing
// version with no record at q (else its state at q is a frontier below the
// boundary), and every version the walk reads descends from v (checked once
// the merge is computed, boundaryCheck). Elsewhere: 409 shallow_history
// naming v.
func (w *pfWalk) atBoundary(q string, v hash.Hash) []hash.Hash {
	w.used[v] = true
	e, _ := w.entry(v)
	if e.Derived || w.record(e.Root, q) != nil {
		w.fail(&shallowHistoryError{version: v})
		return nil
	}
	if _, bound := w.raw(e.Root, q); bound {
		return []hash.Hash{v}
	}
	return nil
}

// boundaryCheck is atBoundary's condition, once the walk is done: every
// version it read descends from each boundary it stood on. It names the
// boundary a 409 reports, one some member of the cover does not descend
// from first (the control of REV-SHALLOW-RELATION-3: a boundary only one
// walk reaches).
func (w *pfWalk) boundaryCheck(cover []hash.Hash) {
	if w.err != nil || len(w.used) == 0 {
		return
	}
	var bad []hash.Hash
	for v := range w.used {
		for u := range w.ents {
			if u != v && !w.descends(u, v) {
				bad = append(bad, v)
				break
			}
		}
	}
	if len(bad) == 0 {
		return
	}
	w.fail(&shallowHistoryError{version: w.preferBoundary(bad, cover)})
}

// preferBoundary is the boundary a 409 names among several: one some head
// does not descend from first (a boundary every head reaches hides neither
// head, Am. 6 §16.2), then the smallest hash, so the name does not depend
// on which walk met a boundary first.
//
// It asks on a walk of its own: this one may have failed, and a failed walk
// answers every descent false. A descent the fresh walk cannot answer
// counts as not under.
func (w *pfWalk) preferBoundary(cands, heads []hash.Hash) hash.Hash {
	under := func(v hash.Hash) bool {
		for _, c := range heads {
			fw := newPfWalk(w.cs, nil)
			if c != v && (!fw.descends(c, v) || fw.err != nil) {
				return false
			}
		}
		return true
	}
	isUnder := map[hash.Hash]bool{}
	for _, v := range cands {
		isUnder[v] = under(v)
	}
	sort.Slice(cands, func(i, j int) bool {
		if ui, uj := isUnder[cands[i]], isUnder[cands[j]]; ui != uj {
			return !ui
		}
		return hashLess(cands[i], cands[j])
	})
	return cands[0]
}

// nameBoundary, where a sync merge failed at a boundary it stood on, names
// the one preferBoundary picks among every boundary it stood on.
func (w *pfWalk) nameBoundary(heads []hash.Hash) {
	se, ok := w.err.(*shallowHistoryError)
	if !ok || !w.used[se.version] {
		return
	}
	var cands []hash.Hash
	for v := range w.used {
		cands = append(cands, v)
	}
	se.version = w.preferBoundary(cands, heads)
}

func (w *pfWalk) frontierOf(q string, heads []hash.Hash) []hash.Hash {
	var all []hash.Hash
	for _, h := range heads {
		all = append(all, w.frontier(q, h)...)
	}
	return w.maximal(all)
}

// belowWrites is every write to q strictly under the write x.
func (w *pfWalk) belowWrites(q string, x hash.Hash) map[hash.Hash]bool {
	k := pfKey{x, q}
	if b, ok := w.below[k]; ok {
		return b
	}
	out := map[hash.Hash]bool{}
	w.below[k] = out // a cycle cannot occur in a DAG; this only stops re-entry
	if w.boundary(x) {
		w.used[x] = true // nothing known below it (atBoundary)
		return out
	}
	e, ok := w.entry(x)
	if !ok {
		return out
	}
	var direct []hash.Hash
	for _, p := range e.Parents {
		direct = append(direct, w.frontier(q, p)...)
	}
	for _, d := range w.maximal(direct) {
		out[d] = true
		for y := range w.belowWrites(q, d) {
			out[y] = true
		}
	}
	return out
}

// directWrites is the writes to q immediately below the write x: the
// maximal writes to q under x's parents.
func (w *pfWalk) directWrites(q string, x hash.Hash) []hash.Hash {
	if w.boundary(x) {
		w.used[x] = true // nothing known below it (atBoundary)
		return nil
	}
	e, ok := w.entry(x)
	if !ok {
		return nil
	}
	var direct []hash.Hash
	for _, p := range e.Parents {
		direct = append(direct, w.frontier(q, p)...)
	}
	return w.maximal(direct)
}

// perPathBase is §9.3's B: the writes to q every member of F descends from
// that no other such write descends from. Found as git finds a merge base:
// paint down the writes to q from each member of F, highest generation
// first, and stop below the first writes every member reaches, so the walk
// ends at the base instead of the start of the path's history.
func (w *pfWalk) perPathBase(q string, F []hash.Hash) []hash.Hash {
	if len(F) == 0 {
		return nil
	}
	if len(F) > 62 {
		return w.perPathBaseSets(q, F)
	}
	const stale = uint64(1) << 63
	all := uint64(1)<<uint(len(F)) - 1
	flags := map[hash.Hash]uint64{}
	var queue []hash.Hash // kept sorted by generation, highest last
	push := func(x hash.Hash, f uint64) {
		old, seen := flags[x]
		if seen && old|f == old {
			return
		}
		flags[x] = old | f
		if !seen {
			g := w.gen(x)
			i := sort.Search(len(queue), func(i int) bool { return w.gen(queue[i]) >= g })
			queue = append(queue, hash.Hash{})
			copy(queue[i+1:], queue[i:])
			queue[i] = x
		}
	}
	for i, f := range F {
		for _, d := range w.directWrites(q, f) {
			push(d, uint64(1)<<uint(i))
		}
	}
	var found []hash.Hash
	for len(queue) > 0 && w.err == nil {
		live := false
		for _, x := range queue {
			if flags[x]&stale == 0 {
				live = true
				break
			}
		}
		if !live {
			break
		}
		x := queue[len(queue)-1]
		queue = queue[:len(queue)-1]
		f := flags[x]
		if f&all == all && f&stale == 0 {
			found = append(found, x)
			f |= stale
			flags[x] = f
		}
		for _, d := range w.directWrites(q, x) {
			push(d, f)
		}
	}
	return w.maximal(found)
}

// perPathBaseSets is perPathBase by whole sets, for a frontier too wide for
// the paint's flags.
func (w *pfWalk) perPathBaseSets(q string, F []hash.Hash) []hash.Hash {
	common := map[hash.Hash]bool{}
	for y := range w.belowWrites(q, F[0]) {
		common[y] = true
	}
	for _, f := range F[1:] {
		b := w.belowWrites(q, f)
		for y := range common {
			if !b[y] {
				delete(common, y)
			}
		}
	}
	var set []hash.Hash
	for y := range common {
		set = append(set, y)
	}
	return w.maximal(set)
}

// entAt is the entity the write v makes at q (zero: a delete). A writing
// version that writes q only through another member of q's unit, and omits
// q, holds what its base state binds there (DRAFT 8 §15.3): an omission is
// no opinion (§10.5), never a delete.
func (w *pfWalk) entAt(v hash.Hash, q string) hash.Hash {
	e, ok := w.entry(v)
	if !ok {
		return hash.Hash{}
	}
	if _, found := w.raw(e.Root, q); !found && !e.Derived && len(e.Parents) > 0 {
		return w.at(w.baseRoot(v), q)
	}
	return w.at(e.Root, q)
}

// pfState is the state at a path: what it binds (zero: unbound), and for an
// open conflict its record and the copies kept beside it.
type pfState struct {
	bind   hash.Hash
	del    bool // a delete decides: the root binds the marker (§10.6)
	record *FrontierConflict
	copies map[string]hash.Hash
}

// decide is the state at q from its frontier F (§2.2, §9.3), under the rule
// record bound in the state (nil: none, the default three-way).
func (w *pfWalk) decide(q string, F []hash.Hash, rule *ruleRecord) pfState {
	if len(F) == 0 {
		return pfState{}
	}
	distinct := map[hash.Hash]bool{}
	for _, f := range F {
		distinct[w.entAt(f, q)] = true
	}
	if len(distinct) == 1 {
		for h := range distinct {
			return pfState{bind: h, del: h.IsZero()} // one write, one entity, or every one a delete
		}
	}
	strategy, dr := strategyThreeWay, defaultDeletionStrategy
	var kb keepBothRule
	if rule != nil {
		strategy = rule.strategyFor(q).strategy
		dr = rule.deletionFor(q)
		kb = keepBothRule{fields: rule.keepBothFields, order: rule.keepBothOrder, beside: rule.keepBothOrderBeside}
	}
	var edits []hash.Hash // the writes in F that bind an entity
	for _, f := range F {
		if !w.entAt(f, q).IsZero() {
			edits = append(edits, f)
		}
	}
	if distinct[hash.Hash{}] {
		switch dr {
		case deletionStrategyDeletionWins:
			return pfState{del: true}
		case deletionStrategyDeterministic:
			low := types.CanonicalDeletionMarkerHash()
			for h := range distinct {
				if !h.IsZero() && contentLess(w.cs, h, low) {
					low = h
				}
			}
			if types.IsDeletionMarker(low) {
				return pfState{del: true}
			}
			return pfState{bind: low}
		case deletionStrategyThreeWayFallthrough:
			return w.open(q, F, edits, kb, false)
		default: // preserve-on-conflict: decide on the edits
			F = edits
			if ents := w.distinctEnts(q, F); len(ents) == 1 {
				return pfState{bind: ents[0]}
			}
		}
	}
	switch strategy {
	case strategyThreeWay:
		if plan, ok := w.fieldMergeN(q, F); ok && len(plan.conflicts) == 0 {
			if h, ok := plan.author(w.cs, false); ok {
				return pfState{bind: h}
			}
		}
		return w.open(q, F, edits, kb, false)
	case strategyKeepBoth:
		st := w.open(q, F, edits, kb, true)
		if plan, ok := w.fieldMergeN(q, F); ok {
			named := false
			for key := range plan.conflicts {
				if kb.fields == nil {
					named = true
				}
				for _, f := range kb.fields {
					if f == key {
						named = true
					}
				}
			}
			if !named {
				if h, ok := w.authorFrom(plan, st.bind); ok {
					return pfState{bind: h}
				}
			}
		}
		return st
	default: // manual; lww, source-wins and target-wins have nothing to decide by here
		return w.open(q, F, edits, kb, false)
	}
}

func (w *pfWalk) distinctEnts(q string, F []hash.Hash) []hash.Hash {
	seen := map[hash.Hash]bool{}
	var out []hash.Hash
	for _, f := range F {
		if h := w.entAt(f, q); !seen[h] {
			seen[h] = true
			out = append(out, h)
		}
	}
	sort.Slice(out, func(i, j int) bool { return contentLess(w.cs, out[i], out[j]) })
	return out
}

// open is an open conflict's state (§2.3): an edit shown at q while any edit
// is in F, chosen by keep_both_order where every edit has a rank and one is
// greatest, else the smallest content hash; under keep-both every other edit
// beside it; and the record.
func (w *pfWalk) open(q string, F, edits []hash.Hash, kb keepBothRule, keepBoth bool) pfState {
	ents := w.distinctEnts(q, edits)
	var shown hash.Hash
	if len(ents) > 0 {
		shown = ents[0]
		if mutVersionRank { // §2.2 as a mutation: what the smallest version hash in F binds, a marker too
			var low hash.Hash
			for _, v := range F {
				if low.IsZero() || hashLess(v, low) {
					low = v
				}
			}
			if e := w.entAt(low, q); !e.IsZero() {
				shown = e
			} else {
				shown = types.CanonicalDeletionMarkerHash()
			}
		}
		if kb.order != "" {
			roots := map[hash.Hash]hash.Hash{}
			for _, v := range edits {
				e, _ := w.entry(v)
				roots[v] = e.Root
			}
			kb.sides = newHeadBindings(w.cs, roots)
			best, bestRank, unique, all := hash.Hash{}, uint64(0), false, true
			for _, v := range edits {
				r, ok := kb.rank(w.cs, w.entAt(v, q), v)
				if !ok {
					all = false
					break
				}
				switch {
				case best.IsZero() || r > bestRank:
					best, bestRank, unique = w.entAt(v, q), r, true
				case r == bestRank && w.entAt(v, q) != best:
					unique = false
				}
			}
			if all && unique {
				shown = best
			}
		}
	}
	rec := &FrontierConflict{Path: q, Shown: shown}
	for _, f := range F {
		rec.Frontier = append(rec.Frontier, FrontierMember{Version: f, Entity: w.entAt(f, q)})
	}
	sort.Slice(rec.Frontier, func(i, j int) bool { return hashLess(rec.Frontier[i].Version, rec.Frontier[j].Version) })
	st := pfState{bind: shown, record: rec}
	if keepBoth {
		for _, e := range ents {
			if e != shown {
				if st.copies == nil {
					st.copies = map[string]hash.Hash{}
				}
				st.copies[keepBothName(q, e)] = e
			}
		}
	}
	return st
}

// fieldMergeN is §9.3's N-way field merge: one base write, and it and every
// write in F one type with map data. For each key, the distinct states among
// F that differ from the base's: none, the base's; one, it; more, a conflict.
func (w *pfWalk) fieldMergeN(q string, F []hash.Hash) (fieldPlan, bool) {
	B := w.perPathBase(q, F)
	if len(B) != 1 {
		return fieldPlan{}, false
	}
	if w.entAt(B[0], q).IsZero() {
		return fieldPlan{}, false
	}
	baseEnt, ok := w.get(w.entAt(B[0], q))
	if !ok {
		return fieldPlan{}, false
	}
	baseMap, ok := fieldMap(baseEnt.Data)
	if !ok {
		return fieldPlan{}, false
	}
	var maps []map[string]cbor.RawMessage
	for _, h := range w.distinctEnts(q, F) {
		if h.IsZero() {
			return fieldPlan{}, false
		}
		ent, ok := w.get(h)
		if !ok || ent.Type != baseEnt.Type {
			return fieldPlan{}, false
		}
		m, ok := fieldMap(ent.Data)
		if !ok {
			return fieldPlan{}, false
		}
		maps = append(maps, m)
	}
	plan := fieldPlan{typeName: baseEnt.Type, decided: map[string]cbor.RawMessage{}, conflicts: map[string]fieldState{}}
	keys := map[string]bool{}
	for k := range baseMap {
		keys[k] = true
	}
	for _, m := range maps {
		for k := range m {
			keys[k] = true
		}
	}
	for key := range keys {
		bv, inB := baseMap[key]
		var changed []fieldState
		for _, m := range maps {
			v, in := m[key]
			if sameField(in, v, inB, bv) {
				continue
			}
			dup := false
			for _, c := range changed {
				if sameField(c.present, c.value, in, v) {
					dup = true
				}
			}
			if !dup {
				changed = append(changed, fieldState{present: in, value: v})
			}
		}
		switch len(changed) {
		case 0:
			if inB {
				plan.decided[key] = bv
			}
		case 1:
			if changed[0].present {
				plan.decided[key] = changed[0].value
			}
		default:
			plan.conflicts[key] = fieldState{}
		}
	}
	return plan, true
}

// authorFrom is keep-both's one entity: every decided key, and each
// conflicting key as shown has it.
func (w *pfWalk) authorFrom(plan fieldPlan, shown hash.Hash) (hash.Hash, bool) {
	ent, ok := w.get(shown)
	if !ok {
		return hash.Hash{}, false
	}
	m, ok := fieldMap(ent.Data)
	if !ok {
		return hash.Hash{}, false
	}
	for key := range plan.conflicts {
		v, in := m[key]
		plan.conflicts[key] = fieldState{present: in, value: v}
	}
	return plan.author(w.cs, true)
}

// pfMerge is a sync merge's result: the root, the cover, and the paths whose
// conflict is open in it.
type pfMerge struct {
	root  hash.Hash
	cover []hash.Hash
	open  []string
	// differ is the paths where the cover's members differ (§3 step 2): at
	// the path, its record, or a kept copy of it. A conflict open anywhere
	// else is inherited, and the merge's answer does not count it (§16.1).
	differ map[string]bool
}

// said is the open paths a merge's answer names (DRAFT 9 §16.1): those it
// computes, where the cover's members differ. A conflict every member
// already records is inherited; .conflicts/ shows it, the answer does not.
func (m pfMerge) said(open []string) []string {
	var out []string
	for _, p := range open {
		if m.differ[p] || mutPfWordInherited {
			out = append(out, p)
		}
	}
	return out
}

// syncMerge is §3 over heads: the cover, and the state at every path where
// the heads differ or any head records a conflict.
func (w *pfWalk) syncMerge(heads []hash.Hash) pfMerge {
	defer w.nameBoundary(heads)
	var under []hash.Hash
	for _, h := range heads {
		under = append(under, w.writingUnder(h)...)
	}
	out := pfMerge{cover: w.maximal(under)}
	// The state is computed over the cover, never over the heads asked
	// for: one cover, one version (§3), so the peer that mints it and every
	// peer that checks it (§9.2, from its parents) compute from one input.
	heads = out.cover
	var roots []hash.Hash
	for _, h := range heads {
		e, ok := w.entry(h)
		if !ok {
			return pfMerge{}
		}
		roots = append(roots, e.Root)
	}
	if w.err != nil {
		return pfMerge{}
	}
	all0, err := tree.CollectAllBindings(w.cs, roots[0], "")
	if err != nil {
		w.fail(err)
		return pfMerge{}
	}
	bound := map[string]bool{} // bound (marker included) in some head
	for k := range all0 {
		bound[k] = true
	}
	cand := map[string]bool{}
	for _, r := range roots[1:] {
		added, removed, changed, err := tree.TrieChanges(w.cs, roots[0], r)
		if err != nil {
			w.fail(err)
			return pfMerge{}
		}
		for k := range added {
			cand[k], bound[k] = true, true
		}
		for k := range removed {
			cand[k] = true
		}
		for k := range changed {
			cand[k] = true
		}
	}
	out.differ = map[string]bool{}
	for k := range cand {
		if p, ok := strings.CutPrefix(k, conflictsDir); ok {
			out.differ[p] = true
		} else {
			out.differ[k] = true
			if o, ok := keptCopyOwner(k); ok {
				out.differ[o] = true
			}
		}
	}
	for k := range bound {
		if strings.HasPrefix(k, conflictsDir) {
			cand[k] = true
		}
	}
	paths := map[string]bool{}
	for k := range cand {
		if strings.HasPrefix(k, conflictsDir) {
			paths[strings.TrimPrefix(k, conflictsDir)] = true
			continue
		}
		paths[k] = true
		if o, ok := keptCopyOwner(k); ok {
			paths[o] = true
		}
	}

	// §12.2: a path every cover member binds alike, with no record for it in
	// any, is not decided here; the root keeps that binding. The mutation
	// reads the frontier at every path any member binds.
	if mutPfAgreedRead {
		for k := range bound {
			if !strings.HasPrefix(k, conflictsDir) && !isDisplayPath(k) {
				paths[k] = true
			}
		}
	}

	// A kept copy some head binds, of a path decided here, is decided too.
	for k := range bound {
		if o, ok := keptCopyOwner(k); ok && paths[o] {
			cand[k], paths[k] = true, true
		}
	}

	// The rule is the state at .merge-rule, decided first under the default
	// rule (4.0 §2.3a, §3.6 step 2). That decision is .merge-rule's state:
	// a rule never decides its own reading, and where the default leaves it
	// open it is displayed with a record like any open path, while the
	// default rule decides every other path (arch -19-h A-19h-3).
	ruleHash := w.at(roots[0], mergeRulePath)
	var ruleSt pfState
	if paths[mergeRulePath] {
		ruleSt = w.decideAt(mergeRulePath, heads, nil)
		ruleHash = ruleSt.bind
		if ruleSt.record != nil {
			ruleHash = hash.Hash{}
		}
	}
	var rule *ruleRecord
	if !ruleHash.IsZero() {
		if ent, ok := w.get(ruleHash); ok && ent.Type == types.TypeRevisionMergeRule {
			rule = parseRuleRecord(ent.Data)
		}
	}

	sorted := make([]string, 0, len(paths))
	for p := range paths {
		sorted = append(sorted, p)
	}
	sort.Strings(sorted)
	set := map[string]hash.Hash{}
	del := map[string]bool{}
	display := map[string]hash.Hash{}
	for _, p := range sorted {
		st := ruleSt
		if p != mergeRulePath || mutRuleRedecided {
			st = w.decideAt(p, heads, rule)
		}
		if w.err != nil {
			return pfMerge{}
		}
		set[p] = st.bind
		del[p] = st.del
		if p == mergeRulePath && mutRuleRedecided {
			continue
		}
		if st.record != nil {
			ent, err := st.record.ToEntity()
			if err != nil {
				w.fail(err)
				return pfMerge{}
			}
			rh, err := w.cs.Put(ent)
			if err != nil {
				w.fail(err)
				return pfMerge{}
			}
			display[conflictsDir+p] = rh
			out.open = append(out.open, p)
		}
		for c, e := range st.copies {
			display[c] = e
		}
	}
	for k, v := range display {
		if strings.HasPrefix(k, conflictsDir) || (set[k].IsZero() && !del[k]) {
			set[k], del[k] = v, false
		}
	}
	for k := range cand {
		if _, ok := set[k]; !ok {
			set[k] = hash.Hash{} // a record or a copy no conflict shows now
		}
	}
	// The root is a function of the state alone (§10.6, §11.5): the marker
	// where a delete decides, nothing where no write ever was or a display
	// ended (§10.7, §11.3), whatever any member of the cover binds there.
	var bs []tree.Binding
	var unbind []string
	for k, v := range set {
		marker := del[k]
		if mutPfCover {
			marker = bound[k] // go's G-16i-2 as built at 03fdf336
		}
		switch {
		case !v.IsZero():
			bs = append(bs, tree.Binding{Path: k, Hash: v})
		case marker:
			bs = append(bs, tree.Binding{Path: k, Hash: types.CanonicalDeletionMarkerHash()})
		default:
			unbind = append(unbind, k)
		}
	}
	sort.Slice(bs, func(i, j int) bool { return bs[i].Path < bs[j].Path })
	sort.Strings(unbind)
	if err := putMarker(w.cs, bs); err != nil {
		w.fail(err)
		return pfMerge{}
	}
	root, err := tree.TriePutAll(w.cs, roots[0], bs)
	for _, k := range unbind {
		if err == nil {
			root, err = tree.TrieRemove(w.cs, root, k)
		}
	}
	if err != nil {
		w.fail(err)
		return pfMerge{}
	}
	if w.boundaryCheck(heads); w.err != nil {
		return pfMerge{}
	}
	out.root = root
	return out
}

// decideAt is the state at p over the cover (§2.2), where the deciding
// members do not already agree (DRAFT 8 §15.1): a member's own frontier at p
// is p's frontier under it alone, and the deciding members are those whose
// own frontier is the cover's, or every member where none is. Where every
// deciding member binds one entity at p (the marker included) and none binds
// a record at .conflicts/{p}, the state is that binding: a member only behind
// at p shows nothing a person decided, and its older binding is no reason to
// re-read the frontier under a later rule. Elsewhere the frontier is read.
// mut_pfstalemember is DRAFT 7's §12.2 (every member must agree).
func (w *pfWalk) decideAt(p string, cover []hash.Hash, rule *ruleRecord) pfState {
	F := w.frontierOf(p, cover)
	if len(cover) < 2 || len(F) == 0 || isDisplayPath(p) || mutPfStaleMember || mutPfAgreedRead {
		return w.decide(p, F, rule)
	}
	var deciding []hash.Hash
	for _, m := range cover {
		if slices.Equal(w.frontierOf(p, []hash.Hash{m}), F) {
			deciding = append(deciding, m)
		}
	}
	if len(deciding) == 0 {
		deciding = cover
	}
	var bind hash.Hash
	for i, m := range deciding {
		e, ok := w.entry(m)
		if !ok {
			return w.decide(p, F, rule)
		}
		h, found := w.raw(e.Root, p)
		if !found || !w.at(e.Root, conflictsDir+p).IsZero() || (i > 0 && h != bind) {
			return w.decide(p, F, rule)
		}
		bind = h
	}
	if w.err != nil {
		return pfState{}
	}
	if types.IsDeletionMarker(bind) {
		return pfState{del: true}
	}
	return pfState{bind: bind}
}

// derivedMismatch names a derived version that does not recompute (§9.2),
// and the first path in byte order where the roots differ.
type derivedMismatch struct {
	version hash.Hash
	path    string
}

// checkHistory checks every derived version in v's history not yet checked
// (§9.2), oldest first. A version not held leaves the history unchecked and
// is no refusal (go's reading of G-16g-3); nothing is cached then.
func (w *pfWalk) checkHistory(v hash.Hash) *derivedMismatch {
	var todo []hash.Hash
	seen := map[hash.Hash]bool{}
	stack := []hash.Hash{v}
	for len(stack) > 0 {
		x := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if seen[x] || w.isChecked(x) {
			continue
		}
		seen[x] = true
		e, ok := w.entry(x)
		if !ok {
			return nil
		}
		todo = append(todo, x)
		stack = append(stack, e.Parents...)
	}
	sort.Slice(todo, func(i, j int) bool { return w.gen(todo[i]) < w.gen(todo[j]) })
	for _, x := range todo {
		e, _ := w.entry(x)
		bad := w.checkRecords(x, e)
		if e.Derived {
			bad = w.checkOne(x, e)
		}
		if bad != nil {
			return bad
		}
		if w.err != nil {
			return nil
		}
	}
	if w.err == nil && w.cache != nil {
		w.cache.mu.Lock()
		for _, x := range todo {
			w.cache.checked[x] = true
		}
		w.cache.mu.Unlock()
	}
	if w.err == nil {
		w.marks.put(todo...)
	}
	return nil
}

func (w *pfWalk) isChecked(v hash.Hash) bool {
	if w.cache != nil {
		w.cache.mu.Lock()
		ok := w.cache.checked[v]
		w.cache.mu.Unlock()
		if ok {
			return true
		}
	}
	if !w.marks.has(v) {
		return false
	}
	if w.cache != nil {
		w.cache.mu.Lock()
		w.cache.checked[v] = true
		w.cache.mu.Unlock()
	}
	return true
}

func (w *pfWalk) markChecked(v hash.Hash) {
	if w.cache != nil {
		w.cache.mu.Lock()
		w.cache.checked[v] = true
		w.cache.mu.Unlock()
	}
	w.marks.put(v)
}

// checkOne is §9.2's check of one derived version, with go's G-16g-4: its
// parents are its cover — two or more, sorted, none derived, none under
// another — and its root is their sync merge's.
func (w *pfWalk) checkOne(v hash.Hash, e types.RevisionEntryData) *derivedMismatch {
	if len(e.Parents) < 2 {
		return &derivedMismatch{version: v}
	}
	for i, p := range e.Parents {
		if i > 0 && !hashLess(e.Parents[i-1], p) {
			return &derivedMismatch{version: v}
		}
		if pe, ok := w.entry(p); !ok || pe.Derived {
			if !ok {
				return nil
			}
			return &derivedMismatch{version: v}
		}
	}
	if len(w.maximal(e.Parents)) != len(e.Parents) {
		return &derivedMismatch{version: v}
	}
	m := w.syncMerge(e.Parents)
	if w.err != nil {
		return nil
	}
	if m.root == e.Root {
		return nil
	}
	added, removed, changed, _ := tree.TrieChanges(w.cs, m.root, e.Root)
	var diff []string
	for k := range added {
		diff = append(diff, k)
	}
	for k := range removed {
		diff = append(diff, k)
	}
	for k := range changed {
		diff = append(diff, k)
	}
	sort.Slice(diff, func(i, j int) bool { return bytes.Compare([]byte(diff[i]), []byte(diff[j])) < 0 })
	bad := &derivedMismatch{version: v}
	if len(diff) > 0 {
		bad.path = diff[0]
	}
	return bad
}

// checkRecords is §12.3's check of a writing version: under .conflicts/ it
// binds exactly what its base state binds there, less the record of every
// unit it writes, for which it binds the marker (DRAFT 8 §15.2). A
// difference is the first path in byte order where it does not: a record the
// base state does not bind, other bytes than the base state's, the base
// state's record where the version writes the unit, no marker there, or no
// binding where the base state binds a record or a marker. A marker is
// compared as a binding: read as an absence, two byte strings pass for one
// change (A-17d-2; mut_pfmarkerabsent). A version with no base state has no
// record to carry. The check reads one diff of the version against its base
// state, as writeSet does.
func (w *pfWalk) checkRecords(v hash.Hash, e types.RevisionEntryData) *derivedMismatch {
	if e.Derived || len(e.Parents) == 0 {
		return nil
	}
	base := w.baseRoot(v)
	if w.err != nil || base.IsZero() || base == e.Root {
		return nil
	}
	ws := w.writeSet(v)
	cand := map[string]bool{}
	added, removed, changed, err := tree.TrieChanges(w.cs, base, e.Root)
	if err != nil {
		w.fail(err)
		return nil
	}
	for _, m := range []map[string]hash.Hash{added, removed} {
		for k := range m {
			if strings.HasPrefix(k, conflictsDir) {
				cand[k] = true
			}
		}
	}
	for k := range changed {
		if strings.HasPrefix(k, conflictsDir) {
			cand[k] = true
		}
	}
	for k := range ws {
		if strings.HasPrefix(k, conflictsDir) {
			cand[k] = true
		}
	}
	var bad []string
	for k := range cand {
		if mutPfMarkerAbsent {
			want := w.at(base, k)
			if ws[k] {
				want = hash.Hash{}
			}
			if w.at(e.Root, k) != want {
				bad = append(bad, k)
			}
			continue
		}
		want, wantFound := w.raw(base, k)
		if ws[k] && !w.at(base, k).IsZero() {
			want, wantFound = types.CanonicalDeletionMarkerHash(), true
		}
		if got, found := w.raw(e.Root, k); found != wantFound || got != want {
			bad = append(bad, k)
		}
	}
	if w.err != nil || len(bad) == 0 {
		return nil
	}
	sort.Slice(bad, func(i, j int) bool { return bytes.Compare([]byte(bad[i]), []byte(bad[j])) < 0 })
	return &derivedMismatch{version: v, path: bad[0]}
}

// writerRecords is a one-parent writing version's records (§10.7, §11.2): its
// parent's, since a record is computed and nothing present under .conflicts/
// is a write, less the record of each unit the version writes (§4's writer
// rule, a [SHOULD] since DRAFT 3). A record root binds where its parent binds
// none or other bytes is a display left in the live tree, and is in no
// version: unbound where the parent binds none, the parent's again where it
// binds one. Writing that leftover's absence instead would accept the
// conflict, which is the hole §11.2 closes. Returns the root, the records the
// version no longer binds, and the parent's records it binds again, each
// trie-relative.
func writerRecords(cs store.ContentStore, parentRoot, root hash.Hash) (hash.Hash, []string, map[string]hash.Hash, error) {
	if parentRoot.IsZero() || parentRoot == root {
		return root, nil, nil, nil
	}
	added, removed, changed, err := tree.TrieChanges(cs, parentRoot, root)
	if err != nil {
		return hash.Hash{}, nil, nil, err
	}
	w := newPfWalk(cs, nil)
	units := map[string]*pfUnit{}
	for _, m := range []map[string]hash.Hash{added, removed} {
		for k := range m {
			if u := w.unitOf(parentRoot, k); u != nil {
				units[u.path] = u
			}
		}
	}
	for k := range changed {
		if u := w.unitOf(parentRoot, k); u != nil {
			units[u.path] = u
		}
	}
	written := map[string]bool{}
	for p, u := range units {
		for _, m := range u.members {
			if w.writesAt(root, parentRoot, m) {
				written[conflictsDir+p] = true
			}
		}
	}
	var dropped []string
	var unbind []string
	var puts []tree.Binding
	restored := map[string]hash.Hash{}
	for k, v := range added {
		if strings.HasPrefix(k, conflictsDir) {
			unbind = append(unbind, k)
			if !types.IsDeletionMarker(v) {
				dropped = append(dropped, k)
			}
		}
	}
	for k, ch := range changed {
		if !strings.HasPrefix(k, conflictsDir) || types.IsDeletionMarker(ch.TargetHash) || written[k] {
			continue
		}
		if mutPfLeftoverKept && types.IsDeletionMarker(ch.BaseHash) {
			// §11.2 as a mutation: the leftover the live tree holds over the
			// parent's marker goes into the version.
			continue
		}
		if mutPfWriterDrop {
			// §12.3's trap, as a mutation: the leftover is dropped, which is
			// the accept §11.2 reads, and the conflict closes everywhere.
			puts = append(puts, tree.Binding{Path: k, Hash: types.CanonicalDeletionMarkerHash()})
			dropped = append(dropped, k)
			continue
		}
		puts = append(puts, tree.Binding{Path: k, Hash: ch.BaseHash})
		restored[k] = ch.BaseHash
	}
	for k := range written {
		if !w.at(root, k).IsZero() {
			dropped = append(dropped, k)
		}
		if h, found := w.raw(root, k); !found || !types.IsDeletionMarker(h) {
			puts = append(puts, tree.Binding{Path: k, Hash: types.CanonicalDeletionMarkerHash()})
		}
	}
	// A marker the parent binds under .conflicts/ is carried (§15.2), as
	// §6.1 carries any marker: the live tree never binds one.
	for k, h := range removed {
		if strings.HasPrefix(k, conflictsDir) && types.IsDeletionMarker(h) {
			puts = append(puts, tree.Binding{Path: k, Hash: h})
		}
	}
	if mutPfMarkerOmit {
		// §15.5's mutation: the version neither binds the marker for a unit
		// it writes nor carries its parent's.
		kept := puts[:0]
		for _, b := range puts {
			if !strings.HasPrefix(b.Path, conflictsDir) || !types.IsDeletionMarker(b.Hash) {
				kept = append(kept, b)
			}
		}
		puts = kept
		all, err := tree.CollectAllBindings(cs, root, "")
		if err != nil {
			return hash.Hash{}, nil, nil, err
		}
		for k, h := range all {
			if strings.HasPrefix(k, conflictsDir) && types.IsDeletionMarker(h) {
				unbind = append(unbind, k)
			}
		}
	}
	if w.err != nil {
		return hash.Hash{}, nil, nil, w.err
	}
	sort.Slice(puts, func(i, j int) bool { return puts[i].Path < puts[j].Path })
	sort.Strings(unbind)
	sort.Strings(dropped)
	if err := putMarker(cs, puts); err != nil {
		return hash.Hash{}, nil, nil, err
	}
	out, err := tree.TriePutAll(cs, root, puts)
	for _, k := range unbind {
		if err == nil {
			out, err = tree.TrieRemove(cs, out, k)
		}
	}
	return out, dropped, restored, err
}

// removeLive unbinds path in the live tree under ctx.
func removeLive(li store.LocationIndex, path string, ctx *store.MutationContext) {
	if cw, ok := li.(store.ContextualWriter); ok {
		_, found, _, err := cw.RemoveWithContext(path, ctx)
		if pfTrace != nil {
			pfTrace(fmt.Sprintf("removeLive %s: found %v err %v", path, found, err))
		}
		return
	}
	_, found, err := li.Remove(path)
	if pfTrace != nil {
		pfTrace(fmt.Sprintf("removeLive(plain) %s: found %v err %v", path, found, err))
	}
}

// putMarker stores the canonical deletion marker where bs binds it: a trie
// that binds an entity this peer does not hold cannot be served or walked.
func putMarker(cs store.ContentStore, bs []tree.Binding) error {
	for _, b := range bs {
		if types.IsDeletionMarker(b.Hash) {
			_, err := cs.Put(types.CanonicalDeletionMarker())
			return err
		}
	}
	return nil
}

// pfTrace, when set, receives the spike's diagnostics (SetSpikeTrace).
var pfTrace func(string)

// SetSpikeTrace sets the per-file spike's diagnostic sink (tests only).
func SetSpikeTrace(f func(string)) { pfTrace = f }

// pfOwnConfig is a peer's own configuration, as its own resolution reads it
// (§9.3: EXTENSION-REVISION §5.1 steps 1 and 2 only; the default three-way is
// no configuration).
type pfOwnConfig struct {
	// entry is the configured strategy at p for the first of typeNames, or
	// per path; false where none is configured.
	entry func(p string, typeNames []string) (strategy mergeStrategy, handlerPath string, ok bool)
	// deletion is the configured deletion_resolution at p; false: none.
	deletion func(p string) (string, bool)
	// resolve dispatches the handler at handlerPath (§10.2's request).
	resolve func(p, handlerPath string, base, local, remote hash.Hash) (hash.Hash, bool)
}

// isResolution reports whether v's write to p resolved a conflict: v writes
// p and its base state records one there. Read from the history, so it
// needs no field (go's G-16g-1).
func (w *pfWalk) isResolution(v hash.Hash, p string) bool {
	return w.writes(v, p) && w.record(w.baseRoot(v), p) != nil
}

// ownResolutions is a peer's own resolution of the conflicts the sync merge
// d left open (§9.3): one version on top of d, a write, binding each result,
// and no record or copy for a path it resolves. With go's readings:
//   - G-16g-1: a frontier that holds a resolution is left for a person, so
//     two configurations that disagree resolve one conflict once each;
//   - G-16g-2: only two entities, both edits, and at most one base reach a
//     handler, as the landed request's {base?, local, remote}, local the
//     lower content hash. Entities, not writes (rust R-18j-1).
//
// A resolved path's record binds the marker and its kept copies are unbound
// (§11.3; rust R-18j-2).
func (w *pfWalk) ownResolutions(d hash.Hash, open []string, own pfOwnConfig) (hash.Hash, bool) {
	de, ok := w.entry(d)
	if !ok || own.entry == nil {
		return hash.Hash{}, false
	}
	rule := w.ruleIn(de.Root)
	marker := types.CanonicalDeletionMarkerHash()
	var puts []tree.Binding
	var unbind []string
	for _, p := range open {
		F := w.frontier(p, d)
		if slices.ContainsFunc(F, func(v hash.Hash) bool { return w.isResolution(v, p) }) {
			continue
		}
		ents, del := w.ownEntities(p, F)
		st, hp, sok := own.entry(p, w.typesOf(ents))
		if st == "" {
			sok = false
		}
		dr, dok := "", false
		if del && own.deletion != nil && !mutOwnHandlerOnly {
			dr, dok = own.deletion(p)
		}
		var h hash.Hash
		switch {
		case sok && st == strategyHandler && !dok:
			// §10.2: exactly two entities, both edits, at most one base.
			if del || len(ents) != 2 || (mutOwnCountsWrites && len(F) != 2) || own.resolve == nil {
				continue
			}
			B := w.perPathBase(p, F)
			if len(B) > 1 {
				continue
			}
			var b hash.Hash
			if len(B) == 1 {
				b = w.entAt(B[0], p)
			}
			var ok bool
			if h, ok = own.resolve(p, hp, b, ents[0], ents[1]); !ok || h.IsZero() {
				continue
			}
		case mutOwnHandlerOnly || (!sok && !dok):
			continue
		default:
			// §9.3: a built-in entry decides as the rule record would with
			// it in; §11.5: a delete in F is the peer's own
			// deletion_resolution's, never a handler's.
			call := pfCall{deletion: dr}
			if sok && st != strategyHandler {
				call.strategy = string(st)
			}
			ps := w.decide(p, F, call.under(rule, p))
			switch {
			case ps.record != nil:
				continue
			case !ps.bind.IsZero():
				h = ps.bind
			case ps.del:
				h = marker
			default:
				continue
			}
		}
		puts = append(puts, tree.Binding{Path: p, Hash: h}, tree.Binding{Path: conflictsDir + p, Hash: marker})
		if mutOwnCopiesMarked {
			for _, e := range ents {
				if c := keepBothName(p, e); !w.at(de.Root, c).IsZero() {
					puts = append(puts, tree.Binding{Path: c, Hash: marker})
				}
			}
			continue
		}
		// §11.3, §19.3: the unit's kept copies are displays that ended, and
		// are unbound, as an asked merge's are (rust R-18j-2). An edited
		// copy is no member, and stands.
		if u := w.unitOf(de.Root, p); u != nil {
			for _, c := range u.members {
				if c != p && c != conflictsDir+p {
					unbind = append(unbind, c)
				}
			}
		}
	}
	if len(puts) == 0 || w.err != nil {
		return hash.Hash{}, false
	}
	sort.Slice(puts, func(i, j int) bool { return puts[i].Path < puts[j].Path })
	sort.Strings(unbind)
	if err := putMarker(w.cs, puts); err != nil {
		w.fail(err)
		return hash.Hash{}, false
	}
	root, err := tree.TriePutAll(w.cs, de.Root, puts)
	for _, k := range unbind {
		if err == nil {
			root, err = tree.TrieRemove(w.cs, root, k)
		}
	}
	if err == nil && !mutOwnCopiesMarked {
		// §12.3, §15.2: the base state's records, less the decided units'.
		root, _, _, err = writerRecords(w.cs, de.Root, root)
	}
	if err != nil {
		w.fail(err)
		return hash.Hash{}, false
	}
	ent, err := types.RevisionEntryData{Root: root, Parents: []hash.Hash{d}}.ToEntity()
	if err != nil {
		w.fail(err)
		return hash.Hash{}, false
	}
	v, err := w.cs.Put(ent)
	if err != nil {
		w.fail(err)
		return hash.Hash{}, false
	}
	return v, true
}

// ownEntities is the distinct edits F's writes bind at p, in floor-format
// content order, and whether F holds a delete (§10.2: "exactly two
// entities"; two writes of one entity are one value, §2.2; rust R-18j-1). A
// delete in F is §11.5's, never a handler's.
func (w *pfWalk) ownEntities(p string, F []hash.Hash) (ents []hash.Hash, del bool) {
	for _, v := range F {
		e := w.entAt(v, p)
		if e.IsZero() || types.IsDeletionMarker(e) {
			del = true
			continue
		}
		if !slices.Contains(ents, e) {
			ents = append(ents, e)
		}
	}
	sort.Slice(ents, func(i, j int) bool { return contentLess(w.cs, ents[i], ents[j]) })
	return ents, del
}

// typesOf is the types of the entities in ents that are held, in order, each
// once: what §5.1 step 1 reads.
func (w *pfWalk) typesOf(ents []hash.Hash) []string {
	var out []string
	for _, e := range ents {
		if ent, ok := w.get(e); ok && !slices.Contains(out, ent.Type) {
			out = append(out, ent.Type)
		}
	}
	return out
}

// openAt is the paths whose conflict v's tree records open.
func (w *pfWalk) openAt(v hash.Hash) ([]string, error) {
	e, ok := w.entry(v)
	if !ok {
		return nil, w.err
	}
	all, err := tree.CollectAllBindings(w.cs, e.Root, "")
	if err != nil {
		return nil, err
	}
	var out []string
	for k, h := range all {
		if strings.HasPrefix(k, conflictsDir) && !types.IsDeletionMarker(h) {
			out = append(out, strings.TrimPrefix(k, conflictsDir))
		}
	}
	sort.Strings(out)
	return out, nil
}

// isDisplayPath reports whether p (trie-relative) is a display (§11.2): a
// conflict record, or a kept copy's name. Nobody writes one; it is computed
// from a frontier, and it ends when the frontier stops showing it.
func isDisplayPath(p string) bool {
	if strings.HasPrefix(p, conflictsDir) {
		return true
	}
	_, ok := keptCopyOwner(p)
	return ok
}

// pfRecords keeps the live tree's records in step with a transcription from
// fromRoot to targetRoot (DRAFT 4 §11.2), over the record paths the two roots
// differ at (diff, trie-relative) and every record live holds under prefix.
// A present record is replaced by the target's, or unbound where the target
// binds none, without invariant (2)'s condition: no present record is
// anyone's write. An absent record where from binds one is a person's
// accept, and is left. The write is still one step against the value read.
// A failure binds nothing more and is no failure of the transcription: a
// record left in the live tree decides nothing.
func pfRecords(w applyWriter, prefix string, fromRoot, targetRoot hash.Hash, diff []string) {
	cand := map[string]bool{}
	for _, k := range diff {
		cand[k] = true
	}
	if w.list != nil {
		for rel := range w.list(prefix + conflictsDir) {
			cand[conflictsDir+rel] = true
		}
	}
	keys := make([]string, 0, len(cand))
	for k := range cand {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	rw := newPfWalk(w.cs, nil)
	for _, k := range keys {
		p := prefix + k
		cur, bound := w.get(p)
		t, f := rw.at(targetRoot, k), rw.at(fromRoot, k)
		if rw.err != nil {
			return
		}
		var err error
		switch {
		case bound && t.IsZero():
			err = w.removeIf(p, cur)
		case bound && cur != t:
			err = w.setIf(p, cur, t)
		case !bound && f.IsZero() && !t.IsZero():
			err = w.setIf(p, hash.Hash{}, t)
		}
		if err != nil && pfTrace != nil {
			pfTrace(fmt.Sprintf("records %s: %v", p, err))
		}
	}
}
