package revision

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"go.entitychurch.org/entity-core-go/core/handler"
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
	desc  map[[2]hash.Hash]descentResult
	held  map[[2]hash.Hash]bool // heldPath
	fr    map[pfKey][]hash.Hash
	frb   map[pfKey][]hash.Hash // the boundaries a frontier walk's lines with no write reached (frontier)
	below map[pfKey]map[hash.Hash]bool
	belb  map[pfKey]map[hash.Hash]bool // the boundaries under a write (belowWrites)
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
		bnd: map[hash.Hash]bool{}, desc: map[[2]hash.Hash]descentResult{}, held: map[[2]hash.Hash]bool{},
		fr: map[pfKey][]hash.Hash{}, frb: map[pfKey][]hash.Hash{},
		below: map[pfKey]map[hash.Hash]bool{}, belb: map[pfKey]map[hash.Hash]bool{}, units: map[pfKey]*pfUnit{},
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
// descent walk's bound, never an answer. Along held parents a strict
// descendant still has the higher generation, which is all the bound needs.
// A generation that met a parent not held is kept for this walk only, never
// in the cache: a deepen raises it. What a walk knows across the boundary is
// the descent test's (§23.2).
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

// descentAnswer is a descent test's answer (per-file Am. 14 §23.2): yes, no,
// or none. An unanswered descent is never no.
type descentAnswer int

const (
	descNo descentAnswer = iota
	descYes
	descUnknown
)

// descentResult is a descent test's answer, and for an unanswered one the
// versions its unanswered lines ended at, sorted: the boundaries a 409 may
// name (§23.3).
type descentResult struct {
	ans  descentAnswer
	ends []hash.Hash
}

// descent is §23.2's descent test: whether b strictly descends from a.
// Walking down from b, a line that reaches a version whose parents are not
// all held ends there: with no where a descends from that version through
// held versions (a is then no ancestor of it, the history being a DAG),
// otherwise with no answer, and the version's held parents are still walked.
// Yes where a line finds a; no where every line ends without it and none
// ends unanswered; otherwise no answer.
//
// A generation prunes only where it is whole (genOf): one cut at a parent
// not held can be lower than the true one, and the store can gain that
// parent within the walk (a pull's pages), so pruning on it answered "does
// not descend" for a descent through it (409 derived_mismatch at a first
// sync, REV-SHALLOW-COMMON-1 control 1, 2026-12-19).
func (w *pfWalk) descent(b, a hash.Hash) descentResult {
	if a == b {
		return descentResult{}
	}
	k := [2]hash.Hash{b, a}
	if d, ok := w.desc[k]; ok {
		return d
	}
	ga := w.gen(a)
	below := func(v hash.Hash) bool {
		g, whole := w.genOf(v)
		return whole && g <= ga
	}
	var out descentResult
	if !below(b) {
		seen := map[hash.Hash]bool{b: true}
		stack := []hash.Hash{b}
		var ends []hash.Hash
		for len(stack) > 0 && out.ans != descYes {
			v := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			e, ok := w.entry(v)
			if !ok {
				return descentResult{}
			}
			var held []hash.Hash
			whole := true
			for _, p := range e.Parents {
				if p == a {
					out.ans = descYes
					break
				}
				if w.isHeld(p) {
					held = append(held, p)
				} else {
					whole = false
				}
			}
			if out.ans == descYes {
				break
			}
			if !whole && !mutShallowParentNone {
				if w.heldPath(a, v) {
					continue // a descends from v: it lies nowhere below v
				}
				ends = append(ends, v)
			}
			for _, p := range held {
				if !seen[p] && !below(p) {
					seen[p] = true
					stack = append(stack, p)
				}
			}
		}
		if out.ans != descYes && len(ends) > 0 {
			sort.Slice(ends, func(i, j int) bool { return hashLess(ends[i], ends[j]) })
			out = descentResult{ans: descUnknown, ends: ends}
		}
	}
	if w.err == nil {
		w.desc[k] = out
	}
	return out
}

// heldPath reports whether t strictly descends from v through held versions
// only: §3.4's is_ancestor(v, t), a parent not held read as no parent. It is
// the descent test's stop, never an answer of its own.
func (w *pfWalk) heldPath(t, v hash.Hash) bool {
	if t == v {
		return false
	}
	k := [2]hash.Hash{t, v}
	if d, ok := w.held[k]; ok {
		return d
	}
	gv := w.gen(v)
	seen := map[hash.Hash]bool{t: true}
	stack := []hash.Hash{t}
	found := false
	for len(stack) > 0 && !found {
		x := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		e, ok := w.ents[x]
		if !ok {
			if e, ok = loadVersionFromStore(w.cs, x); !ok {
				continue
			}
			w.ents[x] = e
		}
		for _, p := range e.Parents {
			if p == v {
				found = true
				break
			}
			if seen[p] || !w.isHeld(p) {
				continue
			}
			if g, whole := w.genOf(p); whole && g <= gv {
				continue
			}
			seen[p] = true
			stack = append(stack, p)
		}
	}
	w.held[k] = found
	return found
}

// isHeld reports whether the version entry v is held.
func (w *pfWalk) isHeld(v hash.Hash) bool {
	if _, ok := w.ents[v]; ok {
		return true
	}
	return w.cs.Has(v)
}

// descends reports whether b strictly descends from a, and fails the walk
// with 409 shallow_history where the test has no answer (§23.2), naming the
// smallest version an unanswered line ended at (§23.3).
func (w *pfWalk) descends(b, a hash.Hash) bool {
	d := w.descent(b, a)
	if d.ans == descUnknown {
		w.failShallow(d.ends)
	}
	return d.ans == descYes
}

// failShallow fails the walk with 409 shallow_history naming the smallest of
// cands, compared as unsigned bytes (§23.3): the name is a function of the
// history, never of the order a walk met the boundaries. mutShallowLargest
// names the largest.
func (w *pfWalk) failShallow(cands []hash.Hash) {
	if len(cands) == 0 {
		return
	}
	pick := cands[0]
	for _, c := range cands[1:] {
		if hashLess(c, pick) != mutShallowLargest {
			pick = c
		}
	}
	w.fail(&shallowHistoryError{version: pick})
}

// maximal is the members of set no other member descends from, sorted. A
// member another may descend from, the test having no answer, leaves no
// answer: the walk fails with 409 shallow_history naming the smallest
// version any such test's lines ended at (§23.2, §23.3).
func (w *pfWalk) maximal(set []hash.Hash) []hash.Hash {
	out, ends := w.maximalOf(set)
	if len(ends) > 0 && !mutShallowMaximalSoft {
		w.failShallow(ends)
	}
	return out
}

// softMaximal is maximal where an unanswered descent keeps both members: a
// superset of the maximal writes, for a walk's inner steps, which maximal
// settles at the top.
func (w *pfWalk) softMaximal(set []hash.Hash) []hash.Hash {
	out, _ := w.maximalOf(set)
	return out
}

func (w *pfWalk) maximalOf(set []hash.Hash) ([]hash.Hash, []hash.Hash) {
	var uniq []hash.Hash
	for _, v := range set {
		if !slices.Contains(uniq, v) {
			uniq = append(uniq, v)
		}
	}
	sort.Slice(uniq, func(i, j int) bool { return hashLess(uniq[i], uniq[j]) })
	var out, ends []hash.Hash
	for _, v := range uniq {
		top := true
		var vends []hash.Hash
		for _, o := range uniq {
			if o == v {
				continue
			}
			d := w.descent(o, v)
			if d.ans == descYes {
				top = false
				break
			}
			if d.ans == descUnknown {
				vends = append(vends, d.ends...)
			}
		}
		if top {
			out = append(out, v)
			ends = append(ends, vends...)
		}
	}
	return out, ends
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
		// A root computed into another walk's scratch store is cached
		// with nothing of it held here: a check that refused kept no
		// node, and the next check would fail reading it. Computed again.
		if ok && (mutPfTrustCachedBase || w.cs.Has(r)) {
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

// frontier is q's frontier walk under v (§2.2, §23.2): the writes its lines
// found, and the boundaries its lines with no write reached. A walk never
// asks whether a boundary writes q: its base state is below it. The writes
// are softMaximal's, a superset of the frontier where a descent between two
// has no answer; frontierOf settles them.
func (w *pfWalk) frontier(q string, v hash.Hash) (writes, bnds []hash.Hash) {
	k := pfKey{v, q}
	if f, ok := w.fr[k]; ok {
		return f, w.frb[k]
	}
	switch {
	case w.boundary(v):
		bnds = []hash.Hash{v}
	case w.writes(v, q):
		writes = []hash.Hash{v}
	default:
		if e, ok := w.entry(v); ok {
			var all []hash.Hash
			for _, p := range e.Parents {
				ws, bs := w.frontier(q, p)
				all = append(all, ws...)
				bnds = appendUnique(bnds, bs...)
			}
			writes = w.softMaximal(all)
		}
	}
	w.fr[k], w.frb[k] = writes, bnds
	return writes, bnds
}

// appendUnique appends each of vs not already in to, keeping it sorted.
func appendUnique(to []hash.Hash, vs ...hash.Hash) []hash.Hash {
	for _, v := range vs {
		if !slices.Contains(to, v) {
			to = append(to, v)
		}
	}
	sort.Slice(to, func(i, j int) bool { return hashLess(to[i], to[j]) })
	return to
}

// boundary reports whether v is held and a parent of v is not: the edge of
// a shallow history (§3.3, §3.5, §4.4.8).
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
		if !w.isHeld(p) {
			b = true
			break
		}
	}
	w.bnd[v] = b
	return b
}

// frontierOf is q's frontier over heads (§2.2), and the boundaries its walk
// reached that no write it found supersedes (§23.2 fact 1: a write that
// descends from a boundary supersedes every write below it). Where a
// descent the frontier or a supersession needs has no answer, the walk fails
// with 409 shallow_history (§23.2), naming the smallest version an
// unanswered line ended at (§23.3).
func (w *pfWalk) frontierOf(q string, heads []hash.Hash) (F, open []hash.Hash) {
	var all, bnds []hash.Hash
	for _, h := range heads {
		ws, bs := w.frontier(q, h)
		all = append(all, ws...)
		bnds = appendUnique(bnds, bs...)
	}
	F = w.maximal(all)
	if w.err != nil {
		return nil, nil
	}
	var ends []hash.Hash
	for _, z := range bnds {
		superseded := false
		var zends []hash.Hash
		for _, f := range F {
			d := w.descent(f, z)
			if d.ans == descYes {
				superseded = true
				break
			}
			zends = append(zends, d.ends...)
		}
		switch {
		case superseded:
		case len(zends) > 0:
			ends = append(ends, zends...)
		default:
			open = append(open, z)
		}
	}
	if len(ends) > 0 {
		w.failShallow(ends)
		return nil, nil
	}
	return F, open
}

// frontierFound is frontierOf where the caller needs the frontier itself: a
// boundary no found write supersedes leaves it unknown (§23.2), and the walk
// fails with 409 shallow_history naming the smallest.
func (w *pfWalk) frontierFound(q string, heads []hash.Hash) []hash.Hash {
	F, open := w.frontierOf(q, heads)
	if len(open) > 0 {
		w.failShallow(open)
		return nil
	}
	return F
}

// belowWrites is every write to q strictly under the write x, and every
// boundary a line under x with no write between reached.
func (w *pfWalk) belowWrites(q string, x hash.Hash) (map[hash.Hash]bool, map[hash.Hash]bool) {
	k := pfKey{x, q}
	if b, ok := w.below[k]; ok {
		return b, w.belb[k]
	}
	out, bout := map[hash.Hash]bool{}, map[hash.Hash]bool{}
	w.below[k], w.belb[k] = out, bout // a cycle cannot occur in a DAG; this only stops re-entry
	ds, bs := w.directWrites(q, x)
	for _, z := range bs {
		bout[z] = true
	}
	for _, d := range ds {
		out[d] = true
		ys, zs := w.belowWrites(q, d)
		for y := range ys {
			out[y] = true
		}
		for z := range zs {
			bout[z] = true
		}
	}
	return out, bout
}

// directWrites is the writes to q immediately below the write x (softMaximal's
// set: the maximal writes to q under x's parents), and the boundaries the
// lines with no write between reached.
func (w *pfWalk) directWrites(q string, x hash.Hash) ([]hash.Hash, []hash.Hash) {
	e, ok := w.entry(x)
	if !ok {
		return nil, nil
	}
	var direct, bnds []hash.Hash
	for _, p := range e.Parents {
		ws, bs := w.frontier(q, p)
		direct = append(direct, ws...)
		bnds = appendUnique(bnds, bs...)
	}
	return w.softMaximal(direct), bnds
}

// perPathBase is §9.3's B: the writes to q every member of F descends from
// that no other such write descends from. Found as git finds a merge base:
// paint down the writes to q from each member of F, highest generation
// first, and stop below the first writes every member reaches, so the walk
// ends at the base instead of the start of the path's history.
//
// At a boundary (§23.2): B is found where every boundary the walk reaches is
// superseded by a write common to F. Otherwise, where every member of F
// descends from one writing boundary that binds q and the walk down from F
// finds no write and reaches no other boundary, at is that boundary and B
// is it alone: a base of one member the caller keeps only where it leaves q
// open, since a base of several leaves it open too (§5.2). Elsewhere the
// walk fails with 409 shallow_history.
func (w *pfWalk) perPathBase(q string, F []hash.Hash) (B []hash.Hash, at hash.Hash) {
	if len(F) == 0 {
		return nil, hash.Hash{}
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
	reached := map[hash.Hash]bool{} // boundaries reached on a line no common write is above
	perF := make([][]hash.Hash, len(F))
	anyWrite := false
	for i, f := range F {
		ds, bs := w.directWrites(q, f)
		perF[i] = bs
		for _, z := range bs {
			reached[z] = true
		}
		for _, d := range ds {
			anyWrite = true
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
		ds, bs := w.directWrites(q, x)
		if f&stale == 0 {
			for _, z := range bs {
				reached[z] = true
			}
		}
		for _, d := range ds {
			push(d, f)
		}
	}
	if w.err != nil {
		return nil, hash.Hash{}
	}
	return w.baseAt(q, F, w.maximal(found), reached, perF, anyWrite)
}

// perPathBaseSets is perPathBase by whole sets, for a frontier too wide for
// the paint's flags.
func (w *pfWalk) perPathBaseSets(q string, F []hash.Hash) ([]hash.Hash, hash.Hash) {
	var common map[hash.Hash]bool
	reached := map[hash.Hash]bool{}
	perF := make([][]hash.Hash, len(F))
	anyWrite := false
	for i, f := range F {
		ys, zs := w.belowWrites(q, f)
		anyWrite = anyWrite || len(ys) > 0
		for z := range zs {
			reached[z] = true
			perF[i] = appendUnique(perF[i], z)
		}
		if i == 0 {
			common = map[hash.Hash]bool{}
			for y := range ys {
				common[y] = true
			}
			continue
		}
		for y := range common {
			if !ys[y] {
				delete(common, y)
			}
		}
	}
	var set []hash.Hash
	for y := range common {
		set = append(set, y)
	}
	if w.err != nil {
		return nil, hash.Hash{}
	}
	return w.baseAt(q, F, w.maximal(set), reached, perF, anyWrite)
}

// baseAt is perPathBase's answer once its walk is done: B where every
// boundary reached is superseded by a member of B, the third case where
// §23.2 allows it, and otherwise 409 naming the smallest boundary a case
// failed on (§23.3). perF is each member of F's boundaries; anyWrite whether
// the walk found any write below F.
func (w *pfWalk) baseAt(q string, F, B []hash.Hash, reached map[hash.Hash]bool, perF [][]hash.Hash, anyWrite bool) ([]hash.Hash, hash.Hash) {
	if w.err != nil {
		return nil, hash.Hash{}
	}
	var bad, ends []hash.Hash
	for z := range reached {
		superseded := false
		for _, b := range B {
			d := w.descent(b, z)
			if d.ans == descYes {
				superseded = true
				break
			}
			ends = append(ends, d.ends...)
		}
		if !superseded {
			bad = append(bad, z)
		}
	}
	if len(bad) == 0 {
		return B, hash.Hash{}
	}
	if len(bad) == 1 && len(B) == 0 && !anyWrite && !mutShallowNoThird {
		x := bad[0]
		one := true
		for _, bs := range perF {
			one = one && len(bs) == 1 && bs[0] == x
		}
		if e, ok := w.entry(x); one && ok && !e.Derived {
			if _, bound := w.raw(e.Root, q); bound {
				return []hash.Hash{x}, x
			}
		}
	}
	w.failShallow(append(bad, ends...))
	return nil, hash.Hash{}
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
		if plan, ok, at := w.fieldMergeN(q, F); ok && len(plan.conflicts) == 0 {
			if h, ok := plan.author(w.cs, false); ok {
				return w.resolvedOver(at, pfState{bind: h})
			}
		}
		if w.err != nil {
			return pfState{}
		}
		return w.open(q, F, edits, kb, false)
	case strategyKeepBoth:
		st := w.open(q, F, edits, kb, true)
		if plan, ok, at := w.fieldMergeN(q, F); ok {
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
					return w.resolvedOver(at, pfState{bind: h})
				}
			}
		}
		if w.err != nil {
			return pfState{}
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
//
// at is the boundary B stands at (§23.2's third case): a plan over it that
// resolves q is no answer (resolvedOver).
func (w *pfWalk) fieldMergeN(q string, F []hash.Hash) (plan fieldPlan, ok bool, at hash.Hash) {
	B, at := w.perPathBase(q, F)
	if len(B) != 1 {
		return fieldPlan{}, false, at
	}
	plan, ok = w.fieldMergeOver(q, F, B[0])
	return plan, ok, at
}

// resolvedOver is st, a state that resolves q, where its per-path base was
// found; where the base was a boundary's binding (at), no answer: a base of
// several members below the boundary might have left q open (§23.2, §5.2),
// so the walk fails with 409 shallow_history naming it.
func (w *pfWalk) resolvedOver(at hash.Hash, st pfState) pfState {
	if at.IsZero() || mutShallowBoundaryBase {
		return st
	}
	w.failShallow([]hash.Hash{at})
	return pfState{}
}

// fieldMergeOver is fieldMergeN over the one base write b.
func (w *pfWalk) fieldMergeOver(q string, F []hash.Hash, b hash.Hash) (fieldPlan, bool) {
	B := []hash.Hash{b}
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
	// else is inherited, and the merge's answer does not count it (4.2 §3.6 step 4).
	differ map[string]bool
}

// said is the open paths a merge's answer names (4.2 §3.6 step 4, folded
// from DRAFT 9 §16.1): those it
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
	out.root = root
	return out
}

// decideAt is the state at p over the cover (§2.2), where the deciding
// members do not already agree (DRAFT 8 §15.1): the deciding members are
// those that hold every write in the frontier (a member's own frontier at p
// is then the cover's), or every member where none does. Where every
// deciding member binds one entity at p (the marker included) and none binds
// a record at .conflicts/{p}, the state is that binding: a member only behind
// at p shows nothing a person decided, and its older binding is no reason to
// re-read the frontier under a later rule. Elsewhere the frontier is read.
// mut_pfstalemember is DRAFT 7's §12.2 (every member must agree).
//
// Where the frontier walk reached a boundary no write it found supersedes,
// §23.2's second case is the only answer: overBoundary.
func (w *pfWalk) decideAt(p string, cover []hash.Hash, rule *ruleRecord) pfState {
	F, open := w.frontierOf(p, cover)
	if w.err != nil {
		return pfState{}
	}
	if len(open) > 0 {
		return w.overBoundary(p, cover, F, open)
	}
	if len(cover) < 2 || len(F) == 0 || isDisplayPath(p) || mutPfStaleMember || mutPfAgreedRead {
		return w.decide(p, F, rule)
	}
	var deciding []hash.Hash
	for _, m := range cover {
		if w.holdsAll(m, F) {
			deciding = append(deciding, m)
		}
	}
	if w.err != nil {
		return pfState{}
	}
	if len(deciding) == 0 {
		deciding = cover
	}
	if st, ok := w.membersBinding(p, deciding); ok {
		return st
	}
	if w.err != nil {
		return pfState{}
	}
	return w.decide(p, F, rule)
}

// holdsAll reports whether m is or descends from every write in F; a
// descent with no answer fails the walk (descends).
func (w *pfWalk) holdsAll(m hash.Hash, F []hash.Hash) bool {
	for _, f := range F {
		if f != m && !w.descends(m, f) {
			return false
		}
	}
	return true
}

// membersBinding is the one binding every member of ms holds at p, the
// marker a delete, where none binds a record at .conflicts/{p}; false
// elsewhere.
func (w *pfWalk) membersBinding(p string, ms []hash.Hash) (pfState, bool) {
	var bind hash.Hash
	for i, m := range ms {
		e, ok := w.entry(m)
		if !ok {
			return pfState{}, false
		}
		h, found := w.raw(e.Root, p)
		if !found || !w.at(e.Root, conflictsDir+p).IsZero() || (i > 0 && h != bind) {
			return pfState{}, false
		}
		bind = h
	}
	if w.err != nil {
		return pfState{}, false
	}
	if types.IsDeletionMarker(bind) {
		return pfState{del: true}, true
	}
	return pfState{bind: bind}, true
}

// overBoundary is §23.2's second case: a boundary the frontier walk reached
// is not superseded, and the state is found only where every member of the
// cover descends from each such boundary and holds every write the walk
// found: then it is the deciding members' binding, where every member binds
// one entity at p and none binds a record. Otherwise there is no answer,
// and the walk fails with 409 shallow_history naming the smallest boundary
// the case stood on or an unanswered line ended at (§23.3).
func (w *pfWalk) overBoundary(p string, cover, F, open []hash.Hash) pfState {
	cands := append([]hash.Hash{}, open...)
	ok := true
	for _, m := range cover {
		for _, v := range append(append([]hash.Hash{}, open...), F...) {
			if v == m {
				continue
			}
			d := w.descent(m, v)
			if d.ans != descYes {
				ok = false
				cands = append(cands, d.ends...)
			}
		}
	}
	if ok {
		if st, found := w.membersBinding(p, cover); found {
			return st
		}
	}
	if w.err == nil {
		w.failShallow(cands)
	}
	return pfState{}
}

// derivedMismatch names a derived version that does not recompute (§9.2),
// and the first path in byte order where the roots differ.
type derivedMismatch struct {
	version hash.Hash
	path    string
}

// checkGoingIn is §3.7's check before going in to v: 409 derived_mismatch
// where a computed part does not recompute, and a refusal where the check
// could not finish (§4.4.8's check_computed: 409 derived_mismatch · 502
// incomplete_walk). Only a shallow boundary leaves v unchecked and lets
// going in proceed (§3.7, go's reading of G-16g-3, ruled): a walk that
// failed for any other reason is never a pass.
func (w *pfWalk) checkGoingIn(v hash.Hash, op string) *handler.Response {
	if bad := w.checkHistory(v); bad != nil {
		return derivedMismatchResponse(bad)
	}
	var shallow *shallowHistoryError
	if w.err != nil && !mutPfFailedCheckPasses && !errors.As(w.err, &shallow) {
		return walkFailure(op, w.err)
	}
	return nil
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
	// entries is the configured entries at p for typeNames, in §5.1's
	// order (peerMergeEntries): tried until one decides.
	entries func(p string, typeNames []string) []ownEntry
	// deletion is the configured deletion_resolution at p; false: none.
	deletion func(p string) (string, bool)
	// resolve dispatches the handler at handlerPath (§10.2's request).
	resolve func(p, handlerPath string, base, local, remote hash.Hash) (hash.Hash, ownAnswer)
}

// ownAnswer is what one configured entry does at a path in a peer's own
// resolution (§5.1's Which configuration).
type ownAnswer int

const (
	// ownNext: the entry decides nothing, and the next is tried.
	ownNext ownAnswer = iota
	// ownDecides: the entry binds its result.
	ownDecides
	// ownEnds: a handler the peer does not serve, or whose answer it cannot
	// use. It is not a handler that returns none: no later entry is tried
	// and the path stays open (per-file Am. 14 §23.7).
	ownEnds
)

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
	if !ok || own.entries == nil {
		return hash.Hash{}, false
	}
	rule := w.ruleIn(de.Root)
	marker := types.CanonicalDeletionMarkerHash()
	var puts []tree.Binding
	var unbind []string
	for _, p := range open {
		F := w.frontierFound(p, []hash.Hash{d})
		if w.err != nil {
			return hash.Hash{}, false
		}
		if slices.ContainsFunc(F, func(v hash.Hash) bool { return w.isResolution(v, p) }) {
			continue
		}
		ents, del := w.ownEntities(p, F)
		entries := own.entries(p, w.typesOf(ents))
		if mutOwnPathFirst && len(entries) > 1 && entries[len(entries)-1].path {
			entries = append(entries[len(entries)-1:], entries[:len(entries)-1]...)
		}
		dr, dok := "", false
		if del && own.deletion != nil && !mutOwnHandlerOnly {
			dr, dok = own.deletion(p)
		}
		if mutOwnTypeStops && len(entries) > 1 {
			entries = entries[:1]
		}
		if len(entries) == 0 && dok {
			entries = []ownEntry{{}} // the deletion_resolution alone
		}
		var h hash.Hash
		a := ownNext
		for _, oe := range entries {
			if h, a = w.ownTry(p, F, ents, del, oe, dr, dok, rule, own); a != ownNext || w.err != nil {
				break
			}
		}
		if w.err != nil {
			return hash.Hash{}, false
		}
		if a != ownDecides {
			continue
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

// ownTry is one configured entry's decision at p (§5.1, §9.3): the entity
// or marker it binds and ownDecides; ownNext where it decides nothing, so
// the next entry is tried; ownEnds where its handler is not served or its
// answer cannot be used (§23.7), so none is.
func (w *pfWalk) ownTry(p string, F, ents []hash.Hash, del bool, oe ownEntry, dr string, dok bool, rule *ruleRecord, own pfOwnConfig) (hash.Hash, ownAnswer) {
	switch {
	case oe.strategy == strategyHandler && !dok:
		// §10.2: exactly two entities, both edits, at most one base. A
		// handler handed nothing decides nothing.
		if del || len(ents) != 2 || (mutOwnCountsWrites && len(F) != 2) {
			return hash.Hash{}, ownNext
		}
		B, at := w.perPathBase(p, F)
		if w.err != nil || len(B) > 1 {
			return hash.Hash{}, ownNext
		}
		var b hash.Hash
		if len(B) == 1 {
			b = w.entAt(B[0], p)
		}
		// §23.7: a peer that dispatches no handler serves none.
		h, a := hash.Hash{}, ownEnds
		if own.resolve != nil {
			h, a = own.resolve(p, oe.handlerPath, b, ents[0], ents[1])
		}
		if a == ownEnds && mutOwnUnservedNone {
			a = ownNext
		}
		if a != ownDecides || h.IsZero() {
			return hash.Hash{}, a
		}
		// §23.2: a handler's base at a boundary is a base of one member,
		// and a resolution over it is no answer.
		st := w.resolvedOver(at, pfState{bind: h})
		if w.err != nil || st.bind.IsZero() {
			return hash.Hash{}, ownNext
		}
		return st.bind, ownDecides
	case mutOwnHandlerOnly || (oe.strategy == "" && !dok):
		return hash.Hash{}, ownNext
	}
	// §9.3: a built-in entry decides as the rule record would with it in;
	// §11.5: a delete in F is the peer's own deletion_resolution's, never a
	// handler's.
	call := pfCall{deletion: dr}
	if oe.strategy != "" && oe.strategy != strategyHandler {
		call.strategy = string(oe.strategy)
	}
	ps := w.decide(p, F, call.under(rule, p))
	switch {
	case w.err != nil || ps.record != nil:
		return hash.Hash{}, ownNext
	case !ps.bind.IsZero():
		return ps.bind, ownDecides
	case ps.del:
		return types.CanonicalDeletionMarkerHash(), ownDecides
	}
	return hash.Hash{}, ownNext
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
