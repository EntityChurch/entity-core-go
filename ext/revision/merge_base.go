package revision

import (
	"bytes"

	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/tree"
	"go.entitychurch.org/entity-core-go/core/types"
)

// hashLess orders two hashes as unsigned bytes, the order FOLLOWING R-3 names
// for every choice among versions (§3.3, §11.3, §12.1).
func hashLess(a, b hash.Hash) bool {
	return bytes.Compare(a.Bytes(), b.Bytes()) < 0
}

// smallestHash is the member of set that sorts first as unsigned bytes; zero
// for an empty set.
func smallestHash(set map[hash.Hash]bool) hash.Hash {
	var best hash.Hash
	for h := range set {
		if best.IsZero() || hashLess(h, best) {
			best = h
		}
	}
	return best
}

// heldAncestry is head and every version reachable from it through held
// versions, with the boundaries the walk reached: held versions whose parents
// are not all held (FOLLOWING Am. 2 §12.1). A head that is not held is itself
// the boundary, and has no ancestry.
func heldAncestry(cs store.ContentStore, head hash.Hash) (anc, boundaries map[hash.Hash]bool) {
	anc = make(map[hash.Hash]bool)
	boundaries = make(map[hash.Hash]bool)
	if _, ok := loadVersionFromStore(cs, head); !ok {
		boundaries[head] = true
		return anc, boundaries
	}
	anc[head] = true
	queue := []hash.Hash{head}
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		v, _ := loadVersionFromStore(cs, cur)
		for _, p := range v.Parents {
			if p.IsZero() {
				continue
			}
			if _, ok := loadVersionFromStore(cs, p); !ok {
				boundaries[cur] = true
				continue
			}
			if !anc[p] {
				anc[p] = true
				queue = append(queue, p)
			}
		}
	}
	return anc, boundaries
}

// baseAnswer is what the merge base walk found for two heads.
type baseAnswer struct {
	// members is §3.3's M, the maximal common ancestors, sorted as unsigned
	// bytes. Empty, with shallow zero, means the two histories share no
	// version. One member is the merge base; more than one merge into a
	// virtual base (FOLLOWING Am. 11 §22.4, resolveMergeBase).
	members []hash.Hash
	// shallow, when non-zero, means there is no answer: the walk reached a
	// shallow boundary that decides (§12.1), and shallow is the smallest
	// deciding boundary — §11.3's `version`.
	shallow hash.Hash
}

// mergeBase is FOLLOWING R-3 (§3.3, as Amendments 1 and 2 rule it) for two
// heads: maximalCommon of {a} and {b}.
func mergeBase(cs store.ContentStore, a, b hash.Hash) baseAnswer {
	if a == b {
		if _, ok := loadVersionFromStore(cs, a); !ok {
			return baseAnswer{shallow: a}
		}
		return baseAnswer{members: []hash.Hash{a}}
	}
	return maximalCommon(cs, []hash.Hash{a}, []hash.Hash{b})
}

// maximalCommon is §3.3's M for two sides, each a set of versions read as
// one: a head, or a virtual version whose ancestry is the union of its
// members' (FOLLOWING Am. 11 §22.4, the inner merge's base "found by this
// same rule over the DAG").
//
// C is every version that is an ancestor of both sides (a side's own
// members included), M the members of C that are an ancestor of no other
// member. No walk order enters the answer: the old bidirectional BFS
// returned whichever common ancestor it met first, so two kernels — or one
// kernel walking twice from swapped sides — could merge one pair of heads
// against two bases.
//
// Where history is not held there may be no answer (§12.1). A boundary is a
// version the walk reached whose parents are not all held. A boundary decides
// when it is outside C (it lies on a path from a head that has not reached C),
// or when it is in C and some member of M is neither it nor a held descendant
// of it: the versions behind it could make one member of M an ancestor of
// another. A boundary below every member of M decides nothing. Where any
// boundary decides, the answer is the smallest deciding one, and the caller
// answers 409 shallow_history naming it.
func maximalCommon(cs store.ContentStore, as, bs []hash.Hash) baseAnswer {
	ancA, bndA := heldAncestryOf(cs, as)
	ancB, bndB := heldAncestryOf(cs, bs)

	common := make(map[hash.Hash]bool)
	for h := range ancA {
		if ancB[h] {
			common[h] = true
		}
	}

	// below: every strict ancestor of a member of C. Each is itself in C.
	below := make(map[hash.Hash]bool)
	var queue []hash.Hash
	for c := range common {
		v, _ := loadVersionFromStore(cs, c)
		queue = append(queue, v.Parents...)
	}
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		if cur.IsZero() || below[cur] || !common[cur] {
			continue
		}
		below[cur] = true
		v, _ := loadVersionFromStore(cs, cur)
		queue = append(queue, v.Parents...)
	}
	maximal := make(map[hash.Hash]bool)
	for c := range common {
		if !below[c] {
			maximal[c] = true
		}
	}

	deciding := make(map[hash.Hash]bool)
	ancestryOf := make(map[hash.Hash]map[hash.Hash]bool)
	for _, bnd := range []map[hash.Hash]bool{bndA, bndB} {
		for x := range bnd {
			if !common[x] {
				deciding[x] = true
				continue
			}
			for m := range maximal {
				if m == x {
					continue
				}
				am, ok := ancestryOf[m]
				if !ok {
					am, _ = heldAncestry(cs, m)
					ancestryOf[m] = am
				}
				if !am[x] {
					deciding[x] = true
					break
				}
			}
		}
	}
	if len(deciding) > 0 {
		return baseAnswer{shallow: smallestHash(deciding)}
	}
	members := make([]hash.Hash, 0, len(maximal))
	for m := range maximal {
		members = append(members, m)
	}
	return baseAnswer{members: tree.SortedParents(members)}
}

// heldAncestryOf is heldAncestry over a set of versions read as one.
func heldAncestryOf(cs store.ContentStore, heads []hash.Hash) (anc, boundaries map[hash.Hash]bool) {
	if len(heads) == 1 {
		return heldAncestry(cs, heads[0])
	}
	anc = make(map[hash.Hash]bool)
	boundaries = make(map[hash.Hash]bool)
	for _, h := range heads {
		a, b := heldAncestry(cs, h)
		for x := range a {
			anc[x] = true
		}
		for x := range b {
			boundaries[x] = true
		}
	}
	return anc, boundaries
}

// Relationships check_relationship answers (EXTENSION-REVISION §3.4).
const (
	relInSync   = "in_sync"
	relBehind   = "behind"
	relAhead    = "ahead"
	relDiverged = "diverged"
)

// findVersion walks from `from` through held versions looking for target. It
// reports whether it found it and, when it did not, the boundaries it reached.
func findVersion(cs store.ContentStore, target, from hash.Hash) (found bool, boundaries map[hash.Hash]bool) {
	boundaries = make(map[hash.Hash]bool)
	if target == from {
		return true, boundaries
	}
	if _, ok := loadVersionFromStore(cs, from); !ok {
		boundaries[from] = true
		return false, boundaries
	}
	visited := map[hash.Hash]bool{from: true}
	queue := []hash.Hash{from}
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		v, _ := loadVersionFromStore(cs, cur)
		for _, p := range v.Parents {
			if p.IsZero() {
				continue
			}
			if p == target {
				return true, boundaries
			}
			if _, ok := loadVersionFromStore(cs, p); !ok {
				boundaries[cur] = true
				continue
			}
			if !visited[p] {
				visited[p] = true
				queue = append(queue, p)
			}
		}
	}
	return false, boundaries
}

// checkRelationship is §3.4's check_relationship as FOLLOWING Am. 4 §14.1
// and Am. 6 §16.2 rule it. in_sync, behind and ahead are found: a walk reached
// the other head, and nothing it did not reach can undo that, so a found
// answer is never refused. diverged is an absence — neither walk reached the
// other head — and is an answer only when the walks were complete for that
// question: every version either walk reached whose parents are not all held
// was reached by both. A boundary both walks reached is an ancestor of both
// heads, and a head behind it would be its own ancestor, so it hides neither
// head (§16.2). Otherwise there is no answer: shallow is the smallest boundary
// reached by exactly one walk, and the operation that asked answers 409
// shallow_history naming it. Two heads with no common ancestor are diverged,
// from a complete walk.
func checkRelationship(cs store.ContentStore, local, remote hash.Hash) (rel string, shallow hash.Hash) {
	switch {
	case local == remote:
		return relInSync, hash.Hash{}
	case local.IsZero():
		return relBehind, hash.Hash{}
	case remote.IsZero():
		return relAhead, hash.Hash{}
	}
	if perFile && !mutPfRelAncestry {
		if rel, ok := relationshipByCover(cs, local, remote); ok {
			return rel, hash.Hash{}
		}
	}
	foundLocal, bndR := findVersion(cs, local, remote)
	if foundLocal {
		return relBehind, hash.Hash{}
	}
	foundRemote, bndL := findVersion(cs, remote, local)
	if foundRemote {
		return relAhead, hash.Hash{}
	}
	oneWalk := make(map[hash.Hash]bool)
	for x := range bndR {
		if !bndL[x] {
			oneWalk[x] = true
		}
	}
	for x := range bndL {
		if !bndR[x] {
			oneWalk[x] = true
		}
	}
	if len(oneWalk) > 0 {
		return "", smallestHash(oneWalk)
	}
	return relDiverged, hash.Hash{}
}

// relationshipByCover is per-file DRAFT 5 §12.4's relationship where either
// head is a derived version: v is at or behind h when every member of v's
// cover is h or an ancestor of h. A derived version's parents are its cover
// (§10.4), so it is no ancestor of the derived version that replaces it, and
// by ancestry a remote at D1 = {A, B} would be diverged from a local at
// D2 = {A, B, C}. A writing version's cover is itself: between two writing
// versions this is ancestry, and it answers nothing (ok false), leaving the
// question to the walk below, as does a cover not found (diverged or shallow).
func relationshipByCover(cs store.ContentStore, local, remote hash.Hash) (string, bool) {
	lc, ld := coverOf(cs, local)
	rc, rd := coverOf(cs, remote)
	if !ld && !rd {
		return "", false
	}
	atOrBehind := func(cover []hash.Hash, h hash.Hash) bool {
		for _, m := range cover {
			if found, _ := findVersion(cs, m, h); !found {
				return false
			}
		}
		return true
	}
	switch {
	case atOrBehind(lc, remote):
		return relBehind, true
	case atOrBehind(rc, local):
		return relAhead, true
	}
	return "", false
}

// coverOf is v's cover and whether v is derived: a derived version's parents,
// otherwise v itself. A version not held is its own cover.
func coverOf(cs store.ContentStore, v hash.Hash) ([]hash.Hash, bool) {
	if e, ok := loadVersionFromStore(cs, v); ok && e.Derived && len(e.Parents) > 0 {
		return e.Parents, true
	}
	return []hash.Hash{v}, false
}

// Relationship is §3.4's check_relationship over the versions cs holds, for a
// caller outside this handler (APP-CONVENTION-REPOS §3.2.1's descent check):
// rel is one of "in_sync", "behind" (local is an ancestor of remote),
// "ahead" or "diverged"; an empty rel is no answer, and shallow names the
// boundary to fetch past before asking again.
func Relationship(cs store.ContentStore, local, remote hash.Hash) (rel string, shallow hash.Hash) {
	return checkRelationship(cs, local, remote)
}

// shallowHistory is the answer of an operation whose walk had no answer
// across a shallow boundary (FOLLOWING R-3 §3.3, §11.3, §12.1, §14.1):
// 409 shallow_history, carrying `version`, the version whose parents are not
// held.
func shallowHistory(op string, version hash.Hash) *handler.Response {
	resp, _ := handler.NewErrorResponse(409, "shallow_history", op+": the history is not held past "+version.String())
	ed, err := types.ErrorDataFromEntity(resp.Result)
	if err != nil {
		return resp
	}
	ed.Version = version
	if ent, err := ed.ToEntity(); err == nil {
		resp.Result = ent
	}
	return resp
}

// shallowVersion is the `version` a 409 shallow_history carries; ok is false
// for any other answer.
func shallowVersion(resp *handler.Response) (hash.Hash, bool) {
	if resp == nil || resp.Status != 409 {
		return hash.Hash{}, false
	}
	ed, err := types.ErrorDataFromEntity(resp.Result)
	if err != nil || ed.Code != "shallow_history" || ed.Version.IsZero() {
		return hash.Hash{}, false
	}
	return ed.Version, true
}

// shallowHistoryError carries a 409 shallow_history's `version` out of a
// function that answers with an error.
type shallowHistoryError struct{ version hash.Hash }

func (e *shallowHistoryError) Error() string {
	return "shallow_history: the history is not held past " + e.version.String()
}
