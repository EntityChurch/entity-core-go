package revision

import (
	"sort"
	"strings"

	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/tree"
	"go.entitychurch.org/entity-core-go/core/types"
)

// Picks under the per-file merge (DRAFT 10 §18.3). cherry-pick and revert
// mint a version whose one parent is the local head: a writing version, and
// every binding it makes that differs from the head is the caller's write.
// Nothing a pick reads is concurrent with anything, so it computes no
// conflict, binds no record and writes no kept copy, and the peer-local store
// 3.21 wrote is retired (§6.1). Where it would write a path the caller has to
// decide, the caller's per-call strategy decides, or the pick writes nothing
// and answers `undecided`. It reads no rule record and runs no handler.

// pickStrategies are the only values a pick admits (§18.3).
var pickStrategies = map[string]bool{
	string(strategySourceWins): true,
	string(strategyTargetWins): true,
}

// pfPickStrategy refuses a strategy a pick does not admit, as merge refuses
// one it does not (400 invalid_strategy). Nil when there is none.
func pfPickStrategy(s string) *handler.Response {
	if s == "" || pickStrategies[s] {
		return nil
	}
	resp, _ := handler.NewErrorResponse(400, "invalid_strategy",
		"a pick admits strategy source-wins or target-wins, not "+s)
	return resp
}

// pfPickRoot is the root of a pick's version over the local head's root: the
// change from base to theirs, applied (for cherry-pick, base is the picked
// version's parent and theirs the picked version; for revert, the reverse).
//
// A path needs the caller's decision when the pick would write it and the
// local head either has written it since base, to something other than what
// the pick would bind, or holds an open conflict there: writing it would
// write the unit and close the conflict (§4), and a pick closes nothing it was
// not asked to. source-wins binds what the pick applies; target-wins leaves
// the head's binding, and an open conflict there stays open. With no
// strategy, every such path is returned and root is zero: the pick writes
// nothing.
//
// Records and kept copies are not the pick's to carry: the version's records
// are its parent's, less those of the units it writes (writerRecords, §4's
// writer rule), and a record or copy the picked change made is not applied.
// A copy is a unit's only while it binds the frontier entity its name was made
// from (§18.1): an edited copy is an ordinary file, and a change to it is
// applied like any other (py SA-PY-190). A unit the pick writes in the head is
// closed, and its kept copies end with it, as an asked merge's do (§11.3,
// PF-ASKED-COPIES; rust PF-PICK-COPIES).
func pfPickRoot(cs store.ContentStore, base, theirs, local hash.Hash, strategy string, writtenSince map[string]bool) (root hash.Hash, undecided []string, err error) {
	added, removed, changed, err := tree.TrieChanges(cs, base, theirs)
	if err != nil {
		return hash.Hash{}, nil, err
	}
	paths := make([]string, 0, len(added)+len(removed)+len(changed))
	for q := range added {
		paths = append(paths, q)
	}
	for q := range removed {
		paths = append(paths, q)
	}
	for q := range changed {
		paths = append(paths, q)
	}
	sort.Strings(paths)

	w := newPfWalk(cs, nil)
	writes := map[string]hash.Hash{}
	for _, q := range paths {
		if strings.HasPrefix(q, conflictsDir) {
			continue
		}
		if w.isUnitCopy(base, q) || w.isUnitCopy(theirs, q) {
			continue
		}
		b, t := w.at(base, q), w.at(theirs, q)
		if b == t {
			continue // a marker against an absence: no change
		}
		l := w.at(local, q)
		if l == t {
			continue // the head already binds it: nothing to write
		}
		if l != b || writtenSince[q] || (!mutPfPickOpenBlind && w.record(local, q) != nil) {
			switch strategy {
			case string(strategySourceWins):
				writes[q] = t
			case string(strategyTargetWins):
			default:
				undecided = append(undecided, q)
			}
			continue
		}
		writes[q] = t
	}
	if w.err != nil {
		return hash.Hash{}, nil, w.err
	}
	if len(undecided) > 0 {
		return hash.Hash{}, undecided, nil
	}

	bindings, err := tree.CollectAllBindings(cs, local, "")
	if err != nil {
		return hash.Hash{}, nil, err
	}
	if !mutPfPickKeepsCopies {
		for q := range writes {
			if u := w.unitOf(local, q); u != nil && u.path == q && w.record(local, q) != nil {
				for _, c := range u.members {
					if c != q && c != conflictsDir+q {
						delete(bindings, c)
					}
				}
			}
		}
		if w.err != nil {
			return hash.Hash{}, nil, w.err
		}
	}
	marker := types.CanonicalDeletionMarkerHash()
	for q, t := range writes {
		if t.IsZero() {
			if _, bound := bindings[q]; bound {
				bindings[q] = marker
			}
			continue
		}
		bindings[q] = t
	}
	if _, err := cs.Put(types.CanonicalDeletionMarker()); err != nil {
		return hash.Hash{}, nil, err
	}
	out := make([]tree.Binding, 0, len(bindings))
	for q, h := range bindings {
		out = append(out, tree.Binding{Path: q, Hash: h})
	}
	root, err = tree.BuildTrie(cs, out)
	if err != nil {
		return hash.Hash{}, nil, err
	}
	root, _, _, err = writerRecords(cs, local, root)
	return root, nil, err
}

// pfPick is the act: compute the pick's root, and either answer undecided,
// mint nothing (§19.5), or mint the one version and transcribe it (H-11). It
// returns the version (zero when nothing was minted), whether the answer is
// undecided and the paths it may name (possibly none, §19.4), or a response
// that ends the operation.
func (h *Handler) pfPick(hctx *handler.HandlerContext, prefix, op string, base, theirs, localHead, localRoot hash.Hash, strategy string, warnings *[]types.RevisionCascadeWarningData, stale func() *handler.Response) (v hash.Hash, undecided bool, conflicts []string, resp *handler.Response) {
	var since map[string]bool
	if mutPfPickHistoryWalk {
		since = pfWrittenSince(hctx.Store, localHead, base)
	}
	root, open, err := pfPickRoot(hctx.Store, base, theirs, localRoot, strategy, since)
	if err != nil {
		if _, ok := tree.AsIncompleteWalk(err); ok {
			return hash.Hash{}, false, nil, walkFailure(op, err)
		}
		resp, _ := handler.NewErrorResponse(500, "internal_error", op+": "+err.Error())
		return hash.Hash{}, false, nil, resp
	}
	if len(open) > 0 {
		// DRAFT 11 §19.4: name only what the principal may read, by the
		// one per-path predicate status counts with; the peer's own act
		// names every path. All unreadable is still undecided, with no
		// conflicts.
		rd := newPathReader(hctx, prefix)
		var readable []string
		for _, q := range open {
			if mutPfUndecidedNamesAll || rd.mayRead(q) {
				readable = append(readable, q)
			}
		}
		return hash.Hash{}, true, readable, nil
	}
	if root == localRoot && !mutPfPickMintsEmpty {
		// DRAFT 11 §19.5: a pick that writes no path mints nothing; the
		// head stays where it is and the answer carries no version.
		return hash.Hash{}, false, nil, nil
	}
	ver, err := types.RevisionEntryData{Root: root, Parents: []hash.Hash{localHead}}.ToEntity()
	if err != nil {
		resp, _ := handler.NewErrorResponse(500, "internal_error", op+": "+err.Error())
		return hash.Hash{}, false, nil, resp
	}
	v, err = hctx.Store.Put(ver)
	if err != nil {
		resp, _ := handler.NewErrorResponse(500, "storage_error", op+": "+err.Error())
		return hash.Hash{}, false, nil, resp
	}
	if resp := h.transcribe(hctx, prefix, op, localHead, v, warnings, stale); resp != nil {
		return hash.Hash{}, false, nil, resp
	}
	return v, false, nil, nil
}

// pfWrittenSince is the mutation mut_pfpickhistorywalk's reading of §18.3
// before DRAFT 11 §19.1: the paths the local head's first-parent chain wrote
// since a version, other than the head itself, whose root is base. Never read
// by the default build.
func pfWrittenSince(cs store.ContentStore, head, base hash.Hash) map[string]bool {
	since := map[string]bool{}
	v := head
	for range 1000 {
		ve, ok := loadVersionFromStore(cs, v)
		if !ok || (v != head && ve.Root == base) || len(ve.Parents) == 0 {
			break
		}
		pe, ok := loadVersionFromStore(cs, ve.Parents[0])
		if !ok {
			break
		}
		added, removed, changed, err := tree.TrieChanges(cs, pe.Root, ve.Root)
		if err != nil {
			break
		}
		for q := range added {
			since[q] = true
		}
		for q := range removed {
			since[q] = true
		}
		for q := range changed {
			since[q] = true
		}
		v = ve.Parents[0]
	}
	return since
}
