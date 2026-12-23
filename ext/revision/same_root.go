package revision

import (
	"context"

	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/tree"
	"go.entitychurch.org/entity-core-go/core/types"
)

// Two heads with one root (FOLLOWING Am. 10 §21.3, DRAFT 1; to fold as
// EXTENSION-REVISION 3.20). Build to §21, not to 3.19's paragraph.
//
// A CROSS-LINK is a version with two or more parents, each of whose root is
// its own. Every other version is a CONTENT version. under(v) is {v} for a
// content version, and for a cross-link the union of its parents' under,
// keeping only the members no other member descends from.
//
// When merge finds the two heads diverged with one root, head goes to X:
// N's one member when N has one, otherwise {root, parents: sorted(N)}, where
// N is the maximal members of under(local) ∪ under(remote). Head moves under
// invariant (2), binding nothing (both versions have one root, so the live
// tree already matches), and the answer is converged_identical naming X.
//
// Why it settles (§21.4): X depends only on the content versions the two
// heads cover, so two peers covering the same ones hold one hash, and a head
// moves only when its cover grows. go minted {local, remote} for every such
// pair, and a stale view gave a new pair every round: the merge storm go
// measured (R-15g-1, B-568). ⛔ Never max(local, remote) either: that drops
// the lower head's content versions from head's ancestry (§21.1).

// coverWalk computes under() over the versions cs holds. A version or a
// parent not held, and an ancestry question a shallow boundary leaves
// unanswered, is shallow: the merge answers 409 shallow_history naming it.
type coverWalk struct {
	cs      store.ContentStore
	memo    map[hash.Hash][]hash.Hash
	shallow hash.Hash
}

// under is §21.3's under(v), maximal members only, sorted.
func (w *coverWalk) under(v hash.Hash) []hash.Hash {
	if got, ok := w.memo[v]; ok {
		return got
	}
	ver, ok := loadVersionFromStore(w.cs, v)
	if !ok {
		w.shallow = v
		return nil
	}
	out := []hash.Hash{v}
	if len(ver.Parents) >= 2 {
		crossLink := true
		for _, p := range ver.Parents {
			pv, ok := loadVersionFromStore(w.cs, p)
			if !ok {
				// The test reads the parents' entries; one not held leaves
				// this version unclassified.
				w.shallow = v
				return nil
			}
			if pv.Root != ver.Root {
				crossLink = false
			}
		}
		if crossLink {
			var all []hash.Hash
			for _, p := range ver.Parents {
				all = append(all, w.under(p)...)
				if !w.shallow.IsZero() {
					return nil
				}
			}
			out = w.maximal(all)
		}
	}
	if w.shallow.IsZero() {
		w.memo[v] = out
	}
	return out
}

// maximal keeps the members of set that no other member descends from,
// deduplicated and sorted (so {root, parents: sorted(N)} is one entity at
// every peer).
func (w *coverWalk) maximal(set []hash.Hash) []hash.Hash {
	uniq := map[hash.Hash]bool{}
	var members []hash.Hash
	for _, m := range set {
		if !uniq[m] {
			uniq[m] = true
			members = append(members, m)
		}
	}
	var out []hash.Hash
	for _, a := range members {
		covered := false
		for _, b := range members {
			if a == b {
				continue
			}
			rel, shallow := checkRelationship(w.cs, a, b)
			if !shallow.IsZero() {
				w.shallow = shallow
				return nil
			}
			if rel == relBehind { // a is an ancestor of b
				covered = true
				break
			}
		}
		if !covered {
			out = append(out, a)
		}
	}
	return tree.SortedParents(out)
}

// sameRootTarget is §21.3 steps 1–2: X and its entry, which is stored only
// when it is a new cross-link (fresh). shallow is set when the cover could
// not be computed from what is held.
func sameRootTarget(cs store.ContentStore, root, local, remote hash.Hash) (x hash.Hash, entry types.RevisionEntryData, fresh bool, shallow hash.Hash) {
	if mutPairMint { // the storm's mint, the scenario set's known-bad K6/K7 (mut_pairmint.go); false in every build without the tag
		entry = types.RevisionEntryData{Root: root, Parents: tree.SortedParents([]hash.Hash{local, remote})}
		e, _ := entry.ToEntity()
		return e.ContentHash, entry, true, hash.Hash{}
	}
	w := &coverWalk{cs: cs, memo: map[hash.Hash][]hash.Hash{}}
	cover := append(w.under(local), w.under(remote)...)
	if !w.shallow.IsZero() {
		return hash.Hash{}, types.RevisionEntryData{}, false, w.shallow
	}
	n := w.maximal(cover)
	if !w.shallow.IsZero() {
		return hash.Hash{}, types.RevisionEntryData{}, false, w.shallow
	}
	if len(n) == 1 {
		return n[0], types.RevisionEntryData{}, false, hash.Hash{}
	}
	entry = types.RevisionEntryData{Root: root, Parents: n}
	e, err := entry.ToEntity()
	if err != nil {
		return hash.Hash{}, types.RevisionEntryData{}, false, hash.Hash{}
	}
	return e.ContentHash, entry, true, hash.Hash{}
}

// mergeSameRoot is §21.3 steps 1–4, for two diverged heads whose roots are
// one. Nothing is bound: the live tree already matches.
func (h *Handler) mergeSameRoot(_ context.Context, hctx *handler.HandlerContext, params types.RevisionMergeParamsData, root, localHead, remoteVersion hash.Hash) (*handler.Response, error) {
	x, entry, fresh, shallow := sameRootTarget(hctx.Store, root, localHead, remoteVersion)
	if !shallow.IsZero() {
		return shallowHistory("merge", shallow), nil
	}
	if x.IsZero() {
		resp, _ := handler.NewErrorResponse(500, "internal_error", "merge: the cross-link entry does not encode")
		return resp, nil
	}
	answer := func() (*handler.Response, error) {
		result := types.RevisionMergeResultData{Status: "converged_identical", Version: x}
		resultEntity, _ := result.ToEntity()
		return &handler.Response{Status: 200, Result: resultEntity}, nil
	}
	dryRun := params.DryRun != nil && *params.DryRun
	if x == localHead || dryRun {
		return answer()
	}
	if fresh {
		e, _ := entry.ToEntity()
		if _, err := hctx.Store.Put(e); err != nil {
			resp, _ := handler.NewErrorResponse(500, "storage_error", "merge: store the cross-link: "+err.Error())
			return resp, nil
		}
	}
	// Invariant (2): the head writer re-checks head is still localHead and
	// moves head and the active branch once; the diff of one root to itself
	// binds nothing.
	stale := func() *handler.Response {
		result := types.RevisionMergeResultData{Status: "stale_local_head_retry"}
		resultEntity, _ := result.ToEntity()
		return &handler.Response{Status: 200, Result: resultEntity}
	}
	var warnings []types.RevisionCascadeWarningData
	if resp := h.transcribe(hctx, params.Prefix, "merge", localHead, x, &warnings, stale); resp != nil {
		return resp, nil
	}
	return answer()
}
