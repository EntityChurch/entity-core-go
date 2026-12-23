package revision

import (
	"bytes"
	"context"
	"sort"

	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/tree"
	"go.entitychurch.org/entity-core-go/core/types"
)

// resolvedBase is the merge base a merge runs against (FOLLOWING Am. 11
// §22.4): a held version, a virtual base, or the empty trie.
type resolvedBase struct {
	// name is the base version, or the virtual base's name
	// {root, parents: sorted(M)}; zero for independent histories.
	name hash.Hash
	// root is the base's trie root; the empty trie for independent histories.
	root hash.Hash
	// virtual: M had more than one member. The name is content-addressed and
	// computed alike at every peer, but it is not a version this peer holds,
	// and it never becomes a head.
	virtual bool
}

// resolveMergeBase is the merge base of a and b under FOLLOWING Am. 11 §22.4.
// One maximal common ancestor is the base. More than one merge, ordered by
// root, into a virtual base that invents nothing. None is the empty trie. A
// deciding shallow boundary at any depth is *shallowHistoryError.
//
// cs receives the virtual base's trie (a peer MAY store it); a merge that
// will not apply passes its scratch store. The inner merges read no per-call
// field: the virtual base is a function of the DAG and each inner base's rule
// record, so find-ancestor and every merge of one pair of heads name one base.
func resolveMergeBase(ctx context.Context, cs store.ContentStore, hctx *handler.HandlerContext, prefix string, a, b hash.Hash) (resolvedBase, error) {
	r := &baseResolver{ctx: ctx, cs: cs, hctx: hctx, prefix: prefix, memo: map[string]resolvedBase{}}
	ba := mergeBase(cs, a, b)
	return r.from(ba)
}

type baseResolver struct {
	ctx    context.Context
	cs     store.ContentStore
	hctx   *handler.HandlerContext
	prefix string
	// memo holds each virtual base by its sorted members: a criss-cross's
	// inner merges meet the same M more than once.
	memo map[string]resolvedBase
}

func (r *baseResolver) from(ba baseAnswer) (resolvedBase, error) {
	if !ba.shallow.IsZero() {
		return resolvedBase{}, &shallowHistoryError{version: ba.shallow}
	}
	switch len(ba.members) {
	case 0:
		root, err := tree.BuildTrie(r.cs, nil)
		if err != nil {
			return resolvedBase{}, err
		}
		return resolvedBase{root: root}, nil
	case 1:
		v, ok := loadVersionFromStore(r.cs, ba.members[0])
		if !ok {
			return resolvedBase{}, &tree.IncompleteWalkError{Missing: ba.members[0]}
		}
		return resolvedBase{name: ba.members[0], root: v.Root}, nil
	}
	if mutSmallestBase { // the scenario set's known-bad base (mut_smallestbase.go); false in every build without the tag
		v, ok := loadVersionFromStore(r.cs, ba.members[0])
		if !ok {
			return resolvedBase{}, &tree.IncompleteWalkError{Missing: ba.members[0]}
		}
		return resolvedBase{name: ba.members[0], root: v.Root}, nil
	}
	return r.virtual(ba.members)
}

// rootGroup is the members of M that share one root: they count once
// (§22.4), and fold in together, so the running base's ancestry is every
// member folded so far whichever of them a peer would have picked.
type rootGroup struct {
	root    hash.Hash
	members []hash.Hash
}

// virtual folds M (sorted, two or more members) left in root order. The
// running base starts as the first group; each next group merges into it as
// §5 merges two heads, against the base this same rule finds over the DAG
// between the members folded so far and the group, with every choice by
// content (§22.3) and nothing decided (Am. 13 §24.3): where both members
// changed a path and differ, the running base binds the inner base's entity
// there, or nothing; a path one member changed takes the change. Am. 12
// §23.2's whole inner result is withdrawn (mut_innerresult): it holds the
// mesh apart at S5/5 (go -16-d).
func (r *baseResolver) virtual(members []hash.Hash) (resolvedBase, error) {
	key := memoKey(members)
	if rb, ok := r.memo[key]; ok {
		return rb, nil
	}
	byRoot := map[hash.Hash]*rootGroup{}
	var groups []*rootGroup
	for _, m := range members {
		v, ok := loadVersionFromStore(r.cs, m)
		if !ok {
			return resolvedBase{}, &tree.IncompleteWalkError{Missing: m}
		}
		g, ok := byRoot[v.Root]
		if !ok {
			g = &rootGroup{root: v.Root}
			byRoot[v.Root] = g
			groups = append(groups, g)
		}
		g.members = append(g.members, m)
	}
	sort.Slice(groups, func(i, j int) bool { return hashLess(groups[i].root, groups[j].root) })

	folded := append([]hash.Hash(nil), groups[0].members...)
	runningRoot := groups[0].root
	for _, g := range groups[1:] {
		inner, err := r.from(maximalCommon(r.cs, folded, g.members))
		if err != nil {
			return resolvedBase{}, err
		}
		runningName := virtualName(runningRoot, folded)
		groupName := virtualName(g.root, g.members)
		// Am. 13 §24.3: the inner merge decides nothing, so it reads no
		// rule: a clean take needs none, and a path both members changed
		// takes the inner base's entity. Am. 12 §23.2 (bind the whole inner
		// result), 22.4 as built before §24.3 (keep a clean resolution) and
		// go's G-16a-1 repair read the rule, and are kept as mutations
		// (mutations.go).
		override := mergeOverride{inventsNothing: true}
		if mutInnerResult || mutInnerDecides || mutBindLow {
			override, err = overrideFor(r.cs, types.RevisionMergeParamsData{}, inner.name, inner.root,
				map[hash.Hash]hash.Hash{runningName: runningRoot, groupName: g.root})
			if err != nil {
				return resolvedBase{}, err
			}
			override.inventsNothing = !mutInnerResult || mutBindLow
		}
		override.byContent = true
		merged, _, _, err := trieMergeBindings(r.ctx, r.cs, r.hctx, r.prefix, override,
			inner.root, runningRoot, g.root, runningName, groupName)
		if err != nil {
			if iw, ok := tree.AsIncompleteWalk(err); ok {
				err = iw.WithDeclarer(inner.root, inner.name)
			}
			return resolvedBase{}, err
		}
		bindings := make([]tree.Binding, 0, len(merged))
		for p, h := range merged {
			if !h.IsZero() {
				bindings = append(bindings, tree.Binding{Path: p, Hash: h})
			}
		}
		if runningRoot, err = tree.BuildTrie(r.cs, bindings); err != nil {
			return resolvedBase{}, err
		}
		folded = append(folded, g.members...)
	}
	rb := resolvedBase{name: virtualName(runningRoot, members), root: runningRoot, virtual: true}
	r.memo[key] = rb
	return rb, nil
}

// virtualName is the content-addressed name of {root, parents: sorted(ms)}:
// a version entry every peer computes alike (§22.4), stored by nobody. A
// single member names itself.
func virtualName(root hash.Hash, ms []hash.Hash) hash.Hash {
	if len(ms) == 1 {
		return ms[0]
	}
	ent, err := types.RevisionEntryData{Root: root, Parents: tree.SortedParents(ms)}.ToEntity()
	if err != nil {
		return hash.Hash{}
	}
	return ent.ContentHash
}

func memoKey(ms []hash.Hash) string {
	var b bytes.Buffer
	for _, m := range tree.SortedParents(ms) {
		b.Write(m.Bytes())
	}
	return b.String()
}
