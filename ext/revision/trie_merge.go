package revision

import (
	"context"
	"sort"

	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/tree"
	"go.entitychurch.org/entity-core-go/core/types"
)

// trieMergeBindings performs a three-way merge over three HAMT roots and
// returns flat merged bindings (relative paths, no prefix), deletions,
// and conflicts. Same external contract as before — only the internal
// algorithm shifts to bit-position-aligned bucket walk per EXTENSION-TREE
// v4.0.
//
// Strategy: walk the three tries by combined bitmap position, hash-equality
// early-exit at every (position, all-three-link) site, and at every leaf
// bucket apply the existing per-key three-way merge logic
// (mergeBindingAtPath) which encodes the deletion-vs-modify, deletion-
// marker, and merge-strategy rules.
//
// configPrefix is used only for merge strategy lookup, not for output paths.
func trieMergeBindings(
	ctx context.Context,
	cs store.ContentStore,
	hctx *handler.HandlerContext,
	configPrefix string, override mergeOverride,
	baseRoot, localRoot, remoteRoot hash.Hash,
	localVersion, remoteVersion hash.Hash,
) (merged map[string]hash.Hash, deletions []string, conflicts []types.RevisionConflictData, err error) {
	merged = make(map[string]hash.Hash)
	defer func() {
		if iw, ok := tree.AsIncompleteWalk(err); ok {
			err = iw.WithDeclarer(localRoot, localVersion).WithDeclarer(remoteRoot, remoteVersion)
		}
	}()

	// All three roots equal — entire tree unchanged.
	if baseRoot == localRoot && baseRoot == remoteRoot {
		merged, err = tree.CollectAllBindings(cs, baseRoot, "")
		return
	}

	nodeBase, err := loadOrEmpty(cs, baseRoot)
	if err != nil {
		return nil, nil, nil, err
	}
	nodeLocal, err := loadOrEmpty(cs, localRoot)
	if err != nil {
		return nil, nil, nil, err
	}
	nodeRemote, err := loadOrEmpty(cs, remoteRoot)
	if err != nil {
		return nil, nil, nil, err
	}

	if err := mergeNodes(
		ctx, cs, hctx, configPrefix, override,
		nodeBase, nodeLocal, nodeRemote,
		baseRoot, localRoot, remoteRoot,
		localVersion, remoteVersion,
		merged, &deletions, &conflicts,
	); err != nil {
		return nil, nil, nil, err
	}
	return
}

// loadOrEmpty loads a HAMT node from cs, or returns the canonical empty
// node when the hash is zero (no such side). A non-zero root that does not
// resolve is *tree.IncompleteWalkError (EXTENSION-TREE §3.8 R1): treating
// it as empty made a three-way merge read every binding of that side as
// absent.
func loadOrEmpty(cs store.ContentStore, h hash.Hash) (types.SnapshotNodeData, error) {
	if h.IsZero() {
		return tree.EmptyNode(), nil
	}
	node, ok := tree.LoadTrieNode(cs, h)
	if !ok {
		return types.SnapshotNodeData{}, &tree.IncompleteWalkError{Missing: h}
	}
	return node, nil
}

// mergeNodes recursively merges three HAMT nodes. The bit-position walk
// preserves the early-exit-on-hash-equality property at every recursion
// site and lifts leaf-bucket tuples up into the merged map per the
// per-key merge logic.
func mergeNodes(
	ctx context.Context,
	cs store.ContentStore,
	hctx *handler.HandlerContext,
	configPrefix string, override mergeOverride,
	base, local, remote types.SnapshotNodeData,
	baseHash, localHash, remoteHash hash.Hash,
	localVersion, remoteVersion hash.Hash,
	merged map[string]hash.Hash,
	deletions *[]string,
	conflicts *[]types.RevisionConflictData,
) error {
	combined := tree.BitmapU32(base.Map) | tree.BitmapU32(local.Map) | tree.BitmapU32(remote.Map)
	for combined != 0 {
		p := trailingZeros32(combined)
		combined &^= 1 << uint(p)

		eB, hB := entryAt(base, p)
		eL, hL := entryAt(local, p)
		eR, hR := entryAt(remote, p)

		// Three-way link hash-equality: if every present side is a link
		// and the link hashes match, the whole subtree is identical.
		if eB != nil && eL != nil && eR != nil &&
			eB.IsLink() && eL.IsLink() && eR.IsLink() &&
			*eB.Link == *eL.Link && *eB.Link == *eR.Link {
			child, err := loadDeclared(cs, *eB.Link, baseHash)
			if err != nil {
				return err
			}
			tuples, err := tree.CollectSubtreeTuples(cs, child, *eB.Link)
			if err != nil {
				return err
			}
			for _, t := range tuples {
				merged[t.Key] = t.ValueHash
			}
			continue
		}

		// Mixed shapes or differing links → flatten each side's subtree
		// at this bitmap position into a per-key map; merge per key.
		_, _, _ = hB, hL, hR
		if err := mergeEntries(
			ctx, cs, hctx, configPrefix, override,
			eB, eL, eR,
			baseHash, localHash, remoteHash,
			localVersion, remoteVersion,
			merged, deletions, conflicts,
		); err != nil {
			return err
		}
	}
	return nil
}

// loadDeclared loads the sub-node link declared by the node declaredBy; one
// that does not resolve is *tree.IncompleteWalkError (§3.8 R1/R3).
func loadDeclared(cs store.ContentStore, link, declaredBy hash.Hash) (types.SnapshotNodeData, error) {
	node, ok := tree.LoadTrieNode(cs, link)
	if !ok {
		return types.SnapshotNodeData{}, &tree.IncompleteWalkError{Missing: link, DeclaredBy: declaredBy}
	}
	return node, nil
}

// entryAt returns (entry pointer, hash) for position p in node, or (nil,
// zero) when the bit is clear. The hash is the link target hash for link
// entries; for bucket entries it is zero.
func entryAt(node types.SnapshotNodeData, p int) (*types.NodeEntry, hash.Hash) {
	if !tree.BitmapGet(node.Map, p) {
		return nil, hash.Hash{}
	}
	idx := tree.PopcountBelow(node.Map, p)
	e := node.Data[idx]
	if e.IsLink() {
		return &e, *e.Link
	}
	return &e, hash.Hash{}
}

// mergeEntries pairs up three entries at the same bitmap position and
// applies per-key three-way merge to every key reachable from any side.
//
// When all three present entries are links with matching hashes the
// caller short-circuits before reaching here. When two of three links
// match, we still walk per-key because the third may differ.
func mergeEntries(
	ctx context.Context,
	cs store.ContentStore,
	hctx *handler.HandlerContext,
	configPrefix string, override mergeOverride,
	eB, eL, eR *types.NodeEntry,
	baseHash, localHash, remoteHash hash.Hash,
	localVersion, remoteVersion hash.Hash,
	merged map[string]hash.Hash,
	deletions *[]string,
	conflicts *[]types.RevisionConflictData,
) error {
	tuplesB, err := flattenEntry(cs, eB, baseHash)
	if err != nil {
		return err
	}
	tuplesL, err := flattenEntry(cs, eL, localHash)
	if err != nil {
		return err
	}
	tuplesR, err := flattenEntry(cs, eR, remoteHash)
	if err != nil {
		return err
	}

	allKeys := make(map[string]struct{})
	for k := range tuplesB {
		allKeys[k] = struct{}{}
	}
	for k := range tuplesL {
		allKeys[k] = struct{}{}
	}
	for k := range tuplesR {
		allKeys[k] = struct{}{}
	}

	// Stable per-key iteration (lex) so conflict-list / deletion-list
	// ordering is deterministic across runs.
	keys := make([]string, 0, len(allKeys))
	for k := range allKeys {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	for _, k := range keys {
		bp := ptrIfPresent(tuplesB, k)
		lp := ptrIfPresent(tuplesL, k)
		rp := ptrIfPresent(tuplesR, k)
		mergeBindingAtPath(
			ctx, cs, hctx, k, configPrefix, override,
			bp, lp, rp,
			localVersion, remoteVersion,
			merged, deletions, conflicts,
		)
	}
	return nil
}

// flattenEntry returns every (relative_key → value_hash) tuple reachable
// from entry (held by the node declaredBy), keyed by relative_key. Nil
// entry → empty map. A sub-node that does not resolve is an error (§3.8
// R1): it used to flatten to nothing, which the per-key merge then read as
// that side having no bindings there.
func flattenEntry(cs store.ContentStore, entry *types.NodeEntry, declaredBy hash.Hash) (map[string]hash.Hash, error) {
	out := make(map[string]hash.Hash)
	if entry == nil {
		return out, nil
	}
	if entry.IsBucket() {
		for _, t := range entry.Bucket {
			out[t.Key] = t.ValueHash
		}
		return out, nil
	}
	child, err := loadDeclared(cs, *entry.Link, declaredBy)
	if err != nil {
		return nil, err
	}
	tuples, err := tree.CollectSubtreeTuples(cs, child, *entry.Link)
	if err != nil {
		return nil, err
	}
	for _, t := range tuples {
		out[t.Key] = t.ValueHash
	}
	return out, nil
}

// ptrIfPresent returns a pointer to m[k] if present, else nil.
func ptrIfPresent(m map[string]hash.Hash, k string) *hash.Hash {
	h, ok := m[k]
	if !ok {
		return nil
	}
	return &h
}

// trailingZeros32 returns the lowest set bit index. Caller guarantees u != 0.
func trailingZeros32(u uint32) int {
	for i := 0; i < 32; i++ {
		if u&(1<<uint(i)) != 0 {
			return i
		}
	}
	return 32
}

// mergeBindingAtPath performs the three-way per-key merge that
// previously lived in mergeBindingAtNode (keyed by triePath). Under v4.0
// the relative_key is the full bucket key; there is no per-node path
// accumulation. Semantics are identical to the prior implementation: a
// nil side means "absent" (which today's deletion-vs-modify rules treat
// as "haven't seen yet", not "intentional delete").
func mergeBindingAtPath(
	ctx context.Context,
	cs store.ContentStore,
	hctx *handler.HandlerContext,
	relativeKey, configPrefix string, override mergeOverride,
	bindBase, bindLocal, bindRemote *hash.Hash,
	localVersion, remoteVersion hash.Hash,
	merged map[string]hash.Hash,
	deletions *[]string,
	conflicts *[]types.RevisionConflictData,
) {
	_ = deletions // preserved for signature compatibility with prior callers

	hashBase := hashFromPtr(bindBase)
	hashLocal := hashFromPtr(bindLocal)
	hashRemote := hashFromPtr(bindRemote)

	localChanged := hashLocal != hashBase
	remoteChanged := hashRemote != hashBase

	switch {
	case !localChanged && !remoteChanged:
		if !hashBase.IsZero() {
			merged[relativeKey] = hashBase
		}

	case override.inventsNothing && mutInnerBase && (localChanged || remoteChanged):
		// mut_innerbase: no clean take inside an inner merge (§24.3's row).
		if !hashBase.IsZero() {
			merged[relativeKey] = hashBase
		}

	case !localChanged && remoteChanged:
		if bindRemote != nil {
			merged[relativeKey] = hashRemote
		} else {
			// Remote absent for an entry local+base share. Under write-only
			// semantics this is "remote hasn't received yet," not "delete."
			// Preserve. See the F10 part-6 diagnosis.
			merged[relativeKey] = hashBase
		}

	case localChanged && !remoteChanged:
		if bindLocal != nil {
			merged[relativeKey] = hashLocal
		} else if !hashBase.IsZero() {
			// Local absent for an entry remote+base share. Mirror the
			// preserve-base policy above.
			merged[relativeKey] = hashBase
		}

	default:
		// Both changed.
		if hashLocal == hashRemote {
			merged[relativeKey] = hashLocal
			return
		}

		// FOLLOWING Am. 11 §22.3: the two sides at this path are ordered by
		// their entities, never by the heads' version hashes, which encode
		// the order merges ran in. `low`, the smaller content hash, is
		// `local`; each side keeps its own version. A side that binds
		// nothing ranks after one that binds an entity, so the entity holds
		// the path wherever a conflict is left (the default
		// deletion_resolution's answer for a side that lacks a binding).
		if override.byContent && !mutVersionRank && contentAfter(cs, hashLocal, hashRemote) {
			hashLocal, hashRemote = hashRemote, hashLocal
			bindLocal, bindRemote = bindRemote, bindLocal
			localVersion, remoteVersion = remoteVersion, localVersion
		}

		// A virtual base's inner merge decides nothing (FOLLOWING Am. 13
		// §24.3): where both members changed a path and differ, the inner
		// base's entity, or nothing, and no binding beside it. No strategy,
		// field merge, deletion resolution or handler runs, so every peer
		// computes one virtual base whatever its rule or capability. The
		// one-sided and equal cases above are §24.3's clean take.
		inventNothing := func() {
			if mutBindLow { // go's G-16a-1 repair (mut_bindlow.go); false in every build without the tag
				if bindLocal != nil {
					merged[relativeKey] = hashLocal
				} else {
					delete(merged, relativeKey)
				}
				return
			}
			if hashBase.IsZero() {
				delete(merged, relativeKey)
			} else {
				merged[relativeKey] = hashBase
			}
		}
		if override.inventsNothing && !mutInnerDecides && !mutBindLow {
			inventNothing()
			return
		}

		// Deletion-vs-entity conflict per PROPOSAL-DELETION-MARKERS A.8
		// Amendment 4: if exactly one side is the canonical deletion marker,
		// apply the configured deletion_resolution strategy.
		if result := resolveDeletionVsEntity(
			cs,
			override.deletionStrategyFor(hctx, configPrefix, relativeKey),
			relativeKey, hashLocal, hashRemote, localVersion, remoteVersion,
		); result.HasConflict {
			if override.inventsNothing && len(result.SidecarBindings) > 0 {
				inventNothing()
				return
			}
			merged[relativeKey] = result.ResolvedHash
			for _, sb := range result.SidecarBindings {
				merged[sb.Path] = sb.Hash
			}
			return
		}

		choice := override.strategyFor(hctx, configPrefix, relativeKey, hashLocal, hashRemote)
		var result mergeStrategyResult
		if choice.strategy == strategyKeepBoth && !mutKeepBothMarker &&
			types.IsDeletionMarker(hashLocal) != types.IsDeletionMarker(hashRemote) {
			// §24.4: keep-both never ranks a deletion marker. A delete
			// against an edit (left to the strategy by
			// three-way-fallthrough) binds the edit, with nothing beside it
			// and no conflict: the only content to keep is the edit.
			if types.IsDeletionMarker(hashLocal) {
				merged[relativeKey] = hashRemote
			} else {
				merged[relativeKey] = hashLocal
			}
			return
		}
		if choice.strategy == strategyKeepBoth {
			result = applyKeepBoth(cs, override.keepBoth(), relativeKey, hashBase, hashLocal, hashRemote, localVersion, remoteVersion)
		} else {
			result = applyMergeStrategy(ctx, hctx, cs, choice, relativeKey, hashBase, hashLocal, hashRemote)
		}

		if override.inventsNothing && (!result.resolved || len(result.additionalBindings) > 0) {
			inventNothing()
			return
		}
		if result.resolved {
			merged[relativeKey] = result.hash
			for _, ab := range result.additionalBindings {
				merged[ab.Path] = ab.Hash
			}
		} else {
			// §23.3: an open delete against an edit binds the edit. The
			// conflict's local is the edit and its remote is absent; each
			// version field still names its side's version. A delete reaches
			// here as the deletion marker, which has a content hash, so
			// §22.3's order alone would bind the marker wherever the edit
			// sorts after it.
			if !mutVersionRank && types.IsDeletionMarker(hashLocal) != types.IsDeletionMarker(hashRemote) {
				if types.IsDeletionMarker(hashLocal) {
					hashLocal, hashRemote = hashRemote, hashLocal
					bindLocal = bindRemote
					localVersion, remoteVersion = remoteVersion, localVersion
				}
				bindRemote = nil
			}
			conflict := types.RevisionConflictData{
				Path:          relativeKey,
				Strategy:      string(choice.strategy),
				VersionLocal:  localVersion,
				VersionRemote: remoteVersion,
			}
			if !hashBase.IsZero() {
				conflict.Base = hashBase
			}
			if bindLocal != nil {
				conflict.Local = hashLocal
			}
			if bindRemote != nil {
				conflict.Remote = hashRemote
			}
			*conflicts = append(*conflicts, conflict)

			if bindLocal != nil {
				merged[relativeKey] = hashLocal
			}
		}
	}
}

// contentAfter reports whether l sorts after r in §22.3's order at a path:
// two entities by floor-format content hash as unsigned bytes (contentLess),
// and a side that binds nothing (zero) after any entity.
func contentAfter(cs store.ContentStore, l, r hash.Hash) bool {
	switch {
	case l.IsZero():
		return !r.IsZero()
	case r.IsZero():
		return false
	}
	return contentLess(cs, r, l)
}

// hashFromPtr returns the hash value from a pointer, or zero hash if nil.
func hashFromPtr(p *hash.Hash) hash.Hash {
	if p == nil {
		return hash.Hash{}
	}
	return *p
}
