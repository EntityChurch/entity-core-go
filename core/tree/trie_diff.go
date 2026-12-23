package tree

import (
	"math/bits"

	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// TrieDiff computes the diff between two HAMT roots per EXTENSION-TREE
// v4.0 §4.3. Walks both tries in parallel by bitmap position, hash-
// equality early-exits at every node (entire subtree identical), and
// emits (added, removed, changed) per leaf-bucket tuple.
//
// Returns:
//   - added:     keys in B but not A, mapped to B's value_hash
//   - removed:   keys in A but not B, mapped to A's value_hash
//   - changed:   keys in both with different value_hash
//   - unchanged: count of identical-hash bindings
//   - err:       *IncompleteWalkError when a node the diff needed — a
//     non-zero root included — did not resolve (§3.8 R1, the `null`
//     branches of §4.3's walk_entry_collect and count_leaf_bindings).
//     The maps are then nil: there is no shorter answer.
//
// A zero root is the empty trie.
//
// Cost: O(tree), not O(changes). The hash-equality early-exit skips
// diffing an identical subtree, but counting `unchanged` walks it to its
// leaves: one changed binding in 20,000 reads ~1,200 nodes
// (TestTrieChanges_ReadsTheChangeNotTheTree). A caller that does not read
// the count wants TrieChanges, which reads ~log_32(N).
func TrieDiff(cs store.ContentStore, rootA, rootB hash.Hash) (
	added map[string]hash.Hash,
	removed map[string]hash.Hash,
	changed map[string]types.DiffChangeData,
	unchanged uint64,
	err error,
) {
	added = make(map[string]hash.Hash)
	removed = make(map[string]hash.Hash)
	changed = make(map[string]types.DiffChangeData)

	fail := func(e error) (map[string]hash.Hash, map[string]hash.Hash, map[string]types.DiffChangeData, uint64, error) {
		return nil, nil, nil, 0, e
	}

	// Root-level hash equality short-circuit: identical tries.
	if rootA == rootB {
		if err := walkRoot(cs, rootA, func(types.BucketTuple) { unchanged++ }); err != nil {
			return fail(err)
		}
		return
	}

	switch {
	case rootA.IsZero():
		if err := walkRoot(cs, rootB, func(t types.BucketTuple) { added[t.Key] = t.ValueHash }); err != nil {
			return fail(err)
		}
		return
	case rootB.IsZero():
		if err := walkRoot(cs, rootA, func(t types.BucketTuple) { removed[t.Key] = t.ValueHash }); err != nil {
			return fail(err)
		}
		return
	}

	nodeA, err := loadDeclared(cs, rootA, hash.Hash{})
	if err != nil {
		return fail(err)
	}
	nodeB, err := loadDeclared(cs, rootB, hash.Hash{})
	if err != nil {
		return fail(err)
	}

	if err := diffNodes(cs, nodeA, nodeB, rootA, rootB, added, removed, changed, &unchanged); err != nil {
		return fail(err)
	}
	return
}

// TrieChanges is TrieDiff without the count of unchanged bindings: a
// subtree whose link is identical on both sides is skipped without being
// read. TrieDiff's count walks every such subtree to its leaves, so its cost
// is the size of the tree, not of the change; TrieChanges' is O(changes).
// A node the changes need that does not resolve still fails it (§3.8 R1); a
// node only inside an identical subtree is not read.
func TrieChanges(cs store.ContentStore, rootA, rootB hash.Hash) (
	added map[string]hash.Hash,
	removed map[string]hash.Hash,
	changed map[string]types.DiffChangeData,
	err error,
) {
	if rootA == rootB {
		return map[string]hash.Hash{}, map[string]hash.Hash{}, map[string]types.DiffChangeData{}, nil
	}
	if rootA.IsZero() || rootB.IsZero() {
		added, removed, changed, _, err = TrieDiff(cs, rootA, rootB)
		return
	}
	nodeA, err := loadDeclared(cs, rootA, hash.Hash{})
	if err != nil {
		return nil, nil, nil, err
	}
	nodeB, err := loadDeclared(cs, rootB, hash.Hash{})
	if err != nil {
		return nil, nil, nil, err
	}
	added, removed, changed = map[string]hash.Hash{}, map[string]hash.Hash{}, map[string]types.DiffChangeData{}
	if err := diffNodes(cs, nodeA, nodeB, rootA, rootB, added, removed, changed, nil); err != nil {
		return nil, nil, nil, err
	}
	return
}

// diffNodes walks two HAMT nodes in parallel by combined bitmap position.
// hashA and hashB are the nodes' own hashes: the declaring hash of every
// link either holds (§3.8 R3). Per spec §4.3:
//
//   - position only in A → emit removed for all tuples reachable from A's entry
//   - position only in B → emit added for all tuples reachable from B's entry
//   - both buckets → merge-walk by key
//   - both links → hash-equality short-circuit; otherwise recurse
//   - bucket vs link → flatten the link side and merge against the bucket
func diffNodes(
	cs store.ContentStore,
	a, b types.SnapshotNodeData,
	hashA, hashB hash.Hash,
	added map[string]hash.Hash,
	removed map[string]hash.Hash,
	changed map[string]types.DiffChangeData,
	unchanged *uint64,
) error {
	combined := BitmapU32(a.Map) | BitmapU32(b.Map)
	for combined != 0 {
		p := bits.TrailingZeros32(combined)
		combined &^= 1 << uint(p)

		hasA := BitmapGet(a.Map, p)
		hasB := BitmapGet(b.Map, p)

		var err error
		switch {
		case hasA && !hasB:
			err = collectEntryAs(cs, a.Data[PopcountBelow(a.Map, p)], hashA, removed)
		case !hasA && hasB:
			err = collectEntryAs(cs, b.Data[PopcountBelow(b.Map, p)], hashB, added)
		default:
			entryA := a.Data[PopcountBelow(a.Map, p)]
			entryB := b.Data[PopcountBelow(b.Map, p)]
			err = diffEntries(cs, entryA, entryB, hashA, hashB, added, removed, changed, unchanged)
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// diffEntries compares two entries at the same bitmap position. The four
// shape combinations (bucket/bucket, link/link, bucket/link, link/bucket)
// are all covered. A link that does not resolve fails the diff; it does
// not shorten it (§3.8 R1).
func diffEntries(
	cs store.ContentStore,
	entryA, entryB types.NodeEntry,
	hashA, hashB hash.Hash,
	added map[string]hash.Hash,
	removed map[string]hash.Hash,
	changed map[string]types.DiffChangeData,
	unchanged *uint64,
) error {
	switch {
	case entryA.IsBucket() && entryB.IsBucket():
		diffBuckets(entryA.Bucket, entryB.Bucket, added, removed, changed, unchanged)
		return nil

	case entryA.IsLink() && entryB.IsLink():
		// Hash equality → entire subtree identical, count and skip.
		if *entryA.Link == *entryB.Link {
			if unchanged == nil { // TrieChanges: nothing to count, nothing to read
				return nil
			}
			child, err := loadDeclared(cs, *entryA.Link, hashA)
			if err != nil {
				return err
			}
			n, err := BranchSize(cs, child, *entryA.Link)
			if err != nil {
				return err
			}
			*unchanged += uint64(n)
			return nil
		}
		childA, err := loadDeclared(cs, *entryA.Link, hashA)
		if err != nil {
			return err
		}
		childB, err := loadDeclared(cs, *entryB.Link, hashB)
		if err != nil {
			return err
		}
		return diffNodes(cs, childA, childB, *entryA.Link, *entryB.Link, added, removed, changed, unchanged)

	case entryA.IsBucket() && entryB.IsLink():
		// Flatten the link side's subtree into a virtual bucket and merge.
		bindingsB, err := flattenLink(cs, *entryB.Link, hashB)
		if err != nil {
			return err
		}
		diffBuckets(entryA.Bucket, bindingsB, added, removed, changed, unchanged)
		return nil

	default: // link vs bucket
		bindingsA, err := flattenLink(cs, *entryA.Link, hashA)
		if err != nil {
			return err
		}
		diffBuckets(bindingsA, entryB.Bucket, added, removed, changed, unchanged)
		return nil
	}
}

// flattenLink loads the sub-node link (declared by declaredBy) and returns
// its lex-sorted tuples.
func flattenLink(cs store.ContentStore, link, declaredBy hash.Hash) ([]types.BucketTuple, error) {
	child, err := loadDeclared(cs, link, declaredBy)
	if err != nil {
		return nil, err
	}
	return CollectSubtreeTuples(cs, child, link)
}

// diffBuckets merge-walks two lex-sorted bucket slices.
func diffBuckets(
	bucketA, bucketB []types.BucketTuple,
	added map[string]hash.Hash,
	removed map[string]hash.Hash,
	changed map[string]types.DiffChangeData,
	unchanged *uint64,
) {
	i, j := 0, 0
	for i < len(bucketA) && j < len(bucketB) {
		switch {
		case bucketA[i].Key < bucketB[j].Key:
			removed[bucketA[i].Key] = bucketA[i].ValueHash
			i++
		case bucketA[i].Key > bucketB[j].Key:
			added[bucketB[j].Key] = bucketB[j].ValueHash
			j++
		default:
			if bucketA[i].ValueHash == bucketB[j].ValueHash {
				if unchanged != nil {
					*unchanged++
				}
			} else {
				changed[bucketA[i].Key] = types.DiffChangeData{
					BaseHash:   bucketA[i].ValueHash,
					TargetHash: bucketB[j].ValueHash,
				}
			}
			i++
			j++
		}
	}
	for ; i < len(bucketA); i++ {
		removed[bucketA[i].Key] = bucketA[i].ValueHash
	}
	for ; j < len(bucketB); j++ {
		added[bucketB[j].Key] = bucketB[j].ValueHash
	}
}

// collectEntryAs flattens every (key, value_hash) reachable from entry
// (held by the node declaredBy) into out (keyed by relative_key). Used
// when a bitmap position is present in only one side of a diff: the whole
// subtree is added or removed.
func collectEntryAs(cs store.ContentStore, entry types.NodeEntry, declaredBy hash.Hash, out map[string]hash.Hash) error {
	if entry.IsBucket() {
		for _, t := range entry.Bucket {
			out[t.Key] = t.ValueHash
		}
		return nil
	}
	tuples, err := flattenLink(cs, *entry.Link, declaredBy)
	if err != nil {
		return err
	}
	for _, t := range tuples {
		out[t.Key] = t.ValueHash
	}
	return nil
}
