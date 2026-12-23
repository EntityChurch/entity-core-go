package tree

import (
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
)

// TrieGet reads the binding of one relative key in the HAMT rooted at root
// (EXTENSION-TREE v4.0 §3.4.2's descent): found is false when the key is not
// bound. A node on the descent that does not resolve is an incomplete walk
// (§3.8 R1), never "not bound": the absence of a node is not an answer.
func TrieGet(cs store.ContentStore, root hash.Hash, relativeKey string) (value hash.Hash, found bool, err error) {
	if root.IsZero() {
		return hash.Hash{}, false, nil
	}
	h := HashKey(relativeKey)
	cur, declaredBy := root, hash.Hash{}
	for level := 0; level <= MaxLevel; level++ {
		node, ok := LoadTrieNode(cs, cur)
		if !ok {
			return hash.Hash{}, false, &IncompleteWalkError{Missing: cur, DeclaredBy: declaredBy}
		}
		p := HashSlice(h, level)
		if !BitmapGet(node.Map, p) {
			return hash.Hash{}, false, nil
		}
		e := node.Data[PopcountBelow(node.Map, p)]
		if !e.IsLink() {
			for _, tup := range e.Bucket {
				if tup.Key == relativeKey {
					return tup.ValueHash, true, nil
				}
			}
			return hash.Hash{}, false, nil
		}
		cur, declaredBy = *e.Link, cur
	}
	return hash.Hash{}, false, nil
}
