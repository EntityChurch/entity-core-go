package main

import (
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/tree"
)

// mustCollectBindings is tree.CollectAllBindings for a test whose store holds
// the whole trie: an incomplete walk there is a broken fixture, not a result.
func mustCollectBindings(cs store.ContentStore, root hash.Hash, prefix string) map[string]hash.Hash {
	b, err := tree.CollectAllBindings(cs, root, prefix)
	if err != nil {
		panic(err)
	}
	return b
}
