package revision

import (
	"context"

	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/tree"
	"go.entitychurch.org/entity-core-go/core/types"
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

// mustTrieDiff is tree.TrieDiff over a complete fixture store.
func mustTrieDiff(cs store.ContentStore, a, b hash.Hash) (map[string]hash.Hash, map[string]hash.Hash, map[string]types.DiffChangeData, uint64) {
	added, removed, changed, unchanged, err := tree.TrieDiff(cs, a, b)
	if err != nil {
		panic(err)
	}
	return added, removed, changed, unchanged
}

// mustTrieMerge is trieMergeBindings over a complete fixture store.
func mustTrieMerge(
	ctx context.Context,
	cs store.ContentStore,
	hctx *handler.HandlerContext,
	configPrefix string, override mergeOverride,
	baseRoot, localRoot, remoteRoot hash.Hash,
	localVersion, remoteVersion hash.Hash,
) (map[string]hash.Hash, []string, []types.RevisionConflictData) {
	m, d, c, err := trieMergeBindings(ctx, cs, hctx, configPrefix, override, baseRoot, localRoot, remoteRoot, localVersion, remoteVersion)
	if err != nil {
		panic(err)
	}
	return m, d, c
}
