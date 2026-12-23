package tree

import (
	"strings"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/entity"
	ecerrors "go.entitychurch.org/entity-core-go/core/errors"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
)

// BuildTrieForPrefix collects all bindings under prefix from the location index
// and builds a content-addressed trie rooted at the returned hash.
//
// Per EXTENSION-TREE v3.8 §3.4 this is the root of an incremental maintenance
// structure. Today the implementation is a full O(N) rebuild over all bindings
// under the prefix. Because it dispatches to BuildTrie the output hash is
// identical to any other path that builds a trie from the same binding set,
// which preserves the invariant required for interop with Rust/Python and for
// future incremental optimizations that replace this function.
//
// Every node is authored in the process's home format
// (entity.DefaultHashAlgorithm); BuildTrieForPrefixFormat names one.
func BuildTrieForPrefix(cs store.ContentStore, li store.LocationIndex, localPeerID crypto.PeerID, prefix string) (hash.Hash, error) {
	return BuildTrieForPrefixFormat(cs, li, localPeerID, prefix, entity.DefaultHashAlgorithm())
}

// BuildTrieForPrefixFormat is BuildTrieForPrefix in a named
// content_hash_format (alg). The bindings are the index's hashes as stored;
// only the trie nodes are authored in alg (see BuildTrieFormat).
func BuildTrieForPrefixFormat(cs store.ContentStore, li store.LocationIndex, localPeerID crypto.PeerID, prefix string, alg byte) (hash.Hash, error) {
	var qualifiedPrefix string
	if strings.HasPrefix(prefix, "/") {
		qualifiedPrefix = prefix
	} else {
		qualifiedPrefix = store.QualifyPath(string(localPeerID), prefix)
	}
	entries, err := store.ListChecked(li, prefix)
	if err != nil {
		return hash.Hash{}, ecerrors.Storage("build trie: list "+prefix, err)
	}

	var bindings []Binding
	for _, e := range entries {
		rel := strings.TrimPrefix(e.Path, qualifiedPrefix)
		if rel == "" {
			continue
		}
		if _, bare := store.SplitNamespace(e.Path); summaryExcludes(cs, bare, e.Hash) {
			continue
		}
		bindings = append(bindings, Binding{Path: rel, Hash: e.Hash})
	}
	return BuildTrieFormat(cs, bindings, alg)
}
