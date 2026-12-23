package tree

import (
	"sort"

	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// Binding represents a (relative_key → value_hash) pair used during trie
// construction.
type Binding struct {
	Path string
	Hash hash.Hash
}

// BuildTrie builds a content-addressed IPLD HashMap (HAMT + CHAMP) from a
// set of bindings per EXTENSION-TREE v4.0 §3.3. Returns the root node hash
// and stores all trie nodes in the content store. Empty bindings → canonical
// empty-root node.
//
// Algorithm: start from EmptyNode and incrementally TriePut each binding.
// CHAMP canonical-form is maintained after every put, so the resulting
// trie is byte-identical to any other peer's BuildTrie over the same
// binding set — this is the cross-impl convergence guarantee.
//
// Iteration order over the input is irrelevant for the output hash because
// CHAMP-canonical insert produces a permutation-invariant structure.
//
// Every node is authored in the process's home format
// (entity.DefaultHashAlgorithm); BuildTrieFormat names one.
func BuildTrie(cs store.ContentStore, bindings []Binding) (hash.Hash, error) {
	return BuildTrieFormat(cs, bindings, entity.DefaultHashAlgorithm())
}

// BuildTrieFormat is BuildTrie in a named content_hash_format (alg), whatever
// the process's home format: a SHA-384-home peer can compute the
// ECFv1-SHA-256 root of a binding set without changing its authoring default.
//
// What is in alg: every node this call authors — the root, every interior
// node, and so every link hash inside a node, since a link is the hash of a
// node the same call authored. The closure of node links is alg all the way
// down.
//
// What is NOT re-derived: each binding's value hash. Values are the caller's
// and are stored in the buckets as given, in whatever format they carry. A
// caller that needs a closure entirely in alg (leaves included) supplies
// value hashes in alg. The routing hash is SHA-256 of the key in every
// format (EXTENSION-TREE §3.1, §3.3); it is not a content hash.
//
// Every node is Put into cs, which keys by the full hash (format byte
// included), so nodes of two formats in one store never alias. An alg this
// build does not run is an error.
//
// Only the nodes the final root reaches are written. The build puts one
// binding at a time, and each put authors a path of nodes the next put
// replaces; those intermediates depend on the order of bindings, which
// callers take from a map, so every build of the same set authored a fresh
// set nobody references. Measured 2026-12-13 (go -13-n §3a): rebuilding a
// 1554-entry trie wrote ~3000 such nodes, ~7300 at 3504 entries, on every
// auto-version that rebuilt it. The root is unchanged: it is canonical.
func BuildTrieFormat(cs store.ContentStore, bindings []Binding, alg byte) (hash.Hash, error) {
	o := &buildOverlay{base: cs, nodes: map[hash.Hash]entity.Entity{}}
	rootHash, err := StoreTrieNodeFormat(o, EmptyNode(), alg)
	if err != nil {
		return hash.Hash{}, err
	}
	return o.putAll(rootHash, bindings, alg)
}

// TriePutAll puts every binding on root, in the process's home format, and
// writes only the nodes the resulting root reaches: TriePut once per binding
// writes the path each put authors, which the next put replaces. The root is
// the one TriePut in sequence gives.
func TriePutAll(cs store.ContentStore, root hash.Hash, bindings []Binding) (hash.Hash, error) {
	if len(bindings) == 0 {
		return root, nil
	}
	o := &buildOverlay{base: cs, nodes: map[hash.Hash]entity.Entity{}}
	return o.putAll(root, bindings, entity.DefaultHashAlgorithm())
}

// putAll puts each binding on root through the overlay, then flushes what the
// final root reaches.
func (o *buildOverlay) putAll(root hash.Hash, bindings []Binding, alg byte) (hash.Hash, error) {
	var err error
	for _, b := range bindings {
		if root, err = triePut(o, root, b.Path, b.Hash, alg); err != nil {
			return hash.Hash{}, err
		}
	}
	if err := o.flush(root); err != nil {
		return hash.Hash{}, err
	}
	return root, nil
}

// buildOverlay is the store a build writes through: every node it authors is
// held here, reads fall through to the store beneath, and flush writes the
// store only the nodes the final root reaches.
type buildOverlay struct {
	base  store.ContentStore
	nodes map[hash.Hash]entity.Entity
}

func (o *buildOverlay) Put(e entity.Entity) (hash.Hash, error) {
	o.nodes[e.ContentHash] = e
	return e.ContentHash, nil
}

func (o *buildOverlay) Get(h hash.Hash) (entity.Entity, bool) {
	if e, ok := o.nodes[h]; ok {
		return e, true
	}
	return o.base.Get(h)
}

func (o *buildOverlay) Has(h hash.Hash) bool {
	_, ok := o.nodes[h]
	return ok || o.base.Has(h)
}

func (o *buildOverlay) Remove(h hash.Hash) bool {
	_, ok := o.nodes[h]
	delete(o.nodes, h)
	return ok
}

func (o *buildOverlay) Len() int { return o.base.Len() + len(o.nodes) }

// flush writes every node the build authored that root reaches, each after
// the nodes it links, so the store never holds a node whose links it lacks.
// A node not held here is already in the store beneath.
func (o *buildOverlay) flush(root hash.Hash) error {
	e, ok := o.nodes[root]
	if !ok {
		return nil
	}
	delete(o.nodes, root)
	node, err := types.SnapshotNodeDataFromEntity(e)
	if err != nil {
		return err
	}
	for _, entry := range node.Data {
		if entry.Link != nil {
			if err := o.flush(*entry.Link); err != nil {
				return err
			}
		}
	}
	_, err = o.base.Put(e)
	return err
}

// CollectAllBindings walks the HAMT rooted at nodeHash and returns every
// (relative_key → value_hash) binding. If prefix is non-empty, it is
// prepended to each key (joined with "/" when both are non-empty).
//
// Under v4.0 hash-keyed routing the relative_key is stored in full inside
// leaf buckets — there is no per-node path accumulation. The function
// reads keys directly from buckets; the hash-bit traversal order is
// discarded.
//
// EXTENSION-TREE §3.8 R1: a declared node that does not resolve —
// including a non-zero root — is *IncompleteWalkError, never a shorter
// map. A zero root is the empty trie. On error the map is nil.
func CollectAllBindings(cs store.ContentStore, nodeHash hash.Hash, prefix string) (map[string]hash.Hash, error) {
	result := make(map[string]hash.Hash)
	err := walkRoot(cs, nodeHash, func(t types.BucketTuple) {
		result[joinKey(prefix, t.Key)] = t.ValueHash
	})
	if err != nil {
		return nil, err
	}
	return result, nil
}

// joinKey combines a caller-supplied prefix with a bucket-stored relative
// key. Empty prefix is the common case (every caller in this repo today
// passes "") and the bucket key is returned verbatim.
func joinKey(prefix, key string) string {
	if prefix == "" {
		return key
	}
	if key == "" {
		return prefix
	}
	return prefix + "/" + key
}

// SortedParents returns parents sorted by lexicographic binary comparison.
// This ensures deterministic version entry hashing.
//
// Normalizes nil to an empty slice so CBOR encodes as array-of-length-0 (0x80)
// rather than null (0xf6). Per EXTENSION-REVISION §6.1 the entry shape is
// `{root, parents}` with `parents: []` when no current head; null here
// diverges from Rust/Python on the content hash and breaks cross-impl
// convergence (P4).
func SortedParents(parents []hash.Hash) []hash.Hash {
	if parents == nil {
		return []hash.Hash{}
	}
	if len(parents) <= 1 {
		return parents
	}
	sorted := make([]hash.Hash, len(parents))
	copy(sorted, parents)
	sort.Slice(sorted, func(i, j int) bool {
		ib := sorted[i].Bytes()
		jb := sorted[j].Bytes()
		for k := 0; k < len(ib) && k < len(jb); k++ {
			if ib[k] != jb[k] {
				return ib[k] < jb[k]
			}
		}
		return len(ib) < len(jb)
	})
	return sorted
}
