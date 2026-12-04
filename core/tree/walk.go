package tree

// The walk contract (EXTENSION-TREE §3.8). R1: a node the walk needed and
// could not resolve is a failure, never a shorter answer. R2: children come
// from the node's DECLARED entries. R3: the failure names the unresolvable
// child and the node that declared it. R5: it is terminal.
//
// Every walk helper in this package returns *IncompleteWalkError for an
// unresolvable declared node. A caller that walks a store it populated
// itself and wants the subset (R4) must choose that explicitly; the only
// helpers that stay tolerant are documented as such at their definition
// (CollectReachableHashes, CollectNodeClosure).

import (
	"errors"
	"fmt"

	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// ErrIncompleteWalk is the sentinel every *IncompleteWalkError unwraps to.
var ErrIncompleteWalk = errors.New("incomplete_walk")

// IncompleteWalkError is §3.8 R1/R3: Missing is the declared node — or the
// leaf value entity a bucket binds, where the result carries its bytes
// (A-67 Am. 2 §14.1) — that did not resolve; DeclaredBy is the hash of the node that declared it (the cut
// point). DeclaredBy is zero when the missing node is the root the caller
// passed in: the walk does not know what declared the root, and the
// operation that named it fills it in (WithDeclarer).
type IncompleteWalkError struct {
	Missing    hash.Hash
	DeclaredBy hash.Hash
}

func (e *IncompleteWalkError) Error() string {
	return fmt.Sprintf("incomplete_walk: %s declared by %s did not resolve", e.Missing, e.DeclaredBy)
}

func (e *IncompleteWalkError) Unwrap() error { return ErrIncompleteWalk }

// AsIncompleteWalk returns err's *IncompleteWalkError, if it carries one.
func AsIncompleteWalk(err error) (*IncompleteWalkError, bool) {
	var iw *IncompleteWalkError
	if errors.As(err, &iw) {
		return iw, true
	}
	return nil, false
}

// WithDeclarer fills in the declaring hash of a root-level miss: when the
// walk failed on root itself, the node that declared it is declarer (the
// snapshot or version entity that named the root).
func (e *IncompleteWalkError) WithDeclarer(root, declarer hash.Hash) *IncompleteWalkError {
	if e.DeclaredBy.IsZero() && e.Missing == root {
		return &IncompleteWalkError{Missing: e.Missing, DeclaredBy: declarer}
	}
	return e
}

// IncompleteWalkResponse is the operation's answer to an incomplete walk:
// 502 incomplete_walk carrying missing_hash and declared_by (EXTENSION-TREE
// Appendix A). The message is a function of the two hashes only, so the
// answer does not depend on why the node did not resolve.
func IncompleteWalkResponse(e *IncompleteWalkError) (*handler.Response, error) {
	return handler.NewResponse(502, types.TypeError, types.ErrorData{
		Code:        "incomplete_walk",
		Message:     "an entity the walk needed did not resolve: " + e.Missing.String() + " declared by " + e.DeclaredBy.String(),
		MissingHash: e.Missing,
		DeclaredBy:  e.DeclaredBy,
	})
}

// loadDeclared loads the trie node h, declared by declaredBy. A node that is
// absent, or present and not a trie node, did not resolve.
func loadDeclared(cs store.ContentStore, h, declaredBy hash.Hash) (types.SnapshotNodeData, error) {
	node, ok := LoadTrieNode(cs, h)
	if !ok {
		return types.SnapshotNodeData{}, &IncompleteWalkError{Missing: h, DeclaredBy: declaredBy}
	}
	return node, nil
}

// walkNode visits every bucket tuple reachable from node (whose hash is
// nodeHash), loading each declared link and failing on the first that does
// not resolve.
func walkNode(cs store.ContentStore, node types.SnapshotNodeData, nodeHash hash.Hash, visit func(types.BucketTuple)) error {
	for _, entry := range node.Data {
		if entry.IsBucket() {
			for _, t := range entry.Bucket {
				visit(t)
			}
			continue
		}
		child, err := loadDeclared(cs, *entry.Link, nodeHash)
		if err != nil {
			return err
		}
		if err := walkNode(cs, child, *entry.Link, visit); err != nil {
			return err
		}
	}
	return nil
}

// walkRoot is walkNode from a root hash. A zero root is the empty trie.
func walkRoot(cs store.ContentStore, root hash.Hash, visit func(types.BucketTuple)) error {
	if root.IsZero() {
		return nil
	}
	node, err := loadDeclared(cs, root, hash.Hash{})
	if err != nil {
		return err
	}
	return walkNode(cs, node, root, visit)
}
