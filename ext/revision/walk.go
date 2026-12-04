package revision

import (
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/tree"
)

// walkFailure is a revision operation's answer to an error from a trie walk
// or the write that followed it: 502 incomplete_walk when a trie node the
// walk needed did not resolve (EXTENSION-TREE §3.8 R1 — a version's trie is
// walked like any other, and a short walk is never a shorter answer), 500
// storage_error otherwise.
func walkFailure(op string, err error) *handler.Response {
	if iw, ok := tree.AsIncompleteWalk(err); ok {
		resp, _ := tree.IncompleteWalkResponse(iw)
		return resp
	}
	resp, _ := handler.NewErrorResponse(500, "storage_error", op+": "+err.Error())
	return resp
}
