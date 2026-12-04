package revision

import (
	"strings"

	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/store"
)

// reservedSubtrees are the subtrees revision operations leave as they are:
// signatures arrive only through their own verify-then-bind path, never
// through a revision snapshot. A checkout that restored an older signature
// slot would displace a verified binding (S-10); a merge that bound the other
// branch's signatures would leave two peers holding different slots after the
// same merge. Routing these writes through the tree handler's guards is not
// enough: it refuses some and admits others, and a refused one mid-loop is a
// partial apply. So they are skipped, in both directions. (Revision 12
// deletes the revocation set's grow-only reservation, and with it the
// revocation and withdrawal exclusions here.)
var reservedSubtrees = []string{
	"system/signature",
}

// isReservedPath reports whether path — peer-relative, or absolute in ANY
// namespace (a signature slot lives in its signer's) — is in a reserved
// subtree.
func isReservedPath(path string) bool {
	bare := path
	if strings.HasPrefix(bare, "/") {
		rest := bare[1:]
		i := strings.IndexByte(rest, '/')
		if i < 0 {
			return false
		}
		bare = rest[i+1:]
	}
	for _, r := range reservedSubtrees {
		if bare == r || strings.HasPrefix(bare, r+"/") {
			return true
		}
	}
	return false
}

// removeUnlessReserved is a revision operation's TreeRemove: a reserved path
// is left as it is. Its error is TreeRemove's store failure (ErrStorage).
func removeUnlessReserved(hctx *handler.HandlerContext, path, op string) (*store.CascadeResult, error) {
	if isReservedPath(path) {
		return nil, nil
	}
	_, _, cr, err := hctx.TreeRemove(path, op)
	return cr, err
}
