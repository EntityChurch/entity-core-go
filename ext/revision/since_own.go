package revision

import (
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
)

// expSinceOwn is an experiment, not a rule (-tags exp_sinceown): a pull's
// `since` also carries the content versions under the follower's own head,
// as git's negotiation sends a "have" for every local ref. In a mesh a
// follower holds most of a remote's new versions from other peers before it
// pulls that remote, and a `since` naming only what came from that remote
// re-serves them. A member the remote cannot place is dropped alone
// (FOLLOWING §26.3), so a version of the follower's own the remote lacks
// costs nothing but its placement walk.
var expSinceOwn bool

// withOwnHead is since plus the content versions under the local head,
// without duplicates.
func withOwnHead(hctx *handler.HandlerContext, localPrefix string, since []hash.Hash) []hash.Hash {
	head, ok := hctx.LocationIndex.Get(headPath(PrefixHash(localPrefix)))
	if !ok || head.IsZero() {
		return since
	}
	own, ok := contentUnder(hctx.Store, head)
	if !ok {
		own = []hash.Hash{head}
	}
	seen := map[hash.Hash]bool{}
	out := make([]hash.Hash, 0, len(since)+len(own))
	for _, list := range [][]hash.Hash{since, own} {
		for _, v := range list {
			if !seen[v] {
				seen[v] = true
				out = append(out, v)
			}
		}
	}
	return out
}
