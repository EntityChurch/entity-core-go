package role

import (
	"strings"

	"go.entitychurch.org/entity-core-go/core/capability"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
)

// A role assignment is configuration keyed by a party (core rev 9 S-9): a
// key it names holds authority here through its role, so the key's
// revocation is bound and permanent, never left to S-9's evictable cache —
// whose eviction would hand the role back.
func init() {
	capability.RegisterPartyConfig("role", capability.PartyConfig{
		Names: assignmentNames,
		KeysAt: func(rel string) []hash.Hash {
			if info, ok := ParseAssignmentPath(rel); ok && !info.PeerHash.IsZero() {
				return []hash.Hash{info.PeerHash}
			}
			return nil
		},
	})
}

func assignmentNames(li store.LocationIndex, peer hash.Hash) bool {
	if li == nil || peer.IsZero() {
		return false
	}
	seg := "/" + assignmentSeg + "/" + HashHex(peer) + "/"
	for _, e := range li.List(roleRoot + "/") {
		if strings.Contains(e.Path, seg) {
			rel := e.Path
			if i := strings.Index(rel, roleRoot+"/"); i > 0 {
				rel = rel[i:] // a namespaced index lists absolute paths
			}
			if info, ok := ParseAssignmentPath(rel); ok && info.PeerHash == peer {
				return true
			}
		}
	}
	return false
}
