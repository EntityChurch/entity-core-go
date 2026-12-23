package hostfilesystem

import (
	"fmt"
	"strings"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/types"
)

// Operations is every operation the extension serves, in the order a grant
// names them.
var Operations = []string{"read", "write", "list", "delete", "watch", "get-request"}

// OwnerGrant is one `-host-filesystem-grant <PEER_ID>=<ROOT>[,<ROOT>…]`: the
// owner's grant of this extension to one peer, over named roots. A flag of
// convenience: any grant that covers a root reaches it (core §5.2).
type OwnerGrant struct {
	Grantee crypto.PeerID
	Roots   []string
}

// ParseOwnerGrant reads one -host-filesystem-grant value. The flag
// names one holder, so the grantee is a peer id; `default` and `self` are
// refused. Each root is a name §2.5 admits.
func ParseOwnerGrant(spec string) (OwnerGrant, error) {
	const usage = "expected <PEER_ID>=<ROOT>[,<ROOT>…]"
	grantee, rest, ok := strings.Cut(spec, "=")
	if !ok || rest == "" {
		return OwnerGrant{}, fmt.Errorf("-host-filesystem-grant %q: %s", spec, usage)
	}
	if !crypto.IsCanonicalPeerID(crypto.PeerID(grantee)) {
		return OwnerGrant{}, fmt.Errorf("-host-filesystem-grant %q: %q is not a peer id (a grant over a host's disk names one peer; default and self are refused)", spec, grantee)
	}
	roots := strings.Split(rest, ",")
	for _, r := range roots {
		if err := ValidRootName(r); err != nil {
			return OwnerGrant{}, fmt.Errorf("-host-filesystem-grant %q: %w", spec, err)
		}
	}
	return OwnerGrant{Grantee: crypto.PeerID(grantee), Roots: roots}, nil
}

// Entries is the grant this peer gives g's grantee: one entry naming this
// extension and every operation over each named root and its subtree in
// this peer's own frame (core §5.4: the subtree pattern does not cover the
// root itself, so both are named). watch's resource is the root (§4.5, Am. 3
// 14.4), so the same entry scopes it.
func (g OwnerGrant) Entries() []types.GrantEntry {
	var resources []string
	for _, r := range g.Roots {
		resources = append(resources, handlerPattern+"/"+r, handlerPattern+"/"+r+"/*")
	}
	return []types.GrantEntry{{
		Handlers:   types.CapabilityScope{Include: []string{handlerPattern}},
		Resources:  types.CapabilityScope{Include: resources},
		Operations: types.CapabilityScope{Include: append([]string(nil), Operations...)},
	}}
}
