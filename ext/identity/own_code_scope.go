package identity

import (
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
)

// OwnCodeScope is the grant IDENTITY's own code writes under (core -C Am. 8
// §14): system/tree put on what the arrival pass, the revocation sweep, the
// peer-configuration cascade, the fail-closed unbind and the contacts cache
// write, and nothing else.
func OwnCodeScope() []types.GrantEntry {
	return []types.GrantEntry{{
		Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
		Operations: types.CapabilityScope{Include: []string{"put"}},
		Resources: types.CapabilityScope{Include: []string{
			"system/identity/events/*",
			"system/identity/granted-controller-caps/*",
			"system/capability/grants/identity/peer-to-controller/*",
			"system/capability/revocations/*",
			"system/capability/issued/*",
			"/*/system/signature/*", // kept under the signer's namespace (types.InvariantSignaturePath)
			// The sync hook's fail-closed unbind of a refused statement, at
			// the path it was judged at: the hook sees every namespace.
			"/*/system/identity/internal/cert/*",
			"/*/system/identity/public/cert/*",
			"/*/system/identity/relationships/*",
			// The contacts cache: a publish's handle seeded, and an entry
			// following its handle (§5.1, item 54).
			"system/identity/contacts/*",
		}},
	}}
}

// identityHash is this peer's system/peer hash, which its own grant is
// verified under (handler.OwnCodeContext). Zero before SetupAuthority.
func (h *Handler) identityHash() hash.Hash {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return h.identity.ContentHash
}
