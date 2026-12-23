package role

import (
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
)

// OwnCodeScope is ROLE's declared grant (EXTENSION-ROLE draft R4, §4.1's
// internal_scope): what ROLE's own writes run under (core -C Am. 8 §14, §6.8
// row 2). Its records and the tokens it stores are system/tree get and put on
// system/role/* and system/capability/grants/role-derived/*. A revocation
// marker is written through system/capability:revoke, never by tree put:
// ROLE only ever adds markers, and put under revocations/ is administration
// (core §6.2), so the grant names revoke there and nothing else.
//
// Nothing under system/signature/ (ROLE Am. 1 §8.3): the signature ROLE keeps
// over each token is the peer's own keep, through the execution context, and
// needs no entry here. ROLE never unbinds it — a kept signature is never
// removed by its keeper (core §6.2); when ROLE stops holding the token it is
// collectable, and collecting it is the store's.
func OwnCodeScope() []types.GrantEntry {
	return []types.GrantEntry{
		{
			Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
			Operations: types.CapabilityScope{Include: []string{"get", "put"}},
			Resources: types.CapabilityScope{Include: []string{
				"system/role/*",
				"system/capability/grants/role-derived/*",
			}},
		},
		{
			Handlers:   types.CapabilityScope{Include: []string{"system/capability"}},
			Operations: types.CapabilityScope{Include: []string{"revoke"}},
			Resources:  types.CapabilityScope{Include: []string{"system/capability/revocations/*"}},
		},
	}
}

// identityHash is this peer's system/peer hash, which its own grant is
// verified under (handler.OwnCodeContext). Zero before SetupAuthority.
func (h *Handler) identityHash() hash.Hash {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return h.identity.ContentHash
}
