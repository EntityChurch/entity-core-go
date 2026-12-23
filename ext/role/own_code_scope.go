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
// One prefix beyond the draft's grant: system/signature/*, where the sweep
// unbinds a revoked token's signature at its invariant pointer as
// bookkeeping (sweepRoleDerivedTokens). Named to arch in go -10-j; the
// draft's enumeration omits it.
func OwnCodeScope() []types.GrantEntry {
	return []types.GrantEntry{
		{
			Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
			Operations: types.CapabilityScope{Include: []string{"get", "put"}},
			Resources: types.CapabilityScope{Include: []string{
				"system/role/*",
				"system/capability/grants/role-derived/*",
				"system/signature/*",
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
