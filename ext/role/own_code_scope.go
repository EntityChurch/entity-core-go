package role

import (
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
)

// OwnCodeScope is the grant ROLE's own code writes under (core -C Am. 8 §14):
// system/tree put on what the exclusion sweep writes and unbinds, and nothing else.
func OwnCodeScope() []types.GrantEntry {
	return []types.GrantEntry{{
		Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
		Operations: types.CapabilityScope{Include: []string{"put"}},
		Resources: types.CapabilityScope{Include: []string{
			"system/capability/revocations/*",
			// The swept token, its signature at its pointer, and the
			// derived-token link (sweepRoleDerivedTokens unbinds all three).
			"system/capability/grants/role-derived/*",
			"system/signature/*",
			"system/role/*",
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
