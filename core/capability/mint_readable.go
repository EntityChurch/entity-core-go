package capability

import "go.entitychurch.org/entity-core-go/core/types"

// MintReadabilityRefusal is §3.6's mint-side readability rule (ENTITY-CORE-
// PROTOCOL 0.8.3.24, P-2) over grants about to be written down: "" where every
// grant is readable, else the code and message of the 400 that refuses them,
// judged BEFORE the subset bound so 403 scope_exceeds_authority is reserved
// for real excess. A grant unreadable ONLY because a peers value decodes as a
// peer-id in a form §1.5 does not admit is unsupported_key_type; with any other
// defect present, invalid_request (keystone G-6). The shape defects are tested
// across every grant first, so a shape defect anywhere wins over a peers-form
// defect anywhere.
//
// Every road that writes grants a mint will carry calls it: the capability
// handler's configure, request and delegate, and ROLE's define (ROLE Am. 3
// §10.3: a role definition is where a mint's grants are written down).
func MintReadabilityRefusal(grants []types.GrantEntry) (code, message string) {
	for _, g := range grants {
		if !g.ShapeReadable() {
			return "invalid_request", "a requested grant is not readable (§5.2 grant_readable, 0.8.3.24): a map with handlers, resources and operations present as scopes, and constraints/allowances maps if present"
		}
	}
	if bad, decodes := FirstInvalidPeersValue(grants); bad != "" {
		if decodes {
			return "unsupported_key_type", "grant peers value " + bad + " is not in the one form §1.5 admits for its key_type (§3.6); such a grant satisfies no dispatch"
		}
		return "invalid_request", "grant peers value " + bad + " is not a peer-id (§3.6)"
	}
	return "", ""
}
