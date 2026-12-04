package capability

import (
	"github.com/fxamacker/cbor/v2"

	corecap "go.entitychurch.org/entity-core-go/core/capability"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/types"
)

// grantsListRefusal is the first half of §3.6's mint-side readability rule
// (ENTITY-CORE-PROTOCOL 0.8.3.24, P-2): `configure`, `request` and `delegate`
// refuse a request whose `grants` is absent or not an array, 400
// invalid_request. It reads the raw params, because a non-array `grants` fails
// the typed decode and would otherwise surface as that decode's code. Params that
// are not a map at all are left to the typed decode.
func grantsListRefusal(params []byte) *handler.Response {
	var m map[interface{}]cbor.RawMessage
	if err := ecf.Decode(params, &m); err != nil {
		return nil
	}
	raw, ok := m["grants"]
	if !ok || len(raw) == 0 || raw[0]>>5 != 4 {
		resp, _ := handler.NewErrorResponse(400, "invalid_request",
			"`grants` is absent or not an array (§3.6, 0.8.3.24)")
		return resp
	}
	return nil
}

// unreadableGrantRefusal is the second half: a requested grant that fails §5.2
// grant_readable is 400 invalid_request, BEFORE the subset bound, so 403
// scope_exceeds_authority is reserved for real excess. A grant unreadable ONLY
// because a peers value decodes as a peer-id in a form §1.5 does not admit is
// 400 unsupported_key_type; with any other defect present, invalid_request
// (keystone G-6). The shape defects are tested across every grant first, so a
// shape defect anywhere wins over a peers-form defect anywhere.
func unreadableGrantRefusal(grants []types.GrantEntry) *handler.Response {
	for _, g := range grants {
		if !g.ShapeReadable() {
			resp, _ := handler.NewErrorResponse(400, "invalid_request",
				"a requested grant is not readable (§5.2 grant_readable, 0.8.3.24): a map with handlers, resources and operations present as scopes, and constraints/allowances maps if present")
			return resp
		}
	}
	if bad, decodes := corecap.FirstInvalidPeersValue(grants); bad != "" {
		if decodes {
			resp, _ := handler.NewErrorResponse(400, "unsupported_key_type",
				"grant peers value "+bad+" is not in the one form §1.5 admits for its key_type (§3.6); such a grant satisfies no dispatch")
			return resp
		}
		resp, _ := handler.NewErrorResponse(400, "invalid_request",
			"grant peers value "+bad+" is not a peer-id (§3.6)")
		return resp
	}
	return nil
}
