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

// unreadableGrantRefusal is the second half: core's MintReadabilityRefusal as
// a response (§3.6, before the subset bound).
func unreadableGrantRefusal(grants []types.GrantEntry) *handler.Response {
	if code, msg := corecap.MintReadabilityRefusal(grants); code != "" {
		resp, _ := handler.NewErrorResponse(400, code, msg)
		return resp
	}
	return nil
}
