package continuation

import (
	"testing"

	"github.com/fxamacker/cbor/v2"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/types"
)

// TestPost084H5_TheCreatorCheckReadsTheTypeOfEveryLink is core -H Amendment 2
// row H-5 (§11.1), in process at EXTENSION-CONTINUATION install: the
// dispatch_capability C, granted by the writer to this peer, has a parent P
// carrying a token's fields with the writer as granter, of another type (as
// H-2's parent link). check_creator_authority finds no chain, so the writer
// is in none: refused 403, and nothing is persisted at the install path.
// Control: P as a system/capability/token → installed.
func TestPost084H5_TheCreatorCheckReadsTheTypeOfEveryLink(t *testing.T) {
	for _, typ := range []string{types.TypeCapToken, "primitive/any", types.TypeCapToken + "/receipt"} {
		env := newInstallEnv(t)
		raw, err := ecf.Encode(types.CapabilityTokenData{
			Grants: []types.GrantEntry{{
				Handlers:   types.CapabilityScope{Include: []string{"*"}},
				Resources:  types.CapabilityScope{Include: []string{"*"}},
				Operations: types.CapabilityScope{Include: []string{"put"}},
			}},
			Granter:   types.SingleSigGranter(env.writer.ContentHash),
			Grantee:   env.writer.ContentHash,
			CreatedAt: 900,
		})
		if err != nil {
			t.Fatal(err)
		}
		parent, err := entity.NewEntity(typ, cbor.RawMessage(raw))
		if err != nil {
			t.Fatal(err)
		}
		env.hctx.Included[parent.ContentHash] = parent
		ph := parent.ContentHash
		c := env.makeCap(t, env.writer.ContentHash, env.handler.ContentHash, &ph)
		if typ == types.TypeCapToken {
			assertInstallStatus(t, env, c, "h5-control", 200, "")
			continue
		}
		assertInstallStatus(t, env, c, "h5", 403, "embedded_cap_unauthorized")
		if _, ok := env.hctx.LocationIndex.Get("/peer/system/continuation/h5"); ok {
			t.Fatalf("a parent of type %s: refused, but the continuation was persisted", typ)
		}
		if env.hctx.Store.Has(parent.ContentHash) {
			t.Fatalf("a parent of type %s: refused, but the collected chain was persisted", typ)
		}
	}
}
