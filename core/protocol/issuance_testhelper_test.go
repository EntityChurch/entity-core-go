package protocol

import (
	"testing"

	"go.entitychurch.org/entity-core-go/core/capability"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/types"
)

// recordLocalRoots writes the issuance record (core -K, §5.1) of every root
// token in env.Included granted by d's own identity — what a peer that issued
// them holds. A test that hand-mints a token "from" the local peer models a
// peer that issued it, so it records it; the record is read only after the
// chain verifies, so recording cannot change any other refusal. The -K rows
// themselves (issuance_k_test.go) dispatch without it.
func recordLocalRoots(t *testing.T, d *Dispatcher, env entity.Envelope) {
	t.Helper()
	if d.Store == nil || d.LocationIndex == nil {
		return
	}
	localID, err := d.LocalKeypair.IdentityEntity()
	if err != nil {
		return
	}
	for _, e := range env.Included {
		if e.Type != types.TypeCapToken {
			continue
		}
		data, err := types.CapabilityTokenDataFromEntity(e)
		if err != nil || data.Parent != nil {
			continue
		}
		if g, single := data.Granter.SingleHash(); !single || g != localID.ContentHash {
			continue
		}
		if err := capability.RecordIssuance(d.Store, d.LocationIndex.Set, e); err != nil {
			t.Fatalf("record issuance: %v", err)
		}
	}
}
