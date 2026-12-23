package validate

import (
	"testing"

	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
)

// The KEYTYPE rows' ml-dsa-65 identity is a system/peer, pinned to the floor
// (§4.5a item 1a). A run at SHA-384 sets the process default to 0x01; the row
// must still author it, at 0x00, or every peer fails the row at that format.
func TestUnverifiableIdentity_IsAuthoredAtTheFloorUnderAnyDefault(t *testing.T) {
	entity.SetDefaultHashAlgorithm(hash.AlgorithmSHA384)
	defer entity.SetDefaultHashAlgorithm(hash.AlgorithmSHA256)
	e, err := unverifiableIdentity()
	if err != nil {
		t.Fatalf("authoring the row's identity under a 0x01 default: %v", err)
	}
	if e.ContentHash.Algorithm != hash.AlgorithmSHA256 {
		t.Fatalf("identity authored at 0x%02x, want the floor 0x00", e.ContentHash.Algorithm)
	}
}
