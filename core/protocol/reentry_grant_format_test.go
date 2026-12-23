package protocol

import (
	"testing"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
)

// TestReentryGrantFrameFollowsTheActiveFormat is §4.5a item 1: the reciprocal
// grant frame is sent on the connection it was minted for, so its EXECUTE root
// is authored under that connection's active format, as its cap and signature
// already were. The test process's home is the floor, so asking for 0x01
// separates the two; until 2026-11-23 the root was the home's. Mutation: author
// the root with ToEntity() → the root is 0x00.
func TestReentryGrantFrameFollowsTheActiveFormat(t *testing.T) {
	kp, err := crypto.Generate()
	if err != nil {
		t.Fatal(err)
	}
	other, err := crypto.Generate()
	if err != nil {
		t.Fatal(err)
	}
	grantee, err := other.IdentityEntity()
	if err != nil {
		t.Fatal(err)
	}
	for _, active := range []byte{hash.AlgorithmSHA384, hash.AlgorithmSHA256} {
		env, err := BuildReentryGrantEnvelope(kp, grantee.ContentHash, DefaultConnectionGrants(), active, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		if got := env.Root.ContentHash.Algorithm; got != active {
			t.Errorf("active 0x%02x: the grant frame's root is 0x%02x", active, got)
		}
		var sawCap bool
		for _, e := range env.Included {
			if e.Type == types.TypeCapToken || e.Type == types.TypeSignature {
				sawCap = sawCap || e.Type == types.TypeCapToken
				if e.ContentHash.Algorithm != active {
					t.Errorf("active 0x%02x: included %s is 0x%02x", active, e.Type, e.ContentHash.Algorithm)
				}
			}
		}
		if !sawCap {
			t.Fatalf("test is vacuous: the frame carries no cap")
		}
	}
}
