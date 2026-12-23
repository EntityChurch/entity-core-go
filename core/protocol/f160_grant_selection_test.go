package protocol

import (
	"testing"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
)

// post-0.8.3.29 F160 at the reentry-grant acceptance: the frame's root names
// its capability, so the cap is resolved by that hash and never chosen by type
// out of included. Until 2026-10-20 a second system/capability/token in
// included ended an honest grant ("more than one capability token").

// plantDecoyCaps adds n capability tokens by the same granter to other
// grantees, each with its granter signature, so every decoy is a well-formed
// grant that the root does not name.
func plantDecoyCaps(t *testing.T, kp crypto.Keypair, n int, included map[hash.Hash]entity.Entity) {
	t.Helper()
	for i := 0; i < n; i++ {
		other, _ := crypto.Generate()
		grantee, err := other.IdentityEntity()
		if err != nil {
			t.Fatal(err)
		}
		decoy, err := BuildReentryGrantEnvelope(kp, grantee.ContentHash, DefaultConnectionGrants(), 0x00, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		for h, e := range decoy.Included {
			included[h] = e
		}
	}
}

func TestF160_ReentryGrantPlantedCapTokenDoesNotDropIt(t *testing.T) {
	env, kp, granter, capEnt := reentryGrantFixture(t)
	plantDecoyCaps(t, kp, 4, env.Included)
	got, _, err := AcceptReentryGrant(env, granter)
	if err != nil {
		t.Fatalf("an honest grant beside planted capability tokens was dropped: %v", err)
	}
	if got.ContentHash != capEnt.ContentHash {
		t.Fatalf("accepted %s, and the root names %s", got.ContentHash, capEnt.ContentHash)
	}
}

// Admitted beside refused: the root names a token included does not carry,
// and every other token there verifies — nothing is picked in its place.
func TestF160_ReentryGrantNamedTokenAbsentIsRefused(t *testing.T) {
	env, kp, granter, capEnt := reentryGrantFixture(t)
	plantDecoyCaps(t, kp, 2, env.Included)
	delete(env.Included, capEnt.ContentHash)
	if got, _, err := AcceptReentryGrant(env, granter); err == nil {
		t.Fatalf("a frame whose named token is absent was accepted as %s", got.ContentHash)
	}
}

func TestF160_ReentryGrantRootNamingNoTokenIsRefused(t *testing.T) {
	env, _, granter, _ := reentryGrantFixture(t)
	root, err := types.ExecuteData{RequestID: ReentryGrantRequestID, URI: connectPath, Operation: ReentryGrantOperation}.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := AcceptReentryGrant(entity.NewEnvelope(root, env.Included), granter); err == nil {
		t.Fatal("a frame whose root names no capability was accepted from included")
	}
}
