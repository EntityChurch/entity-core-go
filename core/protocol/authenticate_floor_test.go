package protocol

import (
	"context"
	"testing"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
)

// TestSessionAuthenticateOutsideTheFloorIsStructure is §4.7 step 4 with
// §4.5a item 1b: an authenticate authored under a supported format other than
// the floor is 400 invalid_request; the floor one is admitted; and a second
// authenticate on an established session is 409 at step 3 whatever its
// format, because step 4 runs after the state. Until 2026-11-22 go judged no
// format on the session connect path, so a SHA-384 home's authenticate was
// admitted by another SHA-384 home and refused by nobody. Mutation: delete
// the floor check in handleSessionConnect → the non-floor arm answers 200.
func TestSessionAuthenticateOutsideTheFloorIsStructure(t *testing.T) {
	d, localKP := rev3Harness(t)
	kp, err := crypto.Generate()
	if err != nil {
		t.Fatal(err)
	}
	binding := make([]byte, 32)
	session := func(completed bool) *ConnectionState {
		cs := NewConnectionState()
		cs.SessionBinding = binding
		cs.SessionChannel = "ecs"
		cs.Completed = completed
		return cs
	}
	floor, err := CreateSessionAuthenticate(kp, localKP.PeerID(), "ecs", binding,
		[]string{"ecfv1-sha256"}, DefaultAdvertisedKeyTypes(), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if floor.Root.ContentHash.Algorithm != hash.AlgorithmSHA256 {
		t.Fatalf("CreateSessionAuthenticate authored its root at 0x%02x, want the floor", floor.Root.ContentHash.Algorithm)
	}
	root384, err := entity.NewEntityFormat(hash.AlgorithmSHA384, floor.Root.Type, floor.Root.Data)
	if err != nil {
		t.Fatal(err)
	}
	nonFloor := entity.NewEnvelope(root384, floor.Included)

	dispatch := func(env entity.Envelope, cs *ConnectionState) (uint, string) {
		resp, err := d.DispatchEnvelope(context.Background(), env, cs)
		if err != nil {
			t.Fatalf("dispatch: %v", err)
		}
		return statusAndCodeOf(t, resp)
	}
	if st, code := dispatch(nonFloor, session(false)); st != 400 || code != "invalid_request" {
		t.Errorf("an authenticate at 0x01 answered %d/%q, want 400/invalid_request (§4.7 step 4, §4.5a item 1b)", st, code)
	}
	if st, code := dispatch(floor, session(false)); st != 200 {
		t.Errorf("control: the floor authenticate answered %d/%q, want 200", st, code)
	}
	if st, code := dispatch(nonFloor, session(true)); st != 409 || code != "connection_already_established" {
		t.Errorf("a second authenticate at 0x01 answered %d/%q, want 409 at step 3, ahead of step 4", st, code)
	}
}
