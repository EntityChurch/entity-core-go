package protocol

import (
	"testing"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/types"
)

// TestAudience_CheckedOnEveryChannel: S-5's audience is a field of the signed
// EXECUTE, so §6.5's address gate checks it whatever channel carried it. The
// connection state here has no session binding (a plaintext connection). go
// checked audience only on a session until 2026-10-15. Mutation: restore
// `connState.SessionBinding != nil &&` on the gate in DispatchEnvelope → the
// wrong and absent rows answer something other than 400 invalid_request.
func TestAudience_CheckedOnEveryChannel(t *testing.T) {
	localKP, _ := crypto.Generate()
	callerKP, _ := crypto.Generate()
	d := newF12Dispatcher(t, localKP)
	id, err := callerKP.IdentityEntity()
	if err != nil {
		t.Fatal(err)
	}
	stranger, _ := crypto.Generate()
	uri := entity.PathToURI("/" + string(localKP.PeerID()) + "/system/tree")

	// The gate runs before the signature, so the request is re-encoded with
	// the chosen audience and not re-signed: a refusal from any later step
	// would answer 401, not 400 invalid_request.
	send := func(audience string) (uint, string) {
		env, err := CreateAuthenticatedExecute(callerKP, id, id, "aud-1", uri, "get", id, nil)
		if err != nil {
			t.Fatal(err)
		}
		ed, err := types.ExecuteDataFromEntity(env.Root)
		if err != nil {
			t.Fatal(err)
		}
		ed.Audience = audience
		if env.Root, err = ed.ToEntity(); err != nil {
			t.Fatal(err)
		}
		cs := NewConnectionState()
		if cs.SessionBinding != nil {
			t.Fatal("the fixture must be a connection with no session")
		}
		return dispatchStatusCode(t, d, env, cs)
	}

	for name, aud := range map[string]string{"another peer": string(stranger.PeerID()), "absent": ""} {
		if st, code := send(aud); st != 400 || code != "invalid_request" {
			t.Errorf("audience %s on a plaintext connection: got (%d, %q), want (400, invalid_request)", name, st, code)
		}
	}
	// Control: this peer as audience passes the gate (whatever a later step
	// then answers, it is not the address gate's 400).
	if st, code := send(string(localKP.PeerID())); st == 400 && code == "invalid_request" {
		t.Fatalf("audience = this peer refused at the address gate: (%d, %q)", st, code)
	}
}
