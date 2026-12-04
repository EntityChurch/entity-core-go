package protocol

import (
	"context"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
)

// TestSessionAuthenticateEmptyListIsAPresentValue pins -41-A Z6 at its wire
// row Z-j: §4.5 defaults only an ABSENT hash_formats / key_types. A present []
// is a declared set that intersects nothing: 400 incompatible_hash_format
// (§4.7 step 6), 400 unsupported_key_type (step 7). Until 2026-11-30 go read
// len()==0 as absent, so both established. The typed struct drops [] on
// encode (omitempty), so the params are written from a raw map here.
// Mutation: restore `len(formats) == 0` → the first arm answers 200.
func TestSessionAuthenticateEmptyListIsAPresentValue(t *testing.T) {
	d, _ := rev3Harness(t)
	kp, err := crypto.Generate()
	if err != nil {
		t.Fatal(err)
	}
	identity, err := kp.IdentityEntity()
	if err != nil {
		t.Fatal(err)
	}
	binding := make([]byte, 32)
	authenticate := func(set map[string]any) entity.Envelope {
		t.Helper()
		base, err := ecf.Encode(types.SessionAuthenticateData{
			PeerID: string(kp.PeerID()), PublicKey: kp.PublicKeyBytes(),
			KeyType: crypto.KeyTypeString(kp.KeyType), Protocols: []string{"entity-core/1.0"},
			Timestamp: uint64(time.Now().UnixMilli()),
		})
		if err != nil {
			t.Fatal(err)
		}
		var m map[string]any
		if err := ecf.Decode(base, &m); err != nil {
			t.Fatal(err)
		}
		for k, v := range set {
			m[k] = v
		}
		data, err := ecf.Encode(m)
		if err != nil {
			t.Fatal(err)
		}
		params, err := entity.NewEntityFormat(hash.AlgorithmSHA256, types.TypeAuthenticate, cbor.RawMessage(data))
		if err != nil {
			t.Fatal(err)
		}
		proof, sig, err := sessionProof(kp, identity, types.SessionRoleInitiator, "ecs", params.ContentHash, binding)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := ecf.Encode(params)
		if err != nil {
			t.Fatal(err)
		}
		exec, err := types.ExecuteData{RequestID: NewRequestID(), URI: connectPath, Operation: "authenticate",
			Params: cbor.RawMessage(raw)}.ToEntityFormat(hash.AlgorithmSHA256)
		if err != nil {
			t.Fatal(err)
		}
		return entity.NewEnvelope(exec, map[hash.Hash]entity.Entity{
			identity.ContentHash: identity, proof.ContentHash: proof, sig.ContentHash: sig})
	}
	dispatch := func(env entity.Envelope) (uint, string) {
		t.Helper()
		cs := NewConnectionState()
		cs.SessionBinding, cs.SessionChannel = binding, "ecs"
		resp, err := d.DispatchEnvelope(context.Background(), env, cs)
		if err != nil {
			t.Fatalf("dispatch: %v", err)
		}
		return statusAndCodeOf(t, resp)
	}

	if st, code := dispatch(authenticate(nil)); st != 200 {
		t.Fatalf("control: absent hash_formats and key_types answered %d/%q, want 200 (§4.5's default)", st, code)
	}
	if st, code := dispatch(authenticate(map[string]any{"hash_formats": []any{}})); st != 400 || code != "incompatible_hash_format" {
		t.Errorf("hash_formats: [] answered %d/%q, want 400/incompatible_hash_format (-41-A Z-j)", st, code)
	}
	if st, code := dispatch(authenticate(map[string]any{"key_types": []any{}})); st != 400 || code != "unsupported_key_type" {
		t.Errorf("key_types: [] answered %d/%q, want 400/unsupported_key_type (-41-A Z-j)", st, code)
	}
}
